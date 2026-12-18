// Package keyslot wraps the Vault Key into Master Password (Argon2id) and Passkey (PRF) Key Slots and unwraps it
// again, behind app.VaultCrypto (ADR-0001).
package keyslot

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

const (
	keySlotHKDFInfo     = "nook/v1/keyslot/master-password"
	passkeySlotHKDFInfo = "nook/v1/keyslot/passkey-prf"
	keySlotAADTag       = "nook-keyslot-aad-v1"
)

// ErrAuthenticationFailed signals an invalid unlock credential or tampered AEAD ciphertext.
var ErrAuthenticationFailed = errors.New("authentication failed: invalid credential or corrupted ciphertext")

// Option customizes Envelope parameters (such as Argon2id cost in tests).
type Option func(*Envelope)

// WithArgon2Params overrides the default Argon2id parameters used when creating new Master Password Key Slots.
func WithArgon2Params(params vault.Argon2Params) Option {
	return func(e *Envelope) {
		e.argon2Params = params
	}
}

// Envelope wraps the Vault Key into Master Password and Passkey Key Slots and unwraps it again (ADR-0001).
type Envelope struct {
	entropy      io.Reader
	argon2Params vault.Argon2Params
}

// Compile-time check that Envelope satisfies app.VaultCrypto.
var _ app.VaultCrypto = (*Envelope)(nil)

// NewEnvelope constructs a cryptographic Envelope backed by entropy.
func NewEnvelope(entropy io.Reader, opts ...Option) *Envelope {
	env := &Envelope{
		entropy:      entropy,
		argon2Params: vault.DefaultArgon2Params(),
	}
	for _, opt := range opts {
		opt(env)
	}
	return env
}

// WrapMasterPasswordSlot derives an Argon2id + HKDF wrapping key and wraps vaultKey into a new KeySlot.
func (e *Envelope) WrapMasterPasswordSlot(
	header vault.Header,
	vaultKey *secret.Bytes,
	masterPassword vault.MasterPassword,
	label string,
	now time.Time,
) (vault.KeySlot, error) {
	if e == nil || e.entropy == nil {
		return vault.KeySlot{}, errors.New("entropy source is required")
	}
	if err := header.Validate(); err != nil {
		return vault.KeySlot{}, err
	}
	if vaultKey == nil || vaultKey.Len() != vault.VaultKeyLength {
		return vault.KeySlot{}, vault.ErrInvalidVaultKey
	}

	slotID, err := id.NewV7(now, e.entropy)
	if err != nil {
		return vault.KeySlot{}, err
	}

	salt := make([]byte, vault.DefaultSaltLength)
	if _, err := io.ReadFull(e.entropy, salt); err != nil {
		return vault.KeySlot{}, fmt.Errorf("read Argon2id salt: %w", err)
	}

	params := e.argon2Params
	params.Salt = salt
	if err := params.Validate(); err != nil {
		return vault.KeySlot{}, err
	}

	kek, err := derivePasswordKEK(masterPassword, params)
	if err != nil {
		return vault.KeySlot{}, err
	}
	defer clear(kek)

	aad := encodeKeySlotAAD(header.FormatVersion, header.ID, slotID, vault.SlotKindMasterPassword)

	vkPlain := vaultKey.CloneBytes()
	defer clear(vkPlain)

	wrapped, err := sealXChaCha20Poly1305(e.entropy, kek, vkPlain, aad)
	if err != nil {
		return vault.KeySlot{}, err
	}

	return vault.NewMasterPasswordSlot(slotID, header.ID, label, params, wrapped, now)
}

// UnwrapMasterPasswordSlot verifies and decrypts the 256-bit Vault Key from a Master Password KeySlot.
func (e *Envelope) UnwrapMasterPasswordSlot(
	header vault.Header,
	slot vault.KeySlot,
	masterPassword vault.MasterPassword,
) (*secret.Bytes, error) {
	if err := header.Validate(); err != nil {
		return nil, err
	}
	if err := slot.Validate(); err != nil {
		return nil, err
	}
	if slot.Kind != vault.SlotKindMasterPassword || slot.Argon2 == nil {
		return nil, vault.ErrInvalidKeySlot
	}
	if slot.VaultID != header.ID {
		return nil, ErrAuthenticationFailed
	}

	kek, err := derivePasswordKEK(masterPassword, *slot.Argon2)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	aad := encodeKeySlotAAD(header.FormatVersion, header.ID, slot.ID, slot.Kind)
	plain, err := openXChaCha20Poly1305(kek, slot.WrappedKey, aad)
	if err != nil {
		return nil, err
	}
	if len(plain) != vault.VaultKeyLength {
		clear(plain)
		return nil, ErrAuthenticationFailed
	}
	return secret.TakeBytes(plain), nil
}

// WrapPasskeySlot derives an HKDF-SHA256 wrapping key from a Passkey PRF output and wraps vaultKey into a Passkey KeySlot.
func (e *Envelope) WrapPasskeySlot(
	header vault.Header,
	vaultKey *secret.Bytes,
	slotID id.UUID,
	label string,
	params vault.PasskeyParams,
	prfSecret *secret.Bytes,
	now time.Time,
) (vault.KeySlot, error) {
	if e == nil || e.entropy == nil {
		return vault.KeySlot{}, errors.New("entropy source is required")
	}
	if err := header.Validate(); err != nil {
		return vault.KeySlot{}, err
	}
	if vaultKey == nil || vaultKey.Len() != vault.VaultKeyLength {
		return vault.KeySlot{}, vault.ErrInvalidVaultKey
	}
	if err := params.Validate(); err != nil {
		return vault.KeySlot{}, err
	}
	params.RPID = strings.TrimSpace(params.RPID)
	if prfSecret == nil || prfSecret.Len() < vault.PasskeySaltLength {
		return vault.KeySlot{}, errors.New("passkey PRF secret must be at least 32 bytes")
	}

	kek, err := derivePasskeyKEK(prfSecret, params.Salt)
	if err != nil {
		return vault.KeySlot{}, err
	}
	defer clear(kek)

	aad := encodePasskeySlotAAD(header.FormatVersion, header.ID, slotID, params)

	vkPlain := vaultKey.CloneBytes()
	defer clear(vkPlain)

	wrapped, err := sealXChaCha20Poly1305(e.entropy, kek, vkPlain, aad)
	if err != nil {
		return vault.KeySlot{}, err
	}

	return vault.NewPasskeySlot(slotID, header.ID, label, params, wrapped, now)
}

// UnwrapPasskeySlot verifies and decrypts the 256-bit Vault Key from a Passkey KeySlot using prfSecret.
func (e *Envelope) UnwrapPasskeySlot(
	header vault.Header,
	slot vault.KeySlot,
	prfSecret *secret.Bytes,
) (*secret.Bytes, error) {
	if err := header.Validate(); err != nil {
		return nil, err
	}
	if err := slot.Validate(); err != nil {
		return nil, err
	}
	if slot.Kind != vault.SlotKindPasskey || slot.Passkey == nil {
		return nil, vault.ErrInvalidKeySlot
	}
	if slot.VaultID != header.ID {
		return nil, ErrAuthenticationFailed
	}
	if prfSecret == nil || prfSecret.Len() < vault.PasskeySaltLength {
		return nil, ErrAuthenticationFailed
	}

	kek, err := derivePasskeyKEK(prfSecret, slot.Passkey.Salt)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	aad := encodePasskeySlotAAD(header.FormatVersion, header.ID, slot.ID, *slot.Passkey)
	plain, err := openXChaCha20Poly1305(kek, slot.WrappedKey, aad)
	if err != nil {
		return nil, err
	}
	if len(plain) != vault.VaultKeyLength {
		clear(plain)
		return nil, ErrAuthenticationFailed
	}
	return secret.TakeBytes(plain), nil
}

func derivePasskeyKEK(prfSecret *secret.Bytes, salt []byte) ([]byte, error) {
	prfBytes := prfSecret.CloneBytes()
	defer clear(prfBytes)

	kek, err := hkdf.Key(sha256.New, prfBytes, salt, passkeySlotHKDFInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive passkey slot KEK: %w", err)
	}
	return kek, nil
}

func encodePasskeySlotAAD(version uint32, vaultID, slotID id.UUID, params vault.PasskeyParams) []byte {
	base := encodeKeySlotAAD(version, vaultID, slotID, vault.SlotKindPasskey)
	rpBytes := []byte(params.RPID)
	base = binary.BigEndian.AppendUint16(base, uint16(len(rpBytes)))
	base = append(base, rpBytes...)
	base = binary.BigEndian.AppendUint16(base, uint16(len(params.CredentialID)))
	base = append(base, params.CredentialID...)
	return base
}

func derivePasswordKEK(masterPassword vault.MasterPassword, params vault.Argon2Params) ([]byte, error) {
	pwBytes, err := masterPassword.CloneBytes()
	if err != nil {
		return nil, err
	}
	defer clear(pwBytes)

	rawKDF := argon2.IDKey(
		pwBytes,
		params.Salt,
		params.Iterations,
		params.MemoryKiB,
		params.Parallelism,
		chacha20poly1305.KeySize,
	)
	defer clear(rawKDF)

	kek, err := hkdf.Key(sha256.New, rawKDF, params.Salt, keySlotHKDFInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive keyslot KEK: %w", err)
	}
	return kek, nil
}

func encodeKeySlotAAD(version uint32, vaultID, slotID id.UUID, kind vault.SlotKind) []byte {
	kindBytes := []byte(kind)
	buf := make([]byte, 0, len(keySlotAADTag)+4+16+16+2+len(kindBytes))
	buf = append(buf, keySlotAADTag...)
	buf = binary.BigEndian.AppendUint32(buf, version)
	vBytes := vaultID.Bytes()
	buf = append(buf, vBytes[:]...)
	sBytes := slotID.Bytes()
	buf = append(buf, sBytes[:]...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(kindBytes)))
	buf = append(buf, kindBytes...)
	return buf
}

func sealXChaCha20Poly1305(entropy io.Reader, key, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init XChaCha20-Poly1305: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(entropy, nonce); err != nil {
		return nil, fmt.Errorf("read XChaCha20-Poly1305 nonce: %w", err)
	}
	out := make([]byte, len(nonce), len(nonce)+len(plaintext)+aead.Overhead())
	copy(out, nonce)
	return aead.Seal(out, nonce, plaintext, aad), nil
}

func openXChaCha20Poly1305(key, blob, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init XChaCha20-Poly1305: %w", err)
	}
	if len(blob) < chacha20poly1305.NonceSizeX+aead.Overhead() {
		return nil, ErrAuthenticationFailed
	}
	nonce := blob[:chacha20poly1305.NonceSizeX]
	ciphertext := blob[chacha20poly1305.NonceSizeX:]
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuthenticationFailed
	}
	return plain, nil
}
