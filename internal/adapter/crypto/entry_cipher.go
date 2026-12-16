package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/andrewskigar/nook/internal/adapter/entrycodec"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

const (
	metadataHKDFInfo = "nook/v1/subkey/entry-metadata"
	secretHKDFInfo   = "nook/v1/subkey/entry-secret"
	entryAADTag      = "nook-entry-aad-v1"
	blobKindMetadata = "metadata"
	blobKindSecret   = "secret"
)

// ErrCipherClosed signals an attempt to encrypt or decrypt after EntryCipher subkeys were zeroed.
var ErrCipherClosed = errors.New("entry cipher session is closed")

// EntryCipher holds HKDF-separated Metadata and Secret subkeys for an unlocked Vault Session.
// It is safe for concurrent use, including concurrent Zero() from an idle auto-lock timer.
type EntryCipher struct {
	mu            sync.RWMutex
	entropy       io.Reader
	vaultID       id.UUID
	formatVersion uint32
	metaKey       []byte
	secretKey     []byte
	closed        bool
}

// Compile-time check that Envelope satisfies app.VaultCrypto.
var _ app.VaultCrypto = (*Envelope)(nil)

// OpenEntryCipher derives HKDF-separated Metadata and Secret subkeys and returns them behind app.EntryCipher.
func (e *Envelope) OpenEntryCipher(header vault.Header, vaultKey *secret.Bytes) (app.EntryCipher, error) {
	return e.NewEntryCipher(header, vaultKey)
}

// NewEntryCipher derives distinct 256-bit HKDF-SHA256 Metadata and Secret subkeys from vaultKey.
func (e *Envelope) NewEntryCipher(header vault.Header, vaultKey *secret.Bytes) (*EntryCipher, error) {
	if e.entropy == nil {
		return nil, errors.New("entropy source is required")
	}
	if header.ID.IsZero() {
		return nil, errors.New("vault header ID is required")
	}
	if header.FormatVersion != vault.CurrentFormatVersion {
		return nil, fmt.Errorf("unsupported vault format version: %d", header.FormatVersion)
	}
	if vaultKey == nil || vaultKey.Len() != vault.VaultKeyLength {
		return nil, vault.ErrInvalidVaultKey
	}

	vkBytes := vaultKey.CloneBytes()
	defer clear(vkBytes)

	salt := header.ID.Bytes()
	metaKey, err := hkdf.Key(sha256.New, vkBytes, salt[:], metadataHKDFInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive metadata subkey: %w", err)
	}

	secretKey, err := hkdf.Key(sha256.New, vkBytes, salt[:], secretHKDFInfo, chacha20poly1305.KeySize)
	if err != nil {
		clear(metaKey)
		return nil, fmt.Errorf("derive secret subkey: %w", err)
	}

	return &EntryCipher{
		entropy:       e.entropy,
		vaultID:       header.ID,
		formatVersion: header.FormatVersion,
		metaKey:       metaKey,
		secretKey:     secretKey,
	}, nil
}

// Zero overwrites both HKDF subkeys in memory and marks the cipher closed.
func (c *EntryCipher) Zero() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.metaKey)
	clear(c.secretKey)
	c.metaKey = nil
	c.secretKey = nil
	c.closed = true
}

// SealMetadata encodes Entry Metadata in the pinned Entry format and encrypts it under the Metadata subkey.
func (c *EntryCipher) SealMetadata(meta entry.Metadata) ([]byte, error) {
	if c == nil {
		return nil, ErrCipherClosed
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return nil, ErrCipherClosed
	}
	plain, err := entrycodec.EncodeMetadata(c.formatVersion, meta)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, meta.ID, blobKindMetadata)
	return sealXChaCha20Poly1305(c.entropy, c.metaKey, plain, aad)
}

// OpenMetadata authenticates and decrypts Entry Metadata using the Metadata subkey without touching any Secret.
func (c *EntryCipher) OpenMetadata(entryID id.UUID, blob []byte) (entry.Metadata, error) {
	if c == nil {
		return entry.Metadata{}, ErrCipherClosed
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return entry.Metadata{}, ErrCipherClosed
	}

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindMetadata)
	plain, err := openXChaCha20Poly1305(c.metaKey, blob, aad)
	if err != nil {
		return entry.Metadata{}, err
	}
	defer clear(plain)

	meta, err := entrycodec.DecodeMetadata(c.formatVersion, plain)
	if errors.Is(err, entrycodec.ErrInvalidEntryID) {
		return entry.Metadata{}, ErrAuthenticationFailed
	}
	if err != nil {
		return entry.Metadata{}, err
	}
	if meta.ID != entryID {
		return entry.Metadata{}, ErrAuthenticationFailed
	}
	return meta, nil
}

// SealSecret encodes a typed Entry Secret in the pinned Entry format and encrypts it under the Secret subkey.
func (c *EntryCipher) SealSecret(entryID id.UUID, sec secret.Value) ([]byte, error) {
	if c == nil {
		return nil, ErrCipherClosed
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return nil, ErrCipherClosed
	}
	if entryID.IsZero() {
		return nil, errors.New("entry ID is required")
	}
	plain, err := entrycodec.EncodeSecret(c.formatVersion, sec)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindSecret)
	return sealXChaCha20Poly1305(c.entropy, c.secretKey, plain, aad)
}

// OpenSecret authenticates and decrypts an Entry's Secret ciphertext into its concrete domain Secret type.
func (c *EntryCipher) OpenSecret(entryID id.UUID, blob []byte) (secret.Value, error) {
	if c == nil {
		return nil, ErrCipherClosed
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return nil, ErrCipherClosed
	}

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindSecret)
	plain, err := openXChaCha20Poly1305(c.secretKey, blob, aad)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	return entrycodec.DecodeSecret(c.formatVersion, plain)
}

func encodeEntryAAD(version uint32, vaultID, entryID id.UUID, blobKind string) []byte {
	kindBytes := []byte(blobKind)
	buf := make([]byte, 0, len(entryAADTag)+4+16+16+2+len(kindBytes))
	buf = append(buf, entryAADTag...)
	buf = binary.BigEndian.AppendUint32(buf, version)
	vBytes := vaultID.Bytes()
	buf = append(buf, vBytes[:]...)
	eBytes := entryID.Bytes()
	buf = append(buf, eBytes[:]...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(kindBytes)))
	buf = append(buf, kindBytes...)
	return buf
}
