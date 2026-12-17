package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const (
	// VaultKeyLength is the byte size of the 256-bit symmetric Vault Key.
	VaultKeyLength = 32

	// CurrentFormatVersion identifies the v1 cryptographic Vault envelope format.
	CurrentFormatVersion uint32 = 1

	DefaultArgon2MemoryKiB             uint32 = 64 * 1024
	MinArgon2MemoryKiB                 uint32 = 8 * 1024
	MaxArgon2MemoryKiB                 uint32 = 2 * 1024 * 1024
	DefaultArgon2Iterations            uint32 = 3
	MaxArgon2Iterations                uint32 = 64
	DefaultArgon2Parallelism           uint8  = 4
	MaxArgon2Parallelism               uint8  = 64
	DefaultSaltLength                         = 16
	MaxArgon2SaltLength                       = 1024
	DefaultPasswordSlotLabel                  = "Master Password"
	RecommendedMinMasterPasswordLength        = 12

	PasskeySaltLength            = 32
	MaxPasskeyRPIDLength         = 255
	MaxPasskeyCredentialIDLength = 1024
	MaxWrappedKeyLength          = 1024
	DefaultPasskeyRPID           = "nook.local"
	DefaultPasskeySlotLabel      = "Passkey"
)

// SlotKind identifies the credential mechanism protecting a Key Slot.
type SlotKind string

const (
	SlotKindMasterPassword SlotKind = "master-password"
	SlotKindPasskey        SlotKind = "passkey"
)

var (
	ErrEmptyMasterPassword  = errors.New("master password cannot be empty")
	ErrPasswordMismatch     = errors.New("master password confirmation does not match")
	ErrVaultAlreadyExists   = errors.New("vault is already initialized")
	ErrInvalidVaultKey      = errors.New("vault key must be 32 bytes")
	ErrInvalidArgon2Params  = errors.New("invalid Argon2id parameters")
	ErrInvalidPasskeyParams = errors.New("invalid passkey parameters")
	ErrInvalidKeySlot       = errors.New("invalid key slot")
)

// Header describes the immutable identity and envelope format version of a Vault.
type Header struct {
	ID            id.UUID
	FormatVersion uint32
	CreatedAt     time.Time
}

// Validate enforces structural invariants on a Vault Header before KDF or AEAD execution.
func (h Header) Validate() error {
	if h.ID.IsZero() {
		return errors.New("vault header ID is required")
	}
	if h.FormatVersion != CurrentFormatVersion {
		return fmt.Errorf("unsupported vault format version: %d", h.FormatVersion)
	}
	return nil
}

// NewHeader creates a new Vault Header with a fresh UUIDv7 VaultID.
func NewHeader(now time.Time, entropy io.Reader) (Header, error) {
	vid, err := id.NewV7(now, entropy)
	if err != nil {
		return Header{}, err
	}
	return Header{
		ID:            vid,
		FormatVersion: CurrentFormatVersion,
		CreatedAt:     now.UTC(),
	}, nil
}

// NewVaultKey generates a random 256-bit Vault Key inside a zeroing Bytes container.
func NewVaultKey(entropy io.Reader) (*secret.Bytes, error) {
	if entropy == nil {
		return nil, errors.New("entropy source is required")
	}
	raw := make([]byte, VaultKeyLength)
	if _, err := io.ReadFull(entropy, raw); err != nil {
		clear(raw)
		return nil, fmt.Errorf("read vault key entropy: %w", err)
	}
	return secret.TakeBytes(raw), nil
}

// ValidateMasterPassword ensures a Master Password is present and non-empty.
func ValidateMasterPassword(pw *secret.Bytes) error {
	if pw == nil || pw.Len() == 0 {
		return ErrEmptyMasterPassword
	}
	return nil
}

// IsShortMasterPassword reports whether pw has fewer than RecommendedMinMasterPasswordLength Unicode characters.
func IsShortMasterPassword(pw *secret.Bytes) bool {
	if pw == nil || pw.Len() == 0 {
		return true
	}
	raw := pw.CloneBytes()
	defer clear(raw)
	return utf8.RuneCount(raw) < RecommendedMinMasterPasswordLength
}

// Argon2Params holds per-slot Argon2id KDF parameters and salt.
type Argon2Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	Salt        []byte
}

// DefaultArgon2Params returns the production Argon2id cost parameters (64 MiB, 3 iterations, 4 lanes).
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		MemoryKiB:   DefaultArgon2MemoryKiB,
		Iterations:  DefaultArgon2Iterations,
		Parallelism: DefaultArgon2Parallelism,
	}
}

// Validate checks that Argon2id cost parameters and salt stay within safe domain bounds.
func (p Argon2Params) Validate() error {
	if p.MemoryKiB < MinArgon2MemoryKiB || p.MemoryKiB > MaxArgon2MemoryKiB {
		return fmt.Errorf("%w: memory must be between %d and %d KiB", ErrInvalidArgon2Params, MinArgon2MemoryKiB, MaxArgon2MemoryKiB)
	}
	if p.Iterations < 1 || p.Iterations > MaxArgon2Iterations {
		return fmt.Errorf("%w: iterations must be between 1 and %d", ErrInvalidArgon2Params, MaxArgon2Iterations)
	}
	if p.Parallelism < 1 || p.Parallelism > MaxArgon2Parallelism {
		return fmt.Errorf("%w: parallelism must be between 1 and %d", ErrInvalidArgon2Params, MaxArgon2Parallelism)
	}
	if len(p.Salt) < DefaultSaltLength || len(p.Salt) > MaxArgon2SaltLength {
		return fmt.Errorf("%w: salt must be between %d and %d bytes", ErrInvalidArgon2Params, DefaultSaltLength, MaxArgon2SaltLength)
	}
	return nil
}

// PasskeyParams holds per-slot FIDO2 PRF / hmac-secret Relying Party, Credential ID, and 32-byte salt metadata.
type PasskeyParams struct {
	RPID         string
	CredentialID []byte
	Salt         []byte
}

// Validate enforces structural requirements and safe length bounds on Passkey Key Slot parameters.
func (p PasskeyParams) Validate() error {
	rpID := strings.TrimSpace(p.RPID)
	if rpID == "" || len(p.RPID) > MaxPasskeyRPIDLength || len(rpID) > MaxPasskeyRPIDLength {
		return fmt.Errorf("%w: relying party ID must be between 1 and %d bytes", ErrInvalidPasskeyParams, MaxPasskeyRPIDLength)
	}
	if len(p.CredentialID) == 0 || len(p.CredentialID) > MaxPasskeyCredentialIDLength {
		return fmt.Errorf("%w: credential ID must be between 1 and %d bytes", ErrInvalidPasskeyParams, MaxPasskeyCredentialIDLength)
	}
	if len(p.Salt) != PasskeySaltLength {
		return fmt.Errorf("%w: PRF salt must be %d bytes", ErrInvalidPasskeyParams, PasskeySaltLength)
	}
	return nil
}

// KeySlot represents an independently wrapped copy of the Vault Key bound to one unlock credential.
type KeySlot struct {
	ID         id.UUID
	VaultID    id.UUID
	Kind       SlotKind
	Label      string
	Argon2     *Argon2Params
	Passkey    *PasskeyParams
	WrappedKey []byte
	CreatedAt  time.Time
}

// NewMasterPasswordSlot constructs and validates a Master Password Key Slot for slotID.
func NewMasterPasswordSlot(
	slotID id.UUID,
	vaultID id.UUID,
	label string,
	params Argon2Params,
	wrappedKey []byte,
	now time.Time,
) (KeySlot, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = DefaultPasswordSlotLabel
	}
	params.Salt = bytes.Clone(params.Salt)

	slot := KeySlot{
		ID:         slotID,
		VaultID:    vaultID,
		Kind:       SlotKindMasterPassword,
		Label:      label,
		Argon2:     &params,
		WrappedKey: bytes.Clone(wrappedKey),
		CreatedAt:  now.UTC(),
	}
	if err := slot.Validate(); err != nil {
		return KeySlot{}, err
	}
	return slot, nil
}

// NewPasskeySlot constructs and validates a Passkey Key Slot for slotID.
func NewPasskeySlot(
	slotID id.UUID,
	vaultID id.UUID,
	label string,
	params PasskeyParams,
	wrappedKey []byte,
	now time.Time,
) (KeySlot, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = DefaultPasskeySlotLabel
	}
	params.RPID = strings.TrimSpace(params.RPID)
	params.CredentialID = bytes.Clone(params.CredentialID)
	params.Salt = bytes.Clone(params.Salt)

	slot := KeySlot{
		ID:         slotID,
		VaultID:    vaultID,
		Kind:       SlotKindPasskey,
		Label:      label,
		Passkey:    &params,
		WrappedKey: bytes.Clone(wrappedKey),
		CreatedAt:  now.UTC(),
	}
	if err := slot.Validate(); err != nil {
		return KeySlot{}, err
	}
	return slot, nil
}

// Validate enforces structural invariants on a KeySlot, including rejecting cross-kind parameter contamination.
func (s KeySlot) Validate() error {
	if s.ID.IsZero() || s.VaultID.IsZero() {
		return fmt.Errorf("%w: slot ID and vault ID are required", ErrInvalidKeySlot)
	}
	if strings.TrimSpace(s.Label) == "" {
		return fmt.Errorf("%w: slot label is required", ErrInvalidKeySlot)
	}
	if len(s.WrappedKey) == 0 || len(s.WrappedKey) > MaxWrappedKeyLength {
		return fmt.Errorf("%w: wrapped key ciphertext must be between 1 and %d bytes", ErrInvalidKeySlot, MaxWrappedKeyLength)
	}
	switch s.Kind {
	case SlotKindMasterPassword:
		if s.Argon2 == nil || s.Passkey != nil {
			return fmt.Errorf("%w: master password slot requires only Argon2id parameters", ErrInvalidKeySlot)
		}
		return s.Argon2.Validate()
	case SlotKindPasskey:
		if s.Passkey == nil || s.Argon2 != nil {
			return fmt.Errorf("%w: passkey slot requires only Passkey parameters", ErrInvalidKeySlot)
		}
		return s.Passkey.Validate()
	default:
		return fmt.Errorf("%w: unsupported slot kind %q", ErrInvalidKeySlot, s.Kind)
	}
}
