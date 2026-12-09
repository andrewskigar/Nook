package vault

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const (
	// VaultKeyLength is the byte size of the 256-bit symmetric Vault Key.
	VaultKeyLength = 32

	// CurrentFormatVersion identifies the v1 cryptographic Vault envelope format.
	CurrentFormatVersion uint32 = 1

	DefaultArgon2MemoryKiB   uint32 = 64 * 1024
	MinArgon2MemoryKiB       uint32 = 8 * 1024
	DefaultArgon2Iterations  uint32 = 3
	DefaultArgon2Parallelism uint8  = 4
	DefaultSaltLength               = 16
	DefaultPasswordSlotLabel        = "Master Password"

	PasskeySaltLength       = 32
	DefaultPasskeyRPID      = "nook.local"
	DefaultPasskeySlotLabel = "Passkey"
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

// Validate checks that Argon2id cost parameters and salt meet minimum domain bounds.
func (p Argon2Params) Validate() error {
	if p.MemoryKiB < MinArgon2MemoryKiB {
		return fmt.Errorf("%w: memory must be at least %d KiB", ErrInvalidArgon2Params, MinArgon2MemoryKiB)
	}
	if p.Iterations < 1 {
		return fmt.Errorf("%w: iterations must be at least 1", ErrInvalidArgon2Params)
	}
	if p.Parallelism < 1 {
		return fmt.Errorf("%w: parallelism must be at least 1", ErrInvalidArgon2Params)
	}
	if len(p.Salt) < DefaultSaltLength {
		return fmt.Errorf("%w: salt must be at least %d bytes", ErrInvalidArgon2Params, DefaultSaltLength)
	}
	return nil
}

// PasskeyParams holds per-slot FIDO2 PRF / hmac-secret Relying Party, Credential ID, and 32-byte salt metadata.
type PasskeyParams struct {
	RPID         string
	CredentialID []byte
	Salt         []byte
}

// Validate enforces structural requirements on Passkey Key Slot parameters.
func (p PasskeyParams) Validate() error {
	if strings.TrimSpace(p.RPID) == "" {
		return fmt.Errorf("%w: relying party ID is required", ErrInvalidPasskeyParams)
	}
	if len(p.CredentialID) == 0 {
		return fmt.Errorf("%w: credential ID is required", ErrInvalidPasskeyParams)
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

// NewMasterPasswordSlot constructs and validates a Master Password Key Slot with a fresh UUIDv7 SlotID.
func NewMasterPasswordSlot(
	vaultID id.UUID,
	label string,
	params Argon2Params,
	wrappedKey []byte,
	now time.Time,
	entropy io.Reader,
) (KeySlot, error) {
	slotID, err := id.NewV7(now, entropy)
	if err != nil {
		return KeySlot{}, err
	}
	return NewMasterPasswordSlotWithID(slotID, vaultID, label, params, wrappedKey, now)
}

// NewMasterPasswordSlotWithID constructs and validates a Master Password Key Slot for a pre-allocated SlotID.
func NewMasterPasswordSlotWithID(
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
	saltCopy := make([]byte, len(params.Salt))
	copy(saltCopy, params.Salt)
	params.Salt = saltCopy

	wrappedCopy := make([]byte, len(wrappedKey))
	copy(wrappedCopy, wrappedKey)

	slot := KeySlot{
		ID:         slotID,
		VaultID:    vaultID,
		Kind:       SlotKindMasterPassword,
		Label:      label,
		Argon2:     &params,
		WrappedKey: wrappedCopy,
		CreatedAt:  now.UTC(),
	}
	if err := slot.Validate(); err != nil {
		return KeySlot{}, err
	}
	return slot, nil
}

// NewPasskeySlotWithID constructs and validates a Passkey Key Slot for a pre-allocated SlotID.
func NewPasskeySlotWithID(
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
	credCopy := make([]byte, len(params.CredentialID))
	copy(credCopy, params.CredentialID)
	params.CredentialID = credCopy

	saltCopy := make([]byte, len(params.Salt))
	copy(saltCopy, params.Salt)
	params.Salt = saltCopy

	wrappedCopy := make([]byte, len(wrappedKey))
	copy(wrappedCopy, wrappedKey)

	slot := KeySlot{
		ID:         slotID,
		VaultID:    vaultID,
		Kind:       SlotKindPasskey,
		Label:      label,
		Passkey:    &params,
		WrappedKey: wrappedCopy,
		CreatedAt:  now.UTC(),
	}
	if err := slot.Validate(); err != nil {
		return KeySlot{}, err
	}
	return slot, nil
}

// Validate enforces structural invariants on a KeySlot.
func (s KeySlot) Validate() error {
	if s.ID.IsZero() || s.VaultID.IsZero() {
		return fmt.Errorf("%w: slot ID and vault ID are required", ErrInvalidKeySlot)
	}
	if len(s.WrappedKey) == 0 {
		return fmt.Errorf("%w: wrapped key ciphertext is required", ErrInvalidKeySlot)
	}
	switch s.Kind {
	case SlotKindMasterPassword:
		if s.Argon2 == nil {
			return fmt.Errorf("%w: master password slot requires Argon2id parameters", ErrInvalidKeySlot)
		}
		return s.Argon2.Validate()
	case SlotKindPasskey:
		if s.Passkey == nil {
			return fmt.Errorf("%w: passkey slot requires Passkey parameters", ErrInvalidKeySlot)
		}
		return s.Passkey.Validate()
	default:
		return fmt.Errorf("%w: unsupported slot kind %q", ErrInvalidKeySlot, s.Kind)
	}
}
