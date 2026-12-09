package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// VaultCreator is the narrow persistence port required by InitVault.
type VaultCreator interface {
	CreateVault(ctx context.Context, path string, header vault.Header, slots []vault.KeySlot) error
}

// PasswordSlotWrapper is the narrow cryptographic port wrapping a Vault Key into a Master Password Key Slot.
type PasswordSlotWrapper interface {
	WrapMasterPasswordSlot(
		header vault.Header,
		vaultKey *secret.Bytes,
		masterPassword *secret.Bytes,
		label string,
		now time.Time,
	) (vault.KeySlot, error)
}

// InitVaultOption configures optional capabilities (such as --with-passkey enrollment) on InitVault.
type InitVaultOption func(*InitVault)

// WithInitPasskey enables optional immediate Passkey Key Slot enrollment during Vault initialization.
func WithInitPasskey(wrapper PasskeySlotWrapper, provider PasskeyProvider) InitVaultOption {
	return func(a *InitVault) {
		a.pkWrapper = wrapper
		a.passkeys = provider
	}
}

// InitVault is the Usecase Action that initializes a new encrypted Vault with an initial Master Password Key Slot.
type InitVault struct {
	creator   VaultCreator
	wrapper   PasswordSlotWrapper
	pkWrapper PasskeySlotWrapper
	passkeys  PasskeyProvider
	entropy   EntropySource
	clock     Clock
}

// InitVaultInput holds the target Vault path, Master Password, and optional Passkey enrollment parameters.
type InitVaultInput struct {
	Path           string
	MasterPassword *secret.Bytes
	SlotLabel      string
	EnrollPasskey  bool
	PasskeyLabel   string
}

// InitVaultOutput reports the newly initialized Vault identity and initial Key Slot metadata.
type InitVaultOutput struct {
	VaultID       id.UUID
	KeySlotID     id.UUID
	PasskeySlotID *id.UUID
	Path          string
	CreatedAt     time.Time
}

// NewInitVault constructs an InitVault Action from narrow consumer-defined ports.
func NewInitVault(creator VaultCreator, wrapper PasswordSlotWrapper, entropy EntropySource, clock Clock, opts ...InitVaultOption) *InitVault {
	if clock == nil {
		clock = SystemClock{}
	}
	act := &InitVault{
		creator: creator,
		wrapper: wrapper,
		entropy: entropy,
		clock:   clock,
	}
	for _, opt := range opts {
		opt(act)
	}
	return act
}

// Execute validates the Master Password, generates and wraps a fresh 256-bit Vault Key, optionally enrolls a Passkey, and persists the new Vault.
func (a *InitVault) Execute(ctx context.Context, in InitVaultInput) (InitVaultOutput, error) {
	defer in.MasterPassword.Zero()

	if err := ctx.Err(); err != nil {
		return InitVaultOutput{}, err
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return InitVaultOutput{}, errors.New("vault path is required")
	}
	if err := vault.ValidateMasterPassword(in.MasterPassword); err != nil {
		return InitVaultOutput{}, err
	}

	now := a.clock.Now().UTC()
	header, err := vault.NewHeader(now, a.entropy)
	if err != nil {
		return InitVaultOutput{}, err
	}

	vaultKey, err := vault.NewVaultKey(a.entropy)
	if err != nil {
		return InitVaultOutput{}, err
	}
	defer vaultKey.Zero()

	pwSlot, err := a.wrapper.WrapMasterPasswordSlot(header, vaultKey, in.MasterPassword, in.SlotLabel, now)
	if err != nil {
		return InitVaultOutput{}, err
	}

	slots := []vault.KeySlot{pwSlot}
	var passkeySlotID *id.UUID
	if in.EnrollPasskey {
		pkSlot, err := enrollPasskeyKeySlot(ctx, header, vaultKey, in.PasskeyLabel, a.passkeys, a.pkWrapper, a.entropy, now)
		if err != nil {
			return InitVaultOutput{}, err
		}
		slots = append(slots, pkSlot)
		idCopy := pkSlot.ID
		passkeySlotID = &idCopy
	}

	if err := a.creator.CreateVault(ctx, path, header, slots); err != nil {
		return InitVaultOutput{}, err
	}

	return InitVaultOutput{
		VaultID:       header.ID,
		KeySlotID:     pwSlot.ID,
		PasskeySlotID: passkeySlotID,
		Path:          path,
		CreatedAt:     header.CreatedAt,
	}, nil
}
