package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ErrInvalidUnlockCredential reports that no enrolled Key Slot accepted the supplied unlock credential.
var ErrInvalidUnlockCredential = errors.New("invalid unlock credential or corrupted key slot")

// VaultSession is the unlocked capability granting Actions access to a Vault's Entries and Key Slots without exposing raw key material.
type VaultSession interface {
	SaveEntry(ctx context.Context, e *entry.Entry) error
	SaveMetadata(ctx context.Context, meta entry.Metadata) error
	DeleteEntries(ctx context.Context, ids []id.UUID) error
	ListMetadata(ctx context.Context) ([]entry.Metadata, error)
	LoadSecret(ctx context.Context, entryID id.UUID) (secret.Value, error)
	ListKeySlots(ctx context.Context) ([]vault.KeySlot, error)
	RemoveKeySlot(ctx context.Context, slotID id.UUID) error
	Close() error
}

// VaultMetadataReader loads a Vault's Header and enrolled Key Slots prior to unlocking.
type VaultMetadataReader interface {
	ReadVaultMetadata(ctx context.Context, path string) (vault.Header, []vault.KeySlot, error)
}

// PasswordSlotUnwrapper authenticates and decrypts the 256-bit Vault Key from a Master Password Key Slot.
type PasswordSlotUnwrapper interface {
	UnwrapMasterPasswordSlot(header vault.Header, slot vault.KeySlot, masterPassword *secret.Bytes) (*secret.Bytes, error)
}

// SessionFactory binds an unwrapped 256-bit Vault Key to an active VaultSession and derives HKDF subkeys.
type SessionFactory func(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (VaultSession, error)

// UnlockVaultOption configures optional Passkey unlocking support on UnlockVault.
type UnlockVaultOption func(*UnlockVault)

// WithUnlockPasskey enables unlocking Vault Sessions via enrolled Passkey Key Slots.
func WithUnlockPasskey(unwrapper PasskeySlotUnwrapper, provider PasskeyProvider) UnlockVaultOption {
	return func(a *UnlockVault) {
		a.pkUnwrapper = unwrapper
		a.passkeys = provider
	}
}

// UnlockVault is the Usecase Action that unwraps a Vault Key from a Key Slot and opens a zeroing VaultSession.
type UnlockVault struct {
	reader      VaultMetadataReader
	unwrapper   PasswordSlotUnwrapper
	pkUnwrapper PasskeySlotUnwrapper
	passkeys    PasskeyProvider
	openSession SessionFactory
}

// UnlockVaultInput carries the target Vault path and either a Master Password or Passkey unlock selection.
type UnlockVaultInput struct {
	Path                string
	MasterPassword      *secret.Bytes
	UsePasskey          bool
	PasskeySlotSelector string
}

// NewUnlockVault constructs an UnlockVault Action from narrow consumer-defined ports.
func NewUnlockVault(reader VaultMetadataReader, unwrapper PasswordSlotUnwrapper, openSession SessionFactory, opts ...UnlockVaultOption) *UnlockVault {
	act := &UnlockVault{
		reader:      reader,
		unwrapper:   unwrapper,
		openSession: openSession,
	}
	for _, opt := range opts {
		opt(act)
	}
	return act
}

// Execute authenticates the supplied credential against matching Key Slots, zeroes raw credentials, and returns an unlocked VaultSession.
func (a *UnlockVault) Execute(ctx context.Context, in UnlockVaultInput) (VaultSession, error) {
	defer in.MasterPassword.Zero()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return nil, errors.New("vault path is required")
	}
	if !in.UsePasskey {
		if err := vault.ValidateMasterPassword(in.MasterPassword); err != nil {
			return nil, err
		}
	}

	header, slots, err := a.reader.ReadVaultMetadata(ctx, path)
	if err != nil {
		return nil, err
	}

	var vaultKey *secret.Bytes
	if in.UsePasskey {
		vaultKey, _, err = unwrapWithPasskey(ctx, header, slots, in.PasskeySlotSelector, a.passkeys, a.pkUnwrapper)
	} else {
		vaultKey, _, err = unwrapWithMasterPassword(header, slots, a.unwrapper, in.MasterPassword)
	}
	if err != nil {
		return nil, err
	}
	defer vaultKey.Zero()

	return a.openSession(ctx, path, header, vaultKey)
}

func unwrapWithMasterPassword(
	header vault.Header,
	slots []vault.KeySlot,
	unwrapper PasswordSlotUnwrapper,
	masterPassword *secret.Bytes,
) (*secret.Bytes, vault.KeySlot, error) {
	var matched bool
	for _, slot := range slots {
		if slot.Kind != vault.SlotKindMasterPassword {
			continue
		}
		matched = true
		vaultKey, unwrapErr := unwrapper.UnwrapMasterPasswordSlot(header, slot, masterPassword)
		if unwrapErr == nil {
			return vaultKey, slot, nil
		}
	}
	if !matched {
		return nil, vault.KeySlot{}, fmt.Errorf("%w: no master password key slot enrolled", ErrInvalidUnlockCredential)
	}
	return nil, vault.KeySlot{}, ErrInvalidUnlockCredential
}
