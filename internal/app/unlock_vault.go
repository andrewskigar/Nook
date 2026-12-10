package app

import (
	"context"
	"errors"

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

// UnlockVault is the Usecase Action that recovers a Vault Key with an Unlock Credential and opens a zeroing VaultSession.
type UnlockVault struct {
	auth        *VaultKeyAuthenticator
	openSession SessionFactory
}

// UnlockVaultInput carries the target Vault path and the Unlock Credential to open it with.
type UnlockVaultInput struct {
	Path       string
	Credential UnlockCredential
}

// NewUnlockVault constructs an UnlockVault Action that binds Vault Keys recovered by auth to new Vault Sessions.
func NewUnlockVault(auth *VaultKeyAuthenticator, openSession SessionFactory) *UnlockVault {
	return &UnlockVault{auth: auth, openSession: openSession}
}

// Execute authenticates the Unlock Credential, zeroes it, and returns an unlocked VaultSession.
func (a *UnlockVault) Execute(ctx context.Context, in UnlockVaultInput) (VaultSession, error) {
	defer zeroCredential(in.Credential)

	unlocked, err := a.auth.Authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return nil, err
	}
	defer unlocked.Zero()

	return a.openSession(ctx, unlocked.Path, unlocked.Header, unlocked.VaultKey)
}
