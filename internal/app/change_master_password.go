package app

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// MasterPasswordSlotReplacer atomically swaps the Vault's Master Password Key Slot without rewriting Entry ciphertexts.
type MasterPasswordSlotReplacer interface {
	ReplaceMasterPasswordSlot(ctx context.Context, path string, newSlot vault.KeySlot) error
}

// ChangeMasterPassword is the Usecase Action that rotates the Master Password in O(1) by re-wrapping the 256-bit Vault Key.
type ChangeMasterPassword struct {
	auth     *VaultKeyAuthenticator
	replacer MasterPasswordSlotReplacer
	wrapper  PasswordSlotWrapper
	clock    Clock
}

// ChangeMasterPasswordInput carries the Vault path, the Unlock Credential proving access (current Master Password or a Passkey), and the new Master Password.
type ChangeMasterPasswordInput struct {
	Path              string
	Credential        UnlockCredential
	NewMasterPassword *secret.Bytes
	Label             string
}

// ChangeMasterPasswordOutput reports the newly persisted Master Password Key Slot summary.
type ChangeMasterPasswordOutput struct {
	KeySlot vault.KeySlotSummary
}

// NewChangeMasterPassword constructs a ChangeMasterPassword Action from narrow consumer-defined ports.
func NewChangeMasterPassword(
	auth *VaultKeyAuthenticator,
	replacer MasterPasswordSlotReplacer,
	wrapper PasswordSlotWrapper,
	clock Clock,
) *ChangeMasterPassword {
	if clock == nil {
		clock = SystemClock{}
	}
	return &ChangeMasterPassword{
		auth:     auth,
		replacer: replacer,
		wrapper:  wrapper,
		clock:    clock,
	}
}

// Execute authenticates the Unlock Credential, re-wraps the existing 256-bit Vault Key with a fresh salt, and replaces the Key Slot atomically.
func (a *ChangeMasterPassword) Execute(ctx context.Context, in ChangeMasterPasswordInput) (ChangeMasterPasswordOutput, error) {
	defer zeroCredential(in.Credential)
	defer in.NewMasterPassword.Zero()

	if err := vault.ValidateMasterPassword(in.NewMasterPassword); err != nil {
		return ChangeMasterPasswordOutput{}, err
	}

	unlocked, err := a.auth.Authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return ChangeMasterPasswordOutput{}, err
	}
	defer unlocked.Zero()

	label := cmp.Or(strings.TrimSpace(in.Label), replacedPasswordSlotLabel(unlocked), vault.DefaultPasswordSlotLabel)

	newSlot, err := a.wrapper.WrapMasterPasswordSlot(unlocked.Header, unlocked.VaultKey, in.NewMasterPassword, label, a.clock.Now().UTC())
	if err != nil {
		return ChangeMasterPasswordOutput{}, err
	}

	if err := a.replacer.ReplaceMasterPasswordSlot(ctx, unlocked.Path, newSlot); err != nil {
		return ChangeMasterPasswordOutput{}, err
	}

	return ChangeMasterPasswordOutput{
		KeySlot: newSlot.Summary(),
	}, nil
}

// replacedPasswordSlotLabel is the label of the Master Password Key Slot a rotation replaces, whichever Key Slot authenticated it.
func replacedPasswordSlotLabel(v AuthenticatedVault) string {
	if v.Matched.Kind == vault.SlotKindMasterPassword {
		return v.Matched.Label
	}
	if i := slices.IndexFunc(v.Slots, func(s vault.KeySlot) bool { return s.Kind == vault.SlotKindMasterPassword }); i >= 0 {
		return v.Slots[i].Label
	}
	return ""
}
