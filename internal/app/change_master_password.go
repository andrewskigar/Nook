package app

import (
	"context"
	"errors"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// MasterPasswordSlotReplacer atomically swaps the Vault's Master Password Key Slot without rewriting Entry ciphertexts.
type MasterPasswordSlotReplacer interface {
	ReplaceMasterPasswordSlot(ctx context.Context, path string, newSlot vault.KeySlot) error
}

// ChangePasswordOption configures optional Passkey authentication on ChangeMasterPassword.
type ChangePasswordOption func(*ChangeMasterPassword)

// WithChangePasswordPasskey enables authenticating Master Password rotation via an enrolled Passkey Key Slot.
func WithChangePasswordPasskey(unwrapper PasskeySlotUnwrapper, provider PasskeyProvider) ChangePasswordOption {
	return func(a *ChangeMasterPassword) {
		a.pkUnwrapper = unwrapper
		a.passkeys = provider
	}
}

// ChangeMasterPassword is the Usecase Action that rotates the Master Password in O(1) by re-wrapping the 256-bit Vault Key.
type ChangeMasterPassword struct {
	reader      VaultMetadataReader
	replacer    MasterPasswordSlotReplacer
	unwrapper   PasswordSlotUnwrapper
	pkUnwrapper PasskeySlotUnwrapper
	passkeys    PasskeyProvider
	wrapper     PasswordSlotWrapper
	clock       Clock
}

// ChangeMasterPasswordInput carries the Vault path, current unlock credential (Master Password or Passkey), and new Master Password.
type ChangeMasterPasswordInput struct {
	Path                  string
	CurrentMasterPassword *secret.Bytes
	UsePasskey            bool
	PasskeySlotSelector   string
	NewMasterPassword     *secret.Bytes
	Label                 string
}

// ChangeMasterPasswordOutput reports the newly persisted Master Password Key Slot summary.
type ChangeMasterPasswordOutput struct {
	KeySlot vault.KeySlotSummary
}

// NewChangeMasterPassword constructs a ChangeMasterPassword Action from narrow consumer-defined ports.
func NewChangeMasterPassword(
	reader VaultMetadataReader,
	replacer MasterPasswordSlotReplacer,
	unwrapper PasswordSlotUnwrapper,
	wrapper PasswordSlotWrapper,
	clock Clock,
	opts ...ChangePasswordOption,
) *ChangeMasterPassword {
	if clock == nil {
		clock = SystemClock{}
	}
	act := &ChangeMasterPassword{
		reader:    reader,
		replacer:  replacer,
		unwrapper: unwrapper,
		wrapper:   wrapper,
		clock:     clock,
	}
	for _, opt := range opts {
		opt(act)
	}
	return act
}

// Execute authenticates the current credential, re-wraps the existing 256-bit Vault Key with a fresh salt, and replaces the Key Slot atomically.
func (a *ChangeMasterPassword) Execute(ctx context.Context, in ChangeMasterPasswordInput) (ChangeMasterPasswordOutput, error) {
	defer in.CurrentMasterPassword.Zero()
	defer in.NewMasterPassword.Zero()

	if err := ctx.Err(); err != nil {
		return ChangeMasterPasswordOutput{}, err
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return ChangeMasterPasswordOutput{}, errors.New("vault path is required")
	}
	if !in.UsePasskey {
		if err := vault.ValidateMasterPassword(in.CurrentMasterPassword); err != nil {
			return ChangeMasterPasswordOutput{}, err
		}
	}
	if err := vault.ValidateMasterPassword(in.NewMasterPassword); err != nil {
		return ChangeMasterPasswordOutput{}, err
	}

	header, slots, err := a.reader.ReadVaultMetadata(ctx, path)
	if err != nil {
		return ChangeMasterPasswordOutput{}, err
	}

	var (
		vaultKey *secret.Bytes
		prevSlot vault.KeySlot
	)
	if in.UsePasskey {
		vaultKey, _, err = unwrapWithPasskey(ctx, header, slots, in.PasskeySlotSelector, a.passkeys, a.pkUnwrapper)
	} else {
		vaultKey, prevSlot, err = unwrapWithMasterPassword(header, slots, a.unwrapper, in.CurrentMasterPassword)
	}
	if err != nil {
		return ChangeMasterPasswordOutput{}, err
	}
	defer vaultKey.Zero()

	label := strings.TrimSpace(in.Label)
	if label == "" {
		if prevSlot.Kind == vault.SlotKindMasterPassword && prevSlot.Label != "" {
			label = prevSlot.Label
		} else {
			label = vault.DefaultPasswordSlotLabel
		}
	}

	newSlot, err := a.wrapper.WrapMasterPasswordSlot(header, vaultKey, in.NewMasterPassword, label, a.clock.Now().UTC())
	if err != nil {
		return ChangeMasterPasswordOutput{}, err
	}

	if err := a.replacer.ReplaceMasterPasswordSlot(ctx, path, newSlot); err != nil {
		return ChangeMasterPasswordOutput{}, err
	}

	return ChangeMasterPasswordOutput{
		KeySlot: newSlot.Summary(),
	}, nil
}
