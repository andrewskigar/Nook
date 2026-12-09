package app

import (
	"context"
	"errors"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// AddPasskeySlot is the Usecase Action that unlocks a Vault's 256-bit Vault Key and enrolls a new Passkey Key Slot.
type AddPasskeySlot struct {
	reader      VaultMetadataReader
	adder       KeySlotAdder
	pwUnwrapper PasswordSlotUnwrapper
	pkUnwrapper PasskeySlotUnwrapper
	pkWrapper   PasskeySlotWrapper
	passkeys    PasskeyProvider
	entropy     EntropySource
	clock       Clock
}

// AddPasskeySlotInput carries the Vault path, current unlock credential (Master Password or existing Passkey), and new slot label.
type AddPasskeySlotInput struct {
	Path                string
	MasterPassword      *secret.Bytes
	UsePasskey          bool
	PasskeySlotSelector string
	Label               string
}

// AddPasskeySlotOutput reports the newly enrolled Passkey Key Slot summary.
type AddPasskeySlotOutput struct {
	KeySlot vault.KeySlotSummary
}

// NewAddPasskeySlot constructs an AddPasskeySlot Action from narrow consumer-defined ports.
func NewAddPasskeySlot(
	reader VaultMetadataReader,
	adder KeySlotAdder,
	pwUnwrapper PasswordSlotUnwrapper,
	pkUnwrapper PasskeySlotUnwrapper,
	pkWrapper PasskeySlotWrapper,
	passkeys PasskeyProvider,
	entropy EntropySource,
	clock Clock,
) *AddPasskeySlot {
	if clock == nil {
		clock = SystemClock{}
	}
	return &AddPasskeySlot{
		reader:      reader,
		adder:       adder,
		pwUnwrapper: pwUnwrapper,
		pkUnwrapper: pkUnwrapper,
		pkWrapper:   pkWrapper,
		passkeys:    passkeys,
		entropy:     entropy,
		clock:       clock,
	}
}

// Execute authenticates the existing Vault credential, registers a PRF Passkey, wraps the Vault Key, and appends the new Key Slot.
func (a *AddPasskeySlot) Execute(ctx context.Context, in AddPasskeySlotInput) (AddPasskeySlotOutput, error) {
	defer in.MasterPassword.Zero()

	if err := ctx.Err(); err != nil {
		return AddPasskeySlotOutput{}, err
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return AddPasskeySlotOutput{}, errors.New("vault path is required")
	}
	if !in.UsePasskey {
		if err := vault.ValidateMasterPassword(in.MasterPassword); err != nil {
			return AddPasskeySlotOutput{}, err
		}
	}

	header, slots, err := a.reader.ReadVaultMetadata(ctx, path)
	if err != nil {
		return AddPasskeySlotOutput{}, err
	}

	var vaultKey *secret.Bytes
	if in.UsePasskey {
		vaultKey, _, err = unwrapWithPasskey(ctx, header, slots, in.PasskeySlotSelector, a.passkeys, a.pkUnwrapper)
	} else {
		vaultKey, _, err = unwrapWithMasterPassword(header, slots, a.pwUnwrapper, in.MasterPassword)
	}
	if err != nil {
		return AddPasskeySlotOutput{}, err
	}
	defer vaultKey.Zero()

	newSlot, err := enrollPasskeyKeySlot(
		ctx,
		header,
		vaultKey,
		in.Label,
		a.passkeys,
		a.pkWrapper,
		a.entropy,
		a.clock.Now().UTC(),
	)
	if err != nil {
		return AddPasskeySlotOutput{}, err
	}

	if err := a.adder.AddKeySlot(ctx, path, newSlot); err != nil {
		return AddPasskeySlotOutput{}, err
	}

	return AddPasskeySlotOutput{
		KeySlot: newSlot.Summary(),
	}, nil
}
