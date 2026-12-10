package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

// AddPasskeySlot is the Usecase Action that unlocks a Vault's 256-bit Vault Key and enrolls a new Passkey Key Slot.
type AddPasskeySlot struct {
	auth      *VaultKeyAuthenticator
	adder     KeySlotAdder
	pkWrapper PasskeySlotWrapper
	passkeys  PasskeyProvider
	entropy   EntropySource
	clock     Clock
}

// AddPasskeySlotInput carries the Vault path, the Unlock Credential proving access, and the new slot label.
type AddPasskeySlotInput struct {
	Path       string
	Credential UnlockCredential
	Label      string
}

// AddPasskeySlotOutput reports the newly enrolled Passkey Key Slot summary.
type AddPasskeySlotOutput struct {
	KeySlot vault.KeySlotSummary
}

// NewAddPasskeySlot constructs an AddPasskeySlot Action from narrow consumer-defined ports.
func NewAddPasskeySlot(
	auth *VaultKeyAuthenticator,
	adder KeySlotAdder,
	pkWrapper PasskeySlotWrapper,
	passkeys PasskeyProvider,
	entropy EntropySource,
	clock Clock,
) *AddPasskeySlot {
	if clock == nil {
		clock = SystemClock{}
	}
	return &AddPasskeySlot{
		auth:      auth,
		adder:     adder,
		pkWrapper: pkWrapper,
		passkeys:  passkeys,
		entropy:   entropy,
		clock:     clock,
	}
}

// Execute authenticates the Unlock Credential, registers a PRF Passkey, wraps the Vault Key, and appends the new Key Slot.
func (a *AddPasskeySlot) Execute(ctx context.Context, in AddPasskeySlotInput) (AddPasskeySlotOutput, error) {
	defer zeroCredential(in.Credential)

	unlocked, err := a.auth.Authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return AddPasskeySlotOutput{}, err
	}
	defer unlocked.Zero()

	newSlot, err := enrollPasskeyKeySlot(
		ctx,
		unlocked.Header,
		unlocked.VaultKey,
		in.Label,
		a.passkeys,
		a.pkWrapper,
		a.entropy,
		a.clock.Now().UTC(),
	)
	if err != nil {
		return AddPasskeySlotOutput{}, err
	}

	if err := a.adder.AddKeySlot(ctx, unlocked.Path, newSlot); err != nil {
		return AddPasskeySlotOutput{}, err
	}

	return AddPasskeySlotOutput{
		KeySlot: newSlot.Summary(),
	}, nil
}
