package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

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

// AddPasskeySlot authenticates the Unlock Credential, registers a PRF Passkey, wraps the Vault Key,
// and appends the new Key Slot.
func (n *Nook) AddPasskeySlot(ctx context.Context, in AddPasskeySlotInput) (AddPasskeySlotOutput, error) {
	defer zeroCredential(in.Credential)

	if n == nil {
		return AddPasskeySlotOutput{}, errors.New("nook application is not configured")
	}

	unlocked, err := n.auth.authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return AddPasskeySlotOutput{}, err
	}
	defer unlocked.zero()

	newSlot, err := enrollPasskeyKeySlot(
		ctx,
		unlocked.header,
		unlocked.vaultKey,
		in.Label,
		n.passkeys,
		n.crypto,
		n.entropy,
		n.clock.Now().UTC(),
	)
	if err != nil {
		return AddPasskeySlotOutput{}, err
	}

	if err := n.store.AddKeySlot(ctx, unlocked.path, newSlot); err != nil {
		return AddPasskeySlotOutput{}, err
	}

	return AddPasskeySlotOutput{
		KeySlot: newSlot.Summary(),
	}, nil
}
