package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

// AddPasskeySlotInput carries the Vault path, the Unlock Credential proving access, and the new slot label.
type AddPasskeySlotInput struct {
	Path       string
	Credential UnlockCredential
	Label      string
}

// AddPasskeySlot authenticates the Unlock Credential, registers a PRF Passkey, wraps the Vault Key,
// and appends the new Key Slot.
func (n *Nook) AddPasskeySlot(ctx context.Context, in AddPasskeySlotInput) (vault.KeySlotSummary, error) {
	defer zeroCredential(in.Credential)

	unlocked, err := n.authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return vault.KeySlotSummary{}, err
	}
	defer unlocked.zero()

	newSlot, err := n.enrollPasskeyKeySlot(ctx, unlocked.header, unlocked.vaultKey, in.Label, n.clock.Now().UTC())
	if err != nil {
		return vault.KeySlotSummary{}, err
	}

	if err := n.store.AddKeySlot(ctx, unlocked.path, newSlot); err != nil {
		return vault.KeySlotSummary{}, err
	}

	return newSlot.Summary(), nil
}
