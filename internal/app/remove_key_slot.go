package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ErrKeySlotRemovalAborted reports that the user declined interactive Key Slot removal confirmation.
var ErrKeySlotRemovalAborted = errors.New("key slot removal aborted by user")

// RemoveKeySlot is the Usecase Action that revokes a Key Slot while enforcing the last-slot lockout invariant.
type RemoveKeySlot struct{}

// RemoveKeySlotInput specifies the target Key Slot selector and optional interactive confirmation callback.
type RemoveKeySlotInput struct {
	Selector string
	Confirm  func(target vault.KeySlotSummary) (bool, error)
}

// RemoveKeySlotOutput reports the revoked Key Slot summary.
type RemoveKeySlotOutput struct {
	Removed vault.KeySlotSummary
}

// NewRemoveKeySlot constructs a RemoveKeySlot Action.
func NewRemoveKeySlot() *RemoveKeySlot {
	return &RemoveKeySlot{}
}

// Execute resolves the target Key Slot, verifies removing it will not lock the Vault, seeks confirmation if configured, and removes it.
func (a *RemoveKeySlot) Execute(ctx context.Context, session VaultSession, in RemoveKeySlotInput) (RemoveKeySlotOutput, error) {
	if err := ctx.Err(); err != nil {
		return RemoveKeySlotOutput{}, err
	}
	if session == nil {
		return RemoveKeySlotOutput{}, errors.New("unlocked vault session is required")
	}

	slots, err := session.ListKeySlots(ctx)
	if err != nil {
		return RemoveKeySlotOutput{}, err
	}

	matched, err := vault.ResolveKeySlotSelector(slots, in.Selector)
	if err != nil {
		return RemoveKeySlotOutput{}, err
	}
	if err := vault.EnsureCanRemoveSlot(slots, matched.ID); err != nil {
		return RemoveKeySlotOutput{}, err
	}

	summary := matched.Summary()
	if in.Confirm != nil {
		ok, err := in.Confirm(summary)
		if err != nil {
			return RemoveKeySlotOutput{}, err
		}
		if !ok {
			return RemoveKeySlotOutput{}, ErrKeySlotRemovalAborted
		}
	}

	if err := session.RemoveKeySlot(ctx, matched.ID); err != nil {
		return RemoveKeySlotOutput{}, err
	}

	return RemoveKeySlotOutput{
		Removed: summary,
	}, nil
}
