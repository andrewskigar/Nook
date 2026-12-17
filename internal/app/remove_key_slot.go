package app

import (
	"context"
	"errors"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ErrKeySlotRemovalAborted reports that the user declined interactive Key Slot removal confirmation.
var ErrKeySlotRemovalAborted = errors.New("key slot removal aborted by user")

// RemoveKeySlotInput specifies the target Key Slot selector and optional interactive confirmation callback.
type RemoveKeySlotInput struct {
	Selector string
	Confirm  func(target vault.KeySlotSummary) (bool, error)
}

// Validate reports whether the request names a Key Slot, before any Vault access.
func (in RemoveKeySlotInput) Validate() error {
	if strings.TrimSpace(in.Selector) == "" {
		return vault.ErrEmptyKeySlotSelector
	}
	return nil
}

// RemoveKeySlot resolves the target Key Slot, verifies removing it will not lock the Vault,
// seeks confirmation if configured, and removes it.
func (s *VaultSession) RemoveKeySlot(ctx context.Context, in RemoveKeySlotInput) (vault.KeySlotSummary, error) {
	if err := in.Validate(); err != nil {
		return vault.KeySlotSummary{}, err
	}
	slots, err := s.read(ctx, func(r vaultReader) ([]vault.KeySlot, error) {
		return r.ListKeySlots(ctx)
	})
	if err != nil {
		return vault.KeySlotSummary{}, err
	}

	matched, err := vault.ResolveKeySlotSelector(slots, in.Selector)
	if err != nil {
		return vault.KeySlotSummary{}, err
	}
	if err := vault.EnsureCanRemoveSlot(slots, matched.ID); err != nil {
		return vault.KeySlotSummary{}, err
	}

	summary := matched.Summary()
	if in.Confirm != nil {
		ok, err := in.Confirm(summary)
		if err != nil {
			return vault.KeySlotSummary{}, err
		}
		if !ok {
			return vault.KeySlotSummary{}, ErrKeySlotRemovalAborted
		}
	}

	if err := s.unlocked().removeKeySlot(ctx, matched.ID); err != nil {
		return vault.KeySlotSummary{}, err
	}
	return summary, nil
}
