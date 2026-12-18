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
// seeks confirmation if configured, then re-verifies inside an IMMEDIATE write transaction before removing it.
func (s *VaultSession) RemoveKeySlot(ctx context.Context, in RemoveKeySlotInput) (vault.KeySlotSummary, error) {
	if err := in.Validate(); err != nil {
		return vault.KeySlotSummary{}, err
	}
	slots, err := s.read(ctx, func(r VaultReader) ([]vault.KeySlot, error) {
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

	return s.write(ctx, func(w VaultWriter) (vault.KeySlotSummary, error) {
		// Another session may have removed a Key Slot while the user was deciding.
		slots, err := w.ListKeySlots(ctx)
		if err != nil {
			return vault.KeySlotSummary{}, err
		}
		if err := vault.EnsureCanRemoveSlot(slots, matched.ID); err != nil {
			return vault.KeySlotSummary{}, err
		}
		return summary, w.DeleteKeySlot(ctx, matched.ID)
	})
}
