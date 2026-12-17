package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ListKeySlots loads enrolled Key Slots from the unlocked Vault and projects each into a public KeySlotSummary.
func (s *VaultSession) ListKeySlots(ctx context.Context) ([]vault.KeySlotSummary, error) {
	slots, err := s.read(ctx, func(r vaultReader) ([]vault.KeySlot, error) {
		return r.ListKeySlots(ctx)
	})
	if err != nil {
		return nil, err
	}

	summaries := make([]vault.KeySlotSummary, 0, len(slots))
	for _, slot := range slots {
		summaries = append(summaries, slot.Summary())
	}
	return summaries, nil
}
