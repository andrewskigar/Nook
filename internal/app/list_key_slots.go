package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ListKeySlots is the Usecase Action that lists enrolled Key Slot summaries on an unlocked Vault without exposing salts or wrapped keys.
type ListKeySlots struct{}

// ListKeySlotsOutput carries public KeySlotSummary items safe for display or serialization.
type ListKeySlotsOutput struct {
	Slots []vault.KeySlotSummary
}

// NewListKeySlots constructs a ListKeySlots Action.
func NewListKeySlots() *ListKeySlots {
	return &ListKeySlots{}
}

// Execute loads enrolled Key Slots from session and projects each into a KeySlotSummary.
func (a *ListKeySlots) Execute(ctx context.Context, session VaultSession) (ListKeySlotsOutput, error) {
	if err := ctx.Err(); err != nil {
		return ListKeySlotsOutput{}, err
	}
	if session == nil {
		return ListKeySlotsOutput{}, errors.New("unlocked vault session is required")
	}

	slots, err := session.ListKeySlots(ctx)
	if err != nil {
		return ListKeySlotsOutput{}, err
	}

	summaries := make([]vault.KeySlotSummary, 0, len(slots))
	for _, s := range slots {
		summaries = append(summaries, s.Summary())
	}
	return ListKeySlotsOutput{Slots: summaries}, nil
}
