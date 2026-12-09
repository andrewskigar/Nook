package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// DeleteEntry is the Usecase Action that transitions an Active or Archived Entry to Trashed without destroying its encrypted record.
type DeleteEntry struct {
	clock Clock
}

// DeleteEntryInput specifies the selector of the Entry to move to Trashed.
type DeleteEntryInput struct {
	Selector string
}

// DeleteEntryOutput reports the updated Entry Metadata.
type DeleteEntryOutput struct {
	Metadata entry.Metadata
}

// NewDeleteEntry constructs a DeleteEntry Action bound to clock.
func NewDeleteEntry(clock Clock) *DeleteEntry {
	if clock == nil {
		clock = SystemClock{}
	}
	return &DeleteEntry{clock: clock}
}

// Execute resolves the target Entry Metadata, transitions it to Trashed, and persists the updated Metadata.
func (a *DeleteEntry) Execute(ctx context.Context, session VaultSession, in DeleteEntryInput) (DeleteEntryOutput, error) {
	if err := ctx.Err(); err != nil {
		return DeleteEntryOutput{}, err
	}
	if session == nil {
		return DeleteEntryOutput{}, errors.New("unlocked vault session is required")
	}

	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return DeleteEntryOutput{}, err
	}
	matched, err := entry.ResolveMetadataSelector(metas, in.Selector)
	if err != nil {
		return DeleteEntryOutput{}, err
	}
	if err := matched.Trash(a.clock.Now().UTC()); err != nil {
		return DeleteEntryOutput{}, err
	}
	if err := session.SaveMetadata(ctx, matched); err != nil {
		return DeleteEntryOutput{}, err
	}
	return DeleteEntryOutput{Metadata: matched}, nil
}
