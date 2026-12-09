package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// RestoreEntry is the Usecase Action that transitions an Archived or Trashed Entry back to Active.
type RestoreEntry struct {
	clock Clock
}

// RestoreEntryInput specifies the selector of the Archived or Trashed Entry to Restore.
type RestoreEntryInput struct {
	Selector string
}

// RestoreEntryOutput reports the Restored Active Entry Metadata.
type RestoreEntryOutput struct {
	Metadata entry.Metadata
}

// NewRestoreEntry constructs a RestoreEntry Action bound to clock.
func NewRestoreEntry(clock Clock) *RestoreEntry {
	if clock == nil {
		clock = SystemClock{}
	}
	return &RestoreEntry{clock: clock}
}

// Execute resolves the target Entry Metadata, Restores it to Active, and persists the updated Metadata.
func (a *RestoreEntry) Execute(ctx context.Context, session VaultSession, in RestoreEntryInput) (RestoreEntryOutput, error) {
	if err := ctx.Err(); err != nil {
		return RestoreEntryOutput{}, err
	}
	if session == nil {
		return RestoreEntryOutput{}, errors.New("unlocked vault session is required")
	}

	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return RestoreEntryOutput{}, err
	}
	matched, err := entry.ResolveMetadataSelector(metas, in.Selector)
	if err != nil {
		return RestoreEntryOutput{}, err
	}
	if err := matched.Restore(a.clock.Now().UTC()); err != nil {
		return RestoreEntryOutput{}, err
	}
	if err := session.SaveMetadata(ctx, matched); err != nil {
		return RestoreEntryOutput{}, err
	}
	return RestoreEntryOutput{Metadata: matched}, nil
}
