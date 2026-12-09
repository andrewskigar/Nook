package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// ArchiveEntry is the Usecase Action that transitions an Active Entry to Archived without decrypting its Secret.
type ArchiveEntry struct {
	clock Clock
}

// ArchiveEntryInput specifies the selector of the Active Entry to archive.
type ArchiveEntryInput struct {
	Selector string
}

// ArchiveEntryOutput reports the updated Entry Metadata.
type ArchiveEntryOutput struct {
	Metadata entry.Metadata
}

// NewArchiveEntry constructs an ArchiveEntry Action bound to clock.
func NewArchiveEntry(clock Clock) *ArchiveEntry {
	if clock == nil {
		clock = SystemClock{}
	}
	return &ArchiveEntry{clock: clock}
}

// Execute resolves the target Entry Metadata, transitions it to Archived, and persists the updated Metadata.
func (a *ArchiveEntry) Execute(ctx context.Context, session VaultSession, in ArchiveEntryInput) (ArchiveEntryOutput, error) {
	if err := ctx.Err(); err != nil {
		return ArchiveEntryOutput{}, err
	}
	if session == nil {
		return ArchiveEntryOutput{}, errors.New("unlocked vault session is required")
	}

	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return ArchiveEntryOutput{}, err
	}
	matched, err := entry.ResolveMetadataSelector(metas, in.Selector)
	if err != nil {
		return ArchiveEntryOutput{}, err
	}
	if err := matched.Archive(a.clock.Now().UTC()); err != nil {
		return ArchiveEntryOutput{}, err
	}
	if err := session.SaveMetadata(ctx, matched); err != nil {
		return ArchiveEntryOutput{}, err
	}
	return ArchiveEntryOutput{Metadata: matched}, nil
}
