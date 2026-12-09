package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// GetEntry is the Usecase Action that resolves a single Entry by UUIDv7, prefix, or Title and decrypts its Secret.
type GetEntry struct{}

// GetEntryInput carries the user-supplied Entry selector (UUIDv7, unique ID prefix, or Title).
type GetEntryInput struct {
	Selector string
}

// GetEntryOutput holds the rehydrated Entry (callers must invoke Entry.Zero() when finished).
type GetEntryOutput struct {
	Entry *entry.Entry
}

// NewGetEntry constructs a GetEntry Action.
func NewGetEntry() *GetEntry {
	return &GetEntry{}
}

// Execute resolves Entry Metadata without touching Secrets, then decrypts only the single matched Entry's Secret.
func (a *GetEntry) Execute(ctx context.Context, session VaultSession, in GetEntryInput) (GetEntryOutput, error) {
	if err := ctx.Err(); err != nil {
		return GetEntryOutput{}, err
	}
	if session == nil {
		return GetEntryOutput{}, errors.New("unlocked vault session is required")
	}

	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return GetEntryOutput{}, err
	}

	matchedMeta, err := entry.ResolveMetadataSelector(metas, in.Selector)
	if err != nil {
		return GetEntryOutput{}, err
	}
	if err := matchedMeta.EnsureSecretReadable(); err != nil {
		return GetEntryOutput{}, err
	}

	sec, err := session.LoadSecret(ctx, matchedMeta.ID)
	if err != nil {
		return GetEntryOutput{}, err
	}

	rehydrated, err := entry.Rehydrate(matchedMeta, sec)
	if err != nil {
		sec.Zero()
		return GetEntryOutput{}, err
	}

	return GetEntryOutput{
		Entry: rehydrated,
	}, nil
}
