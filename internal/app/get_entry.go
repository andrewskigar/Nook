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

	matchedMeta, err := resolveReadableMetadata(ctx, session, in.Selector)
	if err != nil {
		return GetEntryOutput{}, err
	}

	rehydrated, err := loadEntry(ctx, session, matchedMeta)
	if err != nil {
		return GetEntryOutput{}, err
	}

	return GetEntryOutput{
		Entry: rehydrated,
	}, nil
}

// resolveReadableMetadata resolves an Entry selector against Entry Metadata only (no Secret is decrypted)
// and enforces the secret-readability rule (Active and Archived allowed, Trashed rejected).
func resolveReadableMetadata(ctx context.Context, session VaultSession, selector string) (entry.Metadata, error) {
	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	matchedMeta, err := entry.ResolveMetadataSelector(metas, selector)
	if err != nil {
		return entry.Metadata{}, err
	}
	if err := matchedMeta.EnsureSecretReadable(); err != nil {
		return entry.Metadata{}, err
	}
	return matchedMeta, nil
}

// loadEntry decrypts the single Secret belonging to meta and rehydrates the Entry (callers must invoke Entry.Zero()).
func loadEntry(ctx context.Context, session VaultSession, meta entry.Metadata) (*entry.Entry, error) {
	sec, err := session.LoadSecret(ctx, meta.ID)
	if err != nil {
		return nil, err
	}
	rehydrated, err := entry.Rehydrate(meta, sec)
	if err != nil {
		sec.Zero()
		return nil, err
	}
	return rehydrated, nil
}
