package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// ListEntries is the Usecase Action that lists and filters Entry Metadata without decrypting any Secret ciphertexts.
type ListEntries struct{}

// ListEntriesInput holds the domain Filter applied to unlocked Entry Metadata.
type ListEntriesInput struct {
	Filter entry.Filter
}

// ListEntriesOutput holds the matching Entry Metadata summaries.
type ListEntriesOutput struct {
	Entries []entry.Metadata
}

// NewListEntries constructs a ListEntries Action.
func NewListEntries() *ListEntries {
	return &ListEntries{}
}

// Execute loads Entry Metadata from session and returns all summaries matching in.Filter.
func (a *ListEntries) Execute(ctx context.Context, session VaultSession, in ListEntriesInput) (ListEntriesOutput, error) {
	if err := ctx.Err(); err != nil {
		return ListEntriesOutput{}, err
	}
	if session == nil {
		return ListEntriesOutput{}, errors.New("unlocked vault session is required")
	}
	if err := in.Filter.Validate(); err != nil {
		return ListEntriesOutput{}, err
	}

	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return ListEntriesOutput{}, err
	}

	return ListEntriesOutput{
		Entries: entry.FilterMetadata(metas, in.Filter),
	}, nil
}
