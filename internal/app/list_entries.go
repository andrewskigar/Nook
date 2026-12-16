package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// ListEntries loads Entry Metadata without decrypting any Secret ciphertexts and returns summaries matching filter.
func (s *VaultSession) ListEntries(ctx context.Context, filter entry.Filter) ([]entry.Metadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.store == nil {
		return nil, errNilSession
	}
	if err := filter.Validate(); err != nil {
		return nil, err
	}

	metas, err := s.store.ListMetadata(ctx)
	if err != nil {
		return nil, err
	}

	return entry.FilterMetadata(metas, filter), nil
}
