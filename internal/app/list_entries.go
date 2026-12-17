package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// ListEntries loads Entry Metadata without decrypting any Secret ciphertexts and returns summaries matching filter.
func (s *VaultSession) ListEntries(ctx context.Context, filter entry.Filter) ([]entry.Metadata, error) {
	if err := filter.Validate(); err != nil {
		return nil, err
	}
	metas, err := s.read(ctx, func(r vaultReader) ([]entry.Metadata, error) {
		return r.ListMetadata(ctx)
	})
	if err != nil {
		return nil, err
	}
	return entry.FilterMetadata(metas, filter), nil
}
