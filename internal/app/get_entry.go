package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// GetEntry resolves a single Entry by UUIDv7, prefix, or Title against Entry Metadata only,
// then decrypts only that matched Entry's Secret. Callers must invoke Entry.Zero() when finished.
func (s *VaultSession) GetEntry(ctx context.Context, selector string) (*entry.Entry, error) {
	return s.read(ctx, func(r vaultReader) (*entry.Entry, error) {
		meta, err := resolveReadable(ctx, r, selector)
		if err != nil {
			return nil, err
		}
		return r.OpenEntry(ctx, meta)
	})
}
