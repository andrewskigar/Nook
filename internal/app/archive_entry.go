package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// ArchiveEntry transitions an Active Entry to Archived without decrypting its Secret.
func (s *VaultSession) ArchiveEntry(ctx context.Context, in TransitionEntryInput) (entry.Metadata, error) {
	return s.transitionEntry(ctx, in, (*entry.Metadata).Archive)
}
