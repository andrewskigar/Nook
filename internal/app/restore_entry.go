package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// RestoreEntry transitions an Archived or Trashed Entry back to Active without decrypting its Secret.
func (s *VaultSession) RestoreEntry(ctx context.Context, in TransitionEntryInput) (entry.Metadata, error) {
	return s.transitionEntry(ctx, in, (*entry.Metadata).Restore)
}
