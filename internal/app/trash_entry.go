package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// TrashEntry transitions an Active or Archived Entry to Trashed without decrypting its Secret.
func (s *VaultSession) TrashEntry(ctx context.Context, in TransitionEntryInput) (entry.Metadata, error) {
	return s.transitionEntry(ctx, in, (*entry.Metadata).Trash)
}
