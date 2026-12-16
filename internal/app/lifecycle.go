package app

import (
	"context"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// ArchiveEntry transitions an Active Entry to Archived without decrypting its Secret.
func (s *VaultSession) ArchiveEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	return s.transitionEntry(ctx, selector, (*entry.Metadata).Archive)
}

// TrashEntry transitions an Active or Archived Entry to Trashed without decrypting its Secret.
func (s *VaultSession) TrashEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	return s.transitionEntry(ctx, selector, (*entry.Metadata).Trash)
}

// RestoreEntry transitions an Archived or Trashed Entry back to Active without decrypting its Secret.
func (s *VaultSession) RestoreEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	return s.transitionEntry(ctx, selector, (*entry.Metadata).Restore)
}

func (s *VaultSession) transitionEntry(
	ctx context.Context,
	selector string,
	transition func(meta *entry.Metadata, now time.Time) error,
) (entry.Metadata, error) {
	if err := ctx.Err(); err != nil {
		return entry.Metadata{}, err
	}
	if s == nil || s.store == nil {
		return entry.Metadata{}, errNilSession
	}

	metas, err := s.store.ListMetadata(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	matched, err := entry.ResolveMetadataSelector(metas, selector)
	if err != nil {
		return entry.Metadata{}, err
	}
	if err := transition(&matched, s.clock.Now().UTC()); err != nil {
		return entry.Metadata{}, err
	}
	if err := s.store.SaveMetadata(ctx, matched); err != nil {
		return entry.Metadata{}, err
	}
	return matched, nil
}
