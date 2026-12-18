package app

import (
	"context"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// TransitionEntryInput names the Entry to Archive, Trash, or Restore by UUIDv7, unique ID prefix, or Title.
type TransitionEntryInput struct {
	Selector string
}

// transitionEntry applies one lifecycle transition inside a write transaction, saving Entry Metadata only.
func (s *VaultSession) transitionEntry(
	ctx context.Context,
	in TransitionEntryInput,
	transition func(meta *entry.Metadata, now time.Time) error,
) (entry.Metadata, error) {
	return s.write(ctx, func(w VaultWriter) (entry.Metadata, error) {
		metas, err := w.ListMetadata(ctx)
		if err != nil {
			return entry.Metadata{}, err
		}
		now := s.clock.Now().UTC()
		// Trying the transition on a copy tells which of several matching Entries it applies to.
		meta, err := entry.ResolveMetadataSelector(metas, in.Selector, func(m entry.Metadata) error { return transition(&m, now) })
		if err != nil {
			return entry.Metadata{}, err
		}
		if err := transition(&meta, now); err != nil {
			return entry.Metadata{}, err
		}
		return meta, w.SaveMetadata(ctx, meta)
	})
}
