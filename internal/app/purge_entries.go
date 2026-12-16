package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
)

// ErrPurgeAborted reports that the user declined interactive Purge confirmation.
var ErrPurgeAborted = errors.New("purge aborted by user")

// PurgeEntriesInput targets either a single Trashed Entry via Selector or all Trashed Entries via AllTrashed.
type PurgeEntriesInput struct {
	Selector   string
	AllTrashed bool
	Confirm    func(targets []entry.Metadata) (bool, error)
}

// PurgeEntriesOutput reports the Entry Metadata summaries permanently removed from the Vault.
type PurgeEntriesOutput struct {
	Purged []entry.Metadata
}

// PurgeEntries validates that target Entries are in the Trashed state, optionally seeks confirmation,
// and permanently removes them from the Vault.
func (s *VaultSession) PurgeEntries(ctx context.Context, in PurgeEntriesInput) (PurgeEntriesOutput, error) {
	if err := ctx.Err(); err != nil {
		return PurgeEntriesOutput{}, err
	}
	if s == nil || s.store == nil {
		return PurgeEntriesOutput{}, errNilSession
	}
	if in.AllTrashed && in.Selector != "" {
		return PurgeEntriesOutput{}, errors.New("cannot specify both an Entry selector and --all")
	}
	if !in.AllTrashed && in.Selector == "" {
		return PurgeEntriesOutput{}, entry.ErrEmptySelector
	}

	metas, err := s.store.ListMetadata(ctx)
	if err != nil {
		return PurgeEntriesOutput{}, err
	}

	var targets []entry.Metadata
	if in.AllTrashed {
		targets = entry.FilterMetadata(metas, entry.Filter{Status: entry.StatusTrashed})
		if len(targets) == 0 {
			return PurgeEntriesOutput{}, nil
		}
	} else {
		matched, err := entry.ResolveMetadataSelector(metas, in.Selector)
		if err != nil {
			return PurgeEntriesOutput{}, err
		}
		if err := matched.EnsurePurgeable(); err != nil {
			return PurgeEntriesOutput{}, err
		}
		targets = []entry.Metadata{matched}
	}

	if in.Confirm != nil {
		ok, err := in.Confirm(targets)
		if err != nil {
			return PurgeEntriesOutput{}, err
		}
		if !ok {
			return PurgeEntriesOutput{}, ErrPurgeAborted
		}
	}

	ids := make([]id.UUID, 0, len(targets))
	for _, t := range targets {
		ids = append(ids, t.ID)
	}
	if err := s.store.DeleteEntries(ctx, ids); err != nil {
		return PurgeEntriesOutput{}, err
	}
	return PurgeEntriesOutput{Purged: targets}, nil
}
