package app

import (
	"context"
	"errors"
	"strings"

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

// Validate reports whether the request names exactly one kind of target, before any Vault access.
func (in PurgeEntriesInput) Validate() error {
	hasSelector := strings.TrimSpace(in.Selector) != ""
	if in.AllTrashed && hasSelector {
		return errors.New("cannot specify both an Entry selector and all-trashed mode")
	}
	if !in.AllTrashed && !hasSelector {
		return entry.ErrEmptySelector
	}
	return nil
}

// PurgeEntries validates that target Entries are in the Trashed state, optionally seeks confirmation,
// then re-verifies inside an IMMEDIATE write transaction before permanently removing them from the Vault.
func (s *VaultSession) PurgeEntries(ctx context.Context, in PurgeEntriesInput) ([]entry.Metadata, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	metas, err := s.read(ctx, func(r vaultReader) ([]entry.Metadata, error) {
		return r.ListMetadata(ctx)
	})
	if err != nil {
		return nil, err
	}
	targets, err := in.selectTargets(metas)
	if err != nil || len(targets) == 0 {
		return nil, err
	}

	if in.Confirm != nil {
		ok, err := in.Confirm(targets)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrPurgeAborted
		}
	}

	return s.write(ctx, func(w vaultWriter) ([]entry.Metadata, error) {
		return in.purge(ctx, w, targets)
	})
}

func (in PurgeEntriesInput) selectTargets(metas []entry.Metadata) ([]entry.Metadata, error) {
	if in.AllTrashed {
		return entry.FilterMetadata(metas, entry.Filter{Status: entry.StatusTrashed}), nil
	}
	matched, err := entry.ResolveMetadataSelector(metas, in.Selector)
	if err != nil {
		return nil, err
	}
	if err := matched.EnsurePurgeable(); err != nil {
		return nil, err
	}
	return []entry.Metadata{matched}, nil
}

// purge deletes targets that are still Trashed. An Entry another session already Purged is skipped when purging all
// Trashed Entries; one Restored since confirmation aborts the whole Purge.
func (in PurgeEntriesInput) purge(ctx context.Context, w vaultWriter, targets []entry.Metadata) ([]entry.Metadata, error) {
	purged := make([]entry.Metadata, 0, len(targets))
	ids := make([]id.UUID, 0, len(targets))
	for _, target := range targets {
		fresh, err := w.LoadMetadata(ctx, target.ID)
		if in.AllTrashed && errors.Is(err, entry.ErrEntryNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := fresh.EnsurePurgeable(); err != nil {
			return nil, err
		}
		purged = append(purged, fresh)
		ids = append(ids, fresh.ID)
	}
	if len(ids) == 0 {
		return purged, nil
	}
	return purged, w.DeleteEntries(ctx, ids)
}
