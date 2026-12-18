package app

import (
	"context"
	"fmt"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// GetEntryInput names an Entry by UUIDv7, unique ID prefix, or Title, and says whether its Rotation History is wanted.
type GetEntryInput struct {
	Selector       string
	IncludeHistory bool
}

// GetEntryOutput is a read-only view of one decrypted Entry. Callers must invoke Zero() when finished, after which
// the sensitive Secret Fields are empty.
type GetEntryOutput struct {
	Metadata entry.Metadata
	// Fields holds the Secret Fields as of the session's clock. Its History is set only when the input asked for it.
	Fields secret.FieldSet

	source *entry.Entry
}

// Zero wipes the decrypted Secret behind Fields.
func (o *GetEntryOutput) Zero() {
	if o == nil {
		return
	}
	o.source.Zero()
}

// GetEntry resolves a single Active or Archived Entry against Entry Metadata only, then decrypts only that Entry's Secret.
// Asking for Rotation History of a Kind that does not keep it reports entry.ErrKindMismatch.
func (s *VaultSession) GetEntry(ctx context.Context, in GetEntryInput) (GetEntryOutput, error) {
	e, err := s.read(ctx, func(r VaultReader) (*entry.Entry, error) {
		meta, err := resolveReadable(ctx, r, in.Selector)
		if err != nil {
			return nil, err
		}
		return r.OpenEntry(ctx, meta)
	})
	if err != nil {
		return GetEntryOutput{}, err
	}

	fields := e.Secret.Fields(s.clock.Now().UTC())
	if !in.IncludeHistory {
		fields.History = nil
	} else if !fields.KeepsHistory {
		e.Zero()
		return GetEntryOutput{}, fmt.Errorf("%w: rotation history is not supported for %q entries", entry.ErrKindMismatch, e.Metadata.Kind)
	}
	return GetEntryOutput{Metadata: e.Metadata, Fields: fields, source: e}, nil
}
