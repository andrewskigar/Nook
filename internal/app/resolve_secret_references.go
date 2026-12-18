package app

import (
	"context"
	"fmt"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// SecretReferenceBinding pairs a caller-chosen variable name with a parsed SecretReference.
type SecretReferenceBinding struct {
	Name      string
	Reference entry.SecretReference
}

// ResolveSecretReferencesInput lists the Secret References to resolve, in output order.
type ResolveSecretReferencesInput struct {
	Bindings []SecretReferenceBinding
}

// ResolvedSecretBinding holds one resolved Secret Reference value and its sensitivity / expiry state.
type ResolvedSecretBinding struct {
	Name       string
	EntryID    id.UUID
	EntryTitle string
	Value      *secret.Bytes
	Sensitive  bool
	Expired    bool
	ExpiresAt  *time.Time
}

// ResolveSecretReferencesOutput holds all resolved bindings (callers must call Zero() when finished).
type ResolveSecretReferencesOutput struct {
	Bindings []ResolvedSecretBinding
}

// Zero wipes every resolved value buffer in memory.
func (o *ResolveSecretReferencesOutput) Zero() {
	if o == nil {
		return
	}
	for i := range o.Bindings {
		o.Bindings[i].Value.Zero()
	}
}

// ResolveSecretReferences resolves every Secret Reference against Active Entries only (per ADR-0004), loading each
// unique referenced Entry at most once and zeroing all intermediate Entry buffers before returning.
func (s *VaultSession) ResolveSecretReferences(ctx context.Context, in ResolveSecretReferencesInput) (ResolveSecretReferencesOutput, error) {
	return s.read(ctx, func(r VaultReader) (ResolveSecretReferencesOutput, error) {
		if len(in.Bindings) == 0 {
			return ResolveSecretReferencesOutput{}, nil
		}
		return resolveReferences(ctx, r, in.Bindings, s.clock.Now().UTC())
	})
}

func resolveReferences(
	ctx context.Context,
	r VaultReader,
	bindings []SecretReferenceBinding,
	now time.Time,
) (ResolveSecretReferencesOutput, error) {
	metas, err := r.ListMetadata(ctx)
	if err != nil {
		return ResolveSecretReferencesOutput{}, err
	}

	matched := make([]entry.Metadata, len(bindings))
	for i, b := range bindings {
		meta, err := entry.ResolveMetadataSelector(metas, b.Reference.Selector, entry.Metadata.EnsureReferenceable)
		if err != nil {
			return ResolveSecretReferencesOutput{}, fmt.Errorf("resolve %s (%s): %w", b.Name, b.Reference, err)
		}
		matched[i] = meta
	}

	loaded := make(map[id.UUID]*entry.Entry, len(matched))
	defer func() {
		for _, e := range loaded {
			e.Zero()
		}
	}()

	for _, meta := range matched {
		if _, ok := loaded[meta.ID]; ok {
			continue
		}
		e, err := r.OpenEntry(ctx, meta)
		if err != nil {
			return ResolveSecretReferencesOutput{}, err
		}
		loaded[meta.ID] = e
	}

	out := ResolveSecretReferencesOutput{
		Bindings: make([]ResolvedSecretBinding, 0, len(bindings)),
	}

	for i, b := range bindings {
		ent := loaded[matched[i].ID]
		fields := ent.Secret.Fields(now)

		field, err := ent.Metadata.SelectField(fields, b.Reference.Field)
		if err != nil {
			out.Zero()
			return ResolveSecretReferencesOutput{}, fmt.Errorf("resolve %s (%s): %w", b.Name, b.Reference, err)
		}

		expiresAt, expired := fields.ExpiredAt()

		out.Bindings = append(out.Bindings, ResolvedSecretBinding{
			Name:       b.Name,
			EntryID:    ent.Metadata.ID,
			EntryTitle: ent.Metadata.Title,
			Value:      secret.TakeBytes(field.CloneBytes()),
			Sensitive:  field.IsSensitive(),
			Expired:    expired,
			ExpiresAt:  expiresAt,
		})
	}

	return out, nil
}
