package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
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
	return s.read(ctx, func(r vaultReader) (ResolveSecretReferencesOutput, error) {
		if len(in.Bindings) == 0 {
			return ResolveSecretReferencesOutput{}, nil
		}
		return resolveReferences(ctx, r, in.Bindings, s.clock.Now().UTC())
	})
}

func resolveReferences(
	ctx context.Context,
	r vaultReader,
	bindings []SecretReferenceBinding,
	now time.Time,
) (ResolveSecretReferencesOutput, error) {
	allMetas, err := r.ListMetadata(ctx)
	if err != nil {
		return ResolveSecretReferencesOutput{}, err
	}

	activeMetas := make([]entry.Metadata, 0, len(allMetas))
	for _, m := range allMetas {
		if m.Status == entry.StatusActive {
			activeMetas = append(activeMetas, m)
		}
	}

	matched := make([]entry.Metadata, len(bindings))
	for i, b := range bindings {
		meta, err := entry.ResolveMetadataSelector(activeMetas, b.Reference.Selector)
		if err != nil {
			if errors.Is(err, entry.ErrEntryNotFound) {
				nonActive, nonActiveErr := entry.ResolveMetadataSelector(allMetas, b.Reference.Selector)
				if nonActiveErr == nil && nonActive.Status != entry.StatusActive {
					return ResolveSecretReferencesOutput{}, fmt.Errorf(
						"resolve %s (%s): %w: entry %q has status %q",
						b.Name, b.Reference, entry.ErrInactiveSecretReference, nonActive.Title, nonActive.Status,
					)
				}
				if _, ambiguous := errors.AsType[*entry.AmbiguousSelectorError](nonActiveErr); ambiguous {
					return ResolveSecretReferencesOutput{}, fmt.Errorf(
						"resolve %s (%s): %w: selector matched only Archived or Trashed entries",
						b.Name, b.Reference, entry.ErrInactiveSecretReference,
					)
				}
			}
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

		val, sensitive, err := extractReferenceField(ent.Metadata, fields, b.Reference.Field)
		if err != nil {
			out.Zero()
			return ResolveSecretReferencesOutput{}, fmt.Errorf("resolve %s (%s): %w", b.Name, b.Reference, err)
		}

		expiresAt, expired := fields.ExpiredAt()

		out.Bindings = append(out.Bindings, ResolvedSecretBinding{
			Name:       b.Name,
			EntryID:    ent.Metadata.ID,
			EntryTitle: ent.Metadata.Title,
			Value:      val,
			Sensitive:  sensitive,
			Expired:    expired,
			ExpiresAt:  expiresAt,
		})
	}

	return out, nil
}

func extractReferenceField(meta entry.Metadata, fields secret.FieldSet, fieldName string) (*secret.Bytes, bool, error) {
	if strings.TrimSpace(fieldName) == "" {
		primary := fields.PrimaryField()
		return cloneFieldBytes(primary), primary.IsSensitive(), nil
	}
	f, ok := meta.LookupField(fields, fieldName)
	if !ok {
		return nil, false, fmt.Errorf("unknown Entry field %q for kind %q", fieldName, meta.Kind)
	}
	return cloneFieldBytes(f), f.IsSensitive(), nil
}

func cloneFieldBytes(f secret.Field) *secret.Bytes {
	if f.Kind == secret.FieldSensitive {
		if f.Sensitive == nil {
			return secret.TakeBytes(nil)
		}
		return secret.TakeBytes(f.Sensitive.CloneBytes())
	}
	return secret.NewString(f.Reveal())
}
