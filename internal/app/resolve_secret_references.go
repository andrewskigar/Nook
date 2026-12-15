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

// ResolveSecretReferencesInput carries the Secret Reference bindings to resolve from an unlocked Vault.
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

// ResolveSecretReferences is the Usecase Action that resolves whole-value Secret References
// against Active Entries only, deduplicating Secret decryptions across repeated Entry references.
type ResolveSecretReferences struct {
	clock Clock
}

// NewResolveSecretReferences constructs a ResolveSecretReferences Action bound to a Clock.
func NewResolveSecretReferences(clock Clock) *ResolveSecretReferences {
	if clock == nil {
		clock = SystemClock{}
	}
	return &ResolveSecretReferences{clock: clock}
}

// Execute resolves every Secret Reference against Active Entries only (per ADR-0004), loading each
// unique referenced Entry at most once and zeroing all intermediate Entry buffers before returning.
func (a *ResolveSecretReferences) Execute(
	ctx context.Context,
	session VaultSession,
	in ResolveSecretReferencesInput,
) (ResolveSecretReferencesOutput, error) {
	if err := ctx.Err(); err != nil {
		return ResolveSecretReferencesOutput{}, err
	}
	if len(in.Bindings) == 0 {
		return ResolveSecretReferencesOutput{}, nil
	}
	if session == nil {
		return ResolveSecretReferencesOutput{}, errors.New("unlocked vault session is required")
	}

	allMetas, err := session.ListMetadata(ctx)
	if err != nil {
		return ResolveSecretReferencesOutput{}, err
	}

	activeMetas := make([]entry.Metadata, 0, len(allMetas))
	for _, m := range allMetas {
		if m.Status == entry.StatusActive {
			activeMetas = append(activeMetas, m)
		}
	}

	matched := make([]entry.Metadata, len(in.Bindings))
	for i, b := range in.Bindings {
		meta, err := entry.ResolveMetadataSelector(activeMetas, b.Reference.Selector)
		if err != nil {
			if errors.Is(err, entry.ErrEntryNotFound) {
				if nonActive, nonActiveErr := entry.ResolveMetadataSelector(allMetas, b.Reference.Selector); nonActiveErr == nil && nonActive.Status != entry.StatusActive {
					return ResolveSecretReferencesOutput{}, fmt.Errorf(
						"resolve %s (%s): %w: entry %q has status %q",
						b.Name, b.Reference, entry.ErrInactiveSecretReference, nonActive.Title, nonActive.Status,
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
		e, err := loadEntry(ctx, session, meta)
		if err != nil {
			return ResolveSecretReferencesOutput{}, err
		}
		loaded[meta.ID] = e
	}

	now := a.clock.Now().UTC()
	out := ResolveSecretReferencesOutput{
		Bindings: make([]ResolvedSecretBinding, 0, len(in.Bindings)),
	}

	for i, b := range in.Bindings {
		ent := loaded[matched[i].ID]
		fields := ent.Secret.Fields(now)

		val, sensitive, err := extractReferenceField(ent.Metadata, fields, b.Reference.Field)
		if err != nil {
			out.Zero()
			return ResolveSecretReferencesOutput{}, fmt.Errorf("resolve %s (%s): %w", b.Name, b.Reference, err)
		}

		var (
			expired   bool
			expiresAt *time.Time
		)
		for _, f := range fields.Fields {
			if f.Kind == secret.FieldTime && f.Expired {
				expired = true
				expiresAt = f.Time
				break
			}
		}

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

func extractReferenceField(meta entry.Metadata, fields secret.SecretFields, fieldName string) (*secret.Bytes, bool, error) {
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
