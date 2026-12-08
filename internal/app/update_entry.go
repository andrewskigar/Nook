package app

import (
	"context"
	"errors"
	"fmt"

	"nook/internal/domain/entry"
	"nook/internal/domain/secret"
)

// ErrNoUpdateFields reports that an UpdateEntry request did not specify any field to modify.
var ErrNoUpdateFields = errors.New("at least one field must be specified to update an entry")

// UpdateEntry is the Usecase Action that partially modifies an Active Entry's Metadata and/or Login Secret.
type UpdateEntry struct {
	entropy EntropySource
	clock   Clock
}

// UpdateEntryInput specifies the selector and optional partial updates for an Active Entry.
type UpdateEntryInput struct {
	Selector       string
	Title          *string
	Username       *string
	PrimaryURL     *string
	Tags           *[]string
	Notes          *string
	NewPassword    *secret.Bytes
	GeneratePolicy *secret.PasswordPolicy
}

func (in UpdateEntryInput) hasChanges() bool {
	return in.Title != nil ||
		in.Username != nil ||
		in.PrimaryURL != nil ||
		in.Tags != nil ||
		in.Notes != nil ||
		in.NewPassword != nil ||
		in.GeneratePolicy != nil
}

// UpdateEntryOutput reports the updated Entry Metadata without retaining raw Secret buffers in memory.
type UpdateEntryOutput struct {
	Metadata entry.Metadata
}

// NewUpdateEntry constructs an UpdateEntry Action bound to an EntropySource and Clock.
func NewUpdateEntry(entropy EntropySource, clock Clock) *UpdateEntry {
	if clock == nil {
		clock = SystemClock{}
	}
	return &UpdateEntry{
		entropy: entropy,
		clock:   clock,
	}
}

// Execute resolves the target Active Entry, applies partial updates (including Password History rotation), and persists the Entry.
func (a *UpdateEntry) Execute(ctx context.Context, session VaultSession, in UpdateEntryInput) (UpdateEntryOutput, error) {
	defer in.NewPassword.Zero()

	if err := ctx.Err(); err != nil {
		return UpdateEntryOutput{}, err
	}
	if session == nil {
		return UpdateEntryOutput{}, errors.New("unlocked vault session is required")
	}
	if in.NewPassword != nil && in.GeneratePolicy != nil {
		return UpdateEntryOutput{}, errors.New("cannot supply both explicit password and generate policy")
	}
	if !in.hasChanges() {
		return UpdateEntryOutput{}, ErrNoUpdateFields
	}

	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return UpdateEntryOutput{}, err
	}

	matchedMeta, err := entry.ResolveMetadataSelector(metas, in.Selector)
	if err != nil {
		return UpdateEntryOutput{}, err
	}
	if matchedMeta.Status != entry.StatusActive {
		return UpdateEntryOutput{}, fmt.Errorf("%w: current status is %q", entry.ErrEntryNotActive, matchedMeta.Status)
	}

	var nextPw *secret.Bytes
	if in.GeneratePolicy != nil {
		gen, err := in.GeneratePolicy.Generate(a.entropy)
		if err != nil {
			return UpdateEntryOutput{}, err
		}
		nextPw = gen
	} else if in.NewPassword != nil {
		if in.NewPassword.Len() == 0 {
			return UpdateEntryOutput{}, secret.ErrEmptyLoginPassword
		}
		nextPw = secret.TakeBytes(in.NewPassword.CloneBytes())
	}

	sec, err := session.LoadSecret(ctx, matchedMeta.ID)
	if err != nil {
		nextPw.Zero()
		return UpdateEntryOutput{}, err
	}

	rehydrated, err := entry.Rehydrate(matchedMeta, sec)
	if err != nil {
		sec.Zero()
		nextPw.Zero()
		return UpdateEntryOutput{}, err
	}
	defer rehydrated.Zero()

	if err := rehydrated.Update(entry.UpdateParams{
		Title:       in.Title,
		Username:    in.Username,
		PrimaryURL:  in.PrimaryURL,
		Tags:        in.Tags,
		Notes:       in.Notes,
		NewPassword: nextPw,
		Now:         a.clock.Now().UTC(),
	}); err != nil {
		return UpdateEntryOutput{}, err
	}

	if err := session.SaveEntry(ctx, rehydrated); err != nil {
		return UpdateEntryOutput{}, err
	}

	return UpdateEntryOutput{
		Metadata: rehydrated.Metadata,
	}, nil
}
