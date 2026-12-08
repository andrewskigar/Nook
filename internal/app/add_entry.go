package app

import (
	"context"
	"errors"

	"nook/internal/domain/entry"
	"nook/internal/domain/id"
	"nook/internal/domain/secret"
)

// AddEntry is the Usecase Action that creates and persists a new Active Entry inside an unlocked VaultSession.
type AddEntry struct {
	entropy EntropySource
	clock   Clock
}

// AddEntryInput describes the Metadata and Login Secret (explicit or generated inline) for a new Entry.
type AddEntryInput struct {
	Title          string
	Username       string
	PrimaryURL     string
	Tags           []string
	Notes          string
	Password       *secret.Bytes
	GeneratePolicy *secret.PasswordPolicy
}

// AddEntryOutput reports the persisted Entry Metadata without retaining raw Secret buffers in memory.
type AddEntryOutput struct {
	Metadata entry.Metadata
}

// NewAddEntry constructs an AddEntry Action bound to an EntropySource and Clock.
func NewAddEntry(entropy EntropySource, clock Clock) *AddEntry {
	if clock == nil {
		clock = SystemClock{}
	}
	return &AddEntry{
		entropy: entropy,
		clock:   clock,
	}
}

// Execute constructs a validated Active Login Entry, encrypts and persists it via session, and zeroes raw Secret buffers.
func (a *AddEntry) Execute(ctx context.Context, session VaultSession, in AddEntryInput) (AddEntryOutput, error) {
	defer in.Password.Zero()

	if err := ctx.Err(); err != nil {
		return AddEntryOutput{}, err
	}
	if session == nil {
		return AddEntryOutput{}, errors.New("unlocked vault session is required")
	}
	if in.Password != nil && in.GeneratePolicy != nil {
		return AddEntryOutput{}, errors.New("cannot supply both explicit password and generate policy")
	}

	var pw *secret.Bytes
	if in.GeneratePolicy != nil {
		gen, err := in.GeneratePolicy.Generate(a.entropy)
		if err != nil {
			return AddEntryOutput{}, err
		}
		pw = gen
	} else if in.Password != nil {
		pw = secret.TakeBytes(in.Password.CloneBytes())
	}

	login, err := secret.NewLogin(pw, in.Notes)
	if err != nil {
		pw.Zero()
		return AddEntryOutput{}, err
	}
	defer login.Zero()

	now := a.clock.Now().UTC()
	eid, err := id.NewV7(now, a.entropy)
	if err != nil {
		return AddEntryOutput{}, err
	}

	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Secret:     login,
		Now:        now,
	})
	if err != nil {
		return AddEntryOutput{}, err
	}
	defer e.Zero()

	if err := session.SaveEntry(ctx, e); err != nil {
		return AddEntryOutput{}, err
	}

	return AddEntryOutput{
		Metadata: e.Metadata,
	}, nil
}
