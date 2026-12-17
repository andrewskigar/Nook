package entry_test

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestMetadata_LookupFieldAndAmbiguousSelectorError(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(now, rand.Reader)
	login, err := secret.NewLogin(secret.NewString("pw-123"), "login notes")
	if err != nil {
		t.Fatal(err)
	}
	defer login.Zero()

	ent, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "GitHub",
		Username:   "octocat",
		PrimaryURL: "https://github.com",
		Tags:       []string{"dev", "git"},
		Secret:     login,
		Now:        now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ent.Zero()

	fields := ent.Secret.Fields(now)
	wantFields := map[string]string{
		"id":          eid.String(),
		"short_id":    ent.Metadata.ShortID(),
		"short-id":    ent.Metadata.ShortID(),
		"title":       "GitHub",
		"kind":        "login",
		"status":      "active",
		"username":    "octocat",
		"url":         "https://github.com",
		"primary_url": "https://github.com",
		"primary-url": "https://github.com",
		"tags":        "dev,git",
		"password":    "pw-123",
		"notes":       "login notes",
	}
	for name, want := range wantFields {
		f, ok := ent.Metadata.LookupField(fields, name)
		if !ok || f.Reveal() != want {
			t.Fatalf("LookupField(%q) = (%q, %v), want (%q, true)", name, f.Reveal(), ok, want)
		}
	}
	if _, ok := ent.Metadata.LookupField(fields, "does-not-exist"); ok {
		t.Fatal("expected unknown field to return ok=false")
	}

	// Metadata.Validate rejects zero ID, unknown kind, and unknown status.
	for name, bad := range map[string]entry.Metadata{
		"zero ID":    {Title: "T", Kind: secret.KindLogin, Status: entry.StatusActive},
		"bad kind":   {ID: eid, Title: "T", Kind: secret.Kind("wifi"), Status: entry.StatusActive},
		"bad status": {ID: eid, Title: "T", Kind: secret.KindLogin, Status: entry.Status("deleted")},
		"note + url": {ID: eid, Title: "T", Kind: secret.KindSecureNote, PrimaryURL: "https://x", Status: entry.StatusActive},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("Metadata.Validate(%s): expected error", name)
		}
	}
	var nilEntry *entry.Entry
	nilEntry.Zero()

	amb := &entry.AmbiguousSelectorError{
		Selector: "GitHub",
		Matches:  []entry.Metadata{ent.Metadata, ent.Metadata},
	}
	msg := amb.Error()
	if !strings.Contains(msg, "GitHub") || !strings.Contains(msg, ent.Metadata.ShortID()) {
		t.Fatalf("unexpected AmbiguousSelectorError.Error(): %q", msg)
	}
}

func TestRehydrate_ValidatesMetadataSecretAndKindMatch(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(now, rand.Reader)
	meta := entry.Metadata{
		ID:        eid,
		Title:     "GitHub",
		Kind:      secret.KindLogin,
		Status:    entry.StatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}

	if _, err := entry.Rehydrate(meta, nil); !errors.Is(err, entry.ErrMissingSecret) {
		t.Fatalf("nil secret: err = %v, want ErrMissingSecret", err)
	}
	note, _ := secret.NewSecureNote(secret.NewString("note"))
	defer note.Zero()
	if _, err := entry.Rehydrate(meta, note); err == nil {
		t.Fatal("kind mismatch: expected error")
	}
	badMeta := meta
	badMeta.Title = ""
	badLogin, _ := secret.NewLogin(secret.NewString("pw"), "")
	if _, err := entry.Rehydrate(badMeta, badLogin); !errors.Is(err, entry.ErrEmptyTitle) {
		t.Fatalf("invalid metadata: err = %v, want ErrEmptyTitle", err)
	}
	if !badLogin.Password.IsZeroed() {
		t.Fatal("expected failed Rehydrate to wipe sec")
	}

	login, _ := secret.NewLogin(secret.NewString("pw"), "")
	defer login.Zero()
	rehydrated, err := entry.Rehydrate(meta, login)
	if err != nil {
		t.Fatalf("valid Rehydrate: %v", err)
	}
	if rehydrated.Metadata.ID != eid {
		t.Fatalf("rehydrated ID = %v, want %v", rehydrated.Metadata.ID, eid)
	}
}
