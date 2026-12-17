package app_test

import (
	"bytes"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSecureNoteActions_AddGetUpdateListLifecycleAndSQLiteOpacity(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 8, 13, 30, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	// Seed a Login Entry alongside our Secure Note to verify --kind filtering.
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:    "GitHub",
		Username: "andrew",
		Secret:   &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("gh-pw")}},
	}); err != nil {
		t.Fatalf("seed Login: %v", err)
	}

	// Reject Username or PrimaryURL when adding a Secure Note.
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:    "Invalid Note",
		Username: "andrew",
		Secret: &app.AddSecureNoteInput{
			Content: secret.NewString("body"),
		},
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata, got %v", err)
	}

	rawBody := []byte("recovery-alpha-111\nrecovery-beta-222\n  indented-gamma-333")
	added, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Vault Recovery Codes",
		Tags:  []string{"Security", "Backup"},
		Secret: &app.AddSecureNoteInput{
			Content: secret.TakeBytes(rawBody),
		},
	})
	if err != nil {
		t.Fatalf("AddEntry SecureNote failed: %v", err)
	}
	for i, b := range rawBody {
		if b != 0 {
			t.Fatalf("expected AddEntry to wipe input SecureNote Content byte %d, got %d", i, b)
		}
	}
	if added.Kind != secret.KindSecureNote {
		t.Fatalf("expected KindSecureNote, got %q", added.Kind)
	}

	// Raw SQLite inspection: neither title, tags, nor multi-line note content may appear in plaintext on disk.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	var metaBlob, secretBlob []byte
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.ID.String()).Scan(&metaBlob, &secretBlob); err != nil {
		t.Fatalf("query raw ciphertexts: %v", err)
	}
	for _, needle := range []string{"Vault Recovery Codes", "security", "backup", "recovery-alpha-111", "indented-gamma-333"} {
		if bytes.Contains(metaBlob, []byte(needle)) || bytes.Contains(secretBlob, []byte(needle)) {
			t.Fatalf("plaintext %q leaked into SQLite ciphertext", needle)
		}
	}

	// ListEntries --kind secure-note returns only the Secure Note without decrypting Secrets.
	notesList, err := sess.ListEntries(ctx, entry.Filter{Kind: secret.KindSecureNote})
	if err != nil || len(notesList) != 1 || notesList[0].ID != added.ID {
		t.Fatalf("expected 1 SecureNote in ListEntries, got %+v err=%v", notesList, err)
	}

	// GetEntry returns full multi-line Content verbatim.
	got1, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "vault recovery codes"})
	if err != nil {
		t.Fatalf("GetEntry SecureNote failed: %v", err)
	}
	if got1.Metadata.Kind != secret.KindSecureNote {
		t.Fatalf("expected a Secure Note, got %q", got1.Metadata.Kind)
	}
	if content := reveal(t, got1, "content"); content != "recovery-alpha-111\nrecovery-beta-222\n  indented-gamma-333" {
		t.Fatalf("unexpected SecureNote content: %q", content)
	}
	got1.Zero()

	// UpdateEntry rejects Username, PrimaryURL, and Login fields on a Secure Note before decrypting Secret.
	badUser := "intruder"
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "Vault Recovery Codes",
		Username: &badUser,
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata on UpdateEntry, got %v", err)
	}
	badNotes := "login-notes"
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "Vault Recovery Codes",
		RequestSecret: supply(&app.UpdateLoginInput{Notes: &badNotes}),
	}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch when applying Login update to SecureNote, got %v", err)
	}

	// UpdateEntry overwrites Secure Note Content in place and updates Title/Tags.
	h.clock.now = t0.Add(10 * time.Minute)
	newTitle := "Updated Recovery Codes"
	rawReplaced := []byte("fresh-line-1\nfresh-line-2")
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: added.ShortID(),
		Title:    &newTitle,
		RequestSecret: supply(app.SecretChange{
			Change: secret.SecureNoteChange{
				NewContent: secret.TakeBytes(rawReplaced),
			},
		}),
	}); err != nil {
		t.Fatalf("UpdateEntry SecureNote failed: %v", err)
	}
	for i, b := range rawReplaced {
		if b != 0 {
			t.Fatalf("expected UpdateEntry to wipe input NewContent byte %d, got %d", i, b)
		}
	}

	got2, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "Updated Recovery Codes"})
	if err != nil {
		t.Fatalf("GetEntry after update failed: %v", err)
	}
	if content := reveal(t, got2, "content"); content != "fresh-line-1\nfresh-line-2" {
		t.Fatalf("unexpected content after update: %q", content)
	}
	got2.Zero()

	// Lifecycle: Archive (readable, not mutable) -> Trashed (GetEntry blocked) -> Restore -> Trash -> Purge.
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("ArchiveEntry failed: %v", err)
	}
	if gotArch, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("expected Archived SecureNote readable: %v", err)
	} else {
		gotArch.Zero()
	}
	if _, err := sess.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("TrashEntry failed: %v", err)
	}
	if _, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "Updated Recovery Codes"}); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed on GetEntry while Trashed, got %v", err)
	}
	if _, err := sess.RestoreEntry(ctx, app.TransitionEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("RestoreEntry failed: %v", err)
	}
	if _, err := sess.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("TrashEntry 2 failed: %v", err)
	}
	if _, err := sess.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("PurgeEntries failed: %v", err)
	}
}
