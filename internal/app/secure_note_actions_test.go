package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSecureNoteActions_AddGetUpdateListLifecycleAndSQLiteOpacity(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 13, 30, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)

	clk := &manualClock{now: t0}
	listAct := app.NewListEntries()
	updateAct := app.NewUpdateEntry(rand.Reader, clk)
	archiveAct := app.NewArchiveEntry(clk)
	deleteAct := app.NewDeleteEntry(clk)
	restoreAct := app.NewRestoreEntry(clk)
	purgeAct := app.NewPurgeEntries()

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Seed a Login Entry alongside our Secure Note to verify --kind filtering.
	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title:    "GitHub",
		Username: "andrew",
		Login:    &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("gh-pw")}},
	}); err != nil {
		t.Fatalf("seed Login: %v", err)
	}

	// Reject Username or PrimaryURL when adding a Secure Note.
	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:     secret.KindSecureNote,
		Title:    "Invalid Note",
		Username: "andrew",
		SecureNote: &app.AddSecureNoteInput{
			Content: secret.NewString("body"),
		},
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata, got %v", err)
	}

	rawBody := []byte("recovery-alpha-111\nrecovery-beta-222\n  indented-gamma-333")
	added, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSecureNote,
		Title: "Vault Recovery Codes",
		Tags:  []string{"Security", "Backup"},
		SecureNote: &app.AddSecureNoteInput{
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
	if added.Metadata.Kind != secret.KindSecureNote {
		t.Fatalf("expected KindSecureNote, got %q", added.Metadata.Kind)
	}

	// Raw SQLite inspection: neither title, tags, nor multi-line note content may appear in plaintext on disk.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	var metaBlob, secretBlob []byte
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.Metadata.ID.String()).Scan(&metaBlob, &secretBlob); err != nil {
		t.Fatalf("query raw blobs: %v", err)
	}
	for _, needle := range []string{"Vault Recovery Codes", "security", "backup", "recovery-alpha-111", "indented-gamma-333"} {
		if bytes.Contains(metaBlob, []byte(needle)) || bytes.Contains(secretBlob, []byte(needle)) {
			t.Fatalf("plaintext %q leaked into SQLite ciphertext blob", needle)
		}
	}

	// ListEntries --kind secure-note returns only the Secure Note without decrypting Secrets.
	notesList, err := listAct.Execute(ctx, sess, app.ListEntriesInput{
		Filter: entry.Filter{Kind: secret.KindSecureNote},
	})
	if err != nil || len(notesList.Entries) != 1 || notesList.Entries[0].ID != added.Metadata.ID {
		t.Fatalf("expected 1 SecureNote in ListEntries, got %+v err=%v", notesList.Entries, err)
	}

	// GetEntry returns full multi-line Content verbatim.
	got1, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "vault recovery codes"})
	if err != nil {
		t.Fatalf("GetEntry SecureNote failed: %v", err)
	}
	note1, ok := got1.Entry.Secret.(*secret.SecureNote)
	if !ok {
		t.Fatalf("expected *secret.SecureNote, got %T", got1.Entry.Secret)
	}
	if note1.Content.UnsafeString() != "recovery-alpha-111\nrecovery-beta-222\n  indented-gamma-333" {
		t.Fatalf("unexpected SecureNote content: %q", note1.Content.UnsafeString())
	}
	got1.Entry.Zero()

	// UpdateEntry rejects Username, PrimaryURL, and Login fields on a Secure Note before decrypting Secret.
	badUser := "intruder"
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "Vault Recovery Codes",
		Username: &badUser,
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata on UpdateEntry, got %v", err)
	}
	badNotes := "login-notes"
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "Vault Recovery Codes",
		Login:    &app.UpdateLoginInput{Notes: &badNotes},
	}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch when applying Login update to SecureNote, got %v", err)
	}

	// UpdateEntry overwrites Secure Note Content in place and updates Title/Tags.
	clk.now = t0.Add(10 * time.Minute)
	newTitle := "Updated Recovery Codes"
	rawReplaced := []byte("fresh-line-1\nfresh-line-2")
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: added.Metadata.ShortID(),
		Title:    &newTitle,
		SecureNote: &app.UpdateSecureNoteInput{
			NewContent: secret.TakeBytes(rawReplaced),
		},
	}); err != nil {
		t.Fatalf("UpdateEntry SecureNote failed: %v", err)
	}
	for i, b := range rawReplaced {
		if b != 0 {
			t.Fatalf("expected UpdateEntry to wipe input NewContent byte %d, got %d", i, b)
		}
	}

	got2, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "Updated Recovery Codes"})
	if err != nil {
		t.Fatalf("GetEntry after update failed: %v", err)
	}
	if got2.Entry.Secret.(*secret.SecureNote).Content.UnsafeString() != "fresh-line-1\nfresh-line-2" {
		t.Fatalf("unexpected content after update: %q", got2.Entry.Secret.(*secret.SecureNote).Content.UnsafeString())
	}
	got2.Entry.Zero()

	// Lifecycle: Archive (readable, not mutable) -> Delete/Trashed (GetEntry blocked) -> Restore -> Delete -> Purge.
	if _, err := archiveAct.Execute(ctx, sess, app.ArchiveEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("ArchiveEntry failed: %v", err)
	}
	if gotArch, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("expected Archived SecureNote readable: %v", err)
	} else {
		gotArch.Entry.Zero()
	}
	if _, err := deleteAct.Execute(ctx, sess, app.DeleteEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("DeleteEntry failed: %v", err)
	}
	if _, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "Updated Recovery Codes"}); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed on GetEntry while Trashed, got %v", err)
	}
	if _, err := restoreAct.Execute(ctx, sess, app.RestoreEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("RestoreEntry failed: %v", err)
	}
	if _, err := deleteAct.Execute(ctx, sess, app.DeleteEntryInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("DeleteEntry 2 failed: %v", err)
	}
	if _, err := purgeAct.Execute(ctx, sess, app.PurgeEntriesInput{Selector: "Updated Recovery Codes"}); err != nil {
		t.Fatalf("PurgeEntries failed: %v", err)
	}
}
