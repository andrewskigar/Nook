package sqlite_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestSession_SaveListMetadataWithoutDecryptingSecretsAndLoadSecret(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 20, 30, 0, 0, time.UTC)
	vaultPath := filepath.Join(t.TempDir(), "vault.nook")

	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()
	masterPw := secret.NewString("master-pw")
	defer masterPw.Zero()

	slot, err := env.WrapMasterPasswordSlot(header, vaultKey, masterPw, "Master Password", now)
	if err != nil {
		t.Fatalf("wrap slot: %v", err)
	}

	store := sqlite.NewStore()
	if err := store.CreateVault(ctx, vaultPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}

	cipher, err := env.NewEntryCipher(header, vaultKey)
	if err != nil {
		t.Fatalf("NewEntryCipher: %v", err)
	}
	sess, err := store.OpenSession(ctx, vaultPath, cipher)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	eid, _ := id.NewV7(now, rand.Reader)
	login, _ := secret.NewLogin(secret.NewString("ultra-secret-login-pw"), "private-note-777")
	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "GitHub",
		Username:   "andrew@example.com",
		PrimaryURL: "https://github.com",
		Tags:       []string{"dev", "personal"},
		Secret:     login,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("entry.New: %v", err)
	}
	defer e.Zero()

	if err := sess.SaveEntry(ctx, e); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	metas, err := sess.ListMetadata(ctx)
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if len(metas) != 1 || metas[0].ID != eid || metas[0].Title != "GitHub" || metas[0].Username != "andrew@example.com" {
		t.Fatalf("unexpected metadata list: %+v", metas)
	}

	loadedSec, err := sess.LoadSecret(ctx, eid)
	if err != nil {
		t.Fatalf("LoadSecret: %v", err)
	}
	defer loadedSec.Zero()
	loadedLogin := loadedSec.(*secret.Login)
	if loadedLogin.Password.UnsafeString() != "ultra-secret-login-pw" || loadedLogin.Notes != "private-note-777" {
		t.Fatalf("unexpected loaded login: %+v", loadedLogin)
	}

	missingID, _ := id.NewV7(now.Add(time.Minute), rand.Reader)
	if _, err := sess.LoadSecret(ctx, missingID); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("expected ErrEntryNotFound for unknown Entry ID, got %v", err)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close session: %v", err)
	}
	if _, err := sess.LoadSecret(ctx, eid); err == nil {
		t.Fatal("expected LoadSecret to fail after Session.Close() zeroed subkeys")
	}

	// Verify raw SQLite columns never contain plaintext metadata or secret fields on disk.
	db, err := sql.Open("sqlite", vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() {
		_ = db.Close()
	}()

	var rawMeta, rawSecret []byte
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, eid.String()).Scan(&rawMeta, &rawSecret); err != nil {
		t.Fatalf("query raw entry row: %v", err)
	}
	for _, needle := range []string{"GitHub", "andrew@example.com", "https://github.com", "personal", "ultra-secret-login-pw", "private-note-777"} {
		if bytes.Contains(rawMeta, []byte(needle)) || bytes.Contains(rawSecret, []byte(needle)) {
			t.Fatalf("plaintext %q appeared on disk in raw SQLite row", needle)
		}
	}
}

func TestSession_SaveMetadataPreservesSecretAndDeleteEntriesRemovesRows(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 11, 15, 0, 0, time.UTC)
	vaultPath := filepath.Join(t.TempDir(), "vault.nook")

	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()
	masterPw := secret.NewString("master-pw")
	defer masterPw.Zero()

	slot, _ := env.WrapMasterPasswordSlot(header, vaultKey, masterPw, "Master Password", now)
	store := sqlite.NewStore()
	if err := store.CreateVault(ctx, vaultPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}

	cipher, _ := env.NewEntryCipher(header, vaultKey)
	sess, err := store.OpenSession(ctx, vaultPath, cipher)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	id1, _ := id.NewV7(now, rand.Reader)
	id2, _ := id.NewV7(now.Add(time.Second), rand.Reader)
	l1, _ := secret.NewLogin(secret.NewString("pw-1"), "note-1")
	l2, _ := secret.NewLogin(secret.NewString("pw-2"), "note-2")
	e1, _ := entry.New(entry.NewParams{ID: id1, Title: "App1", Secret: l1, Now: now})
	e2, _ := entry.New(entry.NewParams{ID: id2, Title: "App2", Secret: l2, Now: now})
	defer e1.Zero()
	defer e2.Zero()

	if err := sess.SaveEntry(ctx, e1); err != nil {
		t.Fatalf("SaveEntry e1: %v", err)
	}
	if err := sess.SaveEntry(ctx, e2); err != nil {
		t.Fatalf("SaveEntry e2: %v", err)
	}

	// Update Metadata status without touching Secret ciphertext; Secret must still decrypt cleanly!
	updatedMeta := e1.Metadata
	if err := updatedMeta.Archive(now.Add(time.Minute)); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if err := sess.SaveMetadata(ctx, updatedMeta); err != nil {
		t.Fatalf("SaveMetadata: %v", err)
	}

	missingID, _ := id.NewV7(now.Add(time.Hour), rand.Reader)
	missingMeta := updatedMeta
	missingMeta.ID = missingID
	if err := sess.SaveMetadata(ctx, missingMeta); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("expected ErrEntryNotFound for SaveMetadata on missing ID, got %v", err)
	}

	metas, err := sess.ListMetadata(ctx)
	if err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	if metas[0].Status != entry.StatusArchived {
		t.Fatalf("expected persisted Archived status, got %q", metas[0].Status)
	}
	sec1, err := sess.LoadSecret(ctx, id1)
	if err != nil {
		t.Fatalf("LoadSecret after SaveMetadata: %v", err)
	}
	sec1.Zero()

	// Permanently delete id1 row; verify SQLite row is erased while id2 remains intact.
	if err := sess.DeleteEntries(ctx, []id.UUID{id1}); err != nil {
		t.Fatalf("DeleteEntries: %v", err)
	}
	afterMetas, err := sess.ListMetadata(ctx)
	if err != nil {
		t.Fatalf("ListMetadata after DeleteEntries: %v", err)
	}
	if len(afterMetas) != 1 || afterMetas[0].ID != id2 {
		t.Fatalf("expected only id2 remaining, got %+v", afterMetas)
	}
}
