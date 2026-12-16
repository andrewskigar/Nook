package sqlite_test

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestStoreAndSession_LoadMetadataCorruptVaultsAndClosedGuards(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	store := sqlite.NewStore()
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))

	header, _ := vault.NewHeader(now, rand.Reader)
	vk, _ := vault.NewVaultKey(rand.Reader)
	defer vk.Zero()
	slot, err := env.WrapMasterPasswordSlot(header, vk, secret.NewString("pw"), "Master", now)
	if err != nil {
		t.Fatal(err)
	}

	// CreateVault argument guards.
	if err := store.CreateVault(ctx, "  ", header, []vault.KeySlot{slot}); err == nil {
		t.Fatal("expected error for blank path")
	}
	if err := store.CreateVault(ctx, filepath.Join(t.TempDir(), "v.nook"), vault.Header{}, []vault.KeySlot{slot}); err == nil {
		t.Fatal("expected error for zero header ID")
	}
	if err := store.CreateVault(ctx, filepath.Join(t.TempDir(), "v.nook"), header, nil); err == nil {
		t.Fatal("expected error for empty slots")
	}

	// OpenSession guards: nil cipher, missing vault, bad schema version, corrupt SQLite file.
	missingPath := filepath.Join(t.TempDir(), "missing.nook")
	if _, err := store.OpenSession(ctx, missingPath, nil); err == nil {
		t.Fatal("expected error for nil cipher")
	}
	cipher, err := env.OpenEntryCipher(header, vk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenSession(ctx, missingPath, cipher); !errors.Is(err, sqlite.ErrVaultNotFound) {
		t.Fatalf("missing vault: err = %v, want ErrVaultNotFound", err)
	}

	// Corrupt SQLite file (not a database).
	corruptPath := filepath.Join(t.TempDir(), "corrupt.nook")
	if err := os.WriteFile(corruptPath, []byte("definitely not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	cipher2, _ := env.OpenEntryCipher(header, vk)
	if _, err := store.OpenSession(ctx, corruptPath, cipher2); err == nil {
		t.Fatal("expected error opening corrupt vault file")
	}

	// Create a valid Vault, then test LoadMetadata, SaveMetadata missing ID, DeleteEntries empty, and closed session.
	vaultPath := filepath.Join(t.TempDir(), "valid.nook")
	if err := store.CreateVault(ctx, vaultPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	cipher3, _ := env.OpenEntryCipher(header, vk)
	sess, err := store.OpenSession(ctx, vaultPath, cipher3)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	eid, _ := id.NewV7(now, rand.Reader)
	login, _ := secret.NewLogin(secret.NewString("secret-pw"), "")
	ent, err := entry.New(entry.NewParams{
		ID: eid, Title: "GitHub", Username: "octo", Secret: login, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ent.Zero()

	if err := sess.SaveEntry(ctx, ent); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}

	loadedMeta, err := sess.LoadMetadata(ctx, eid)
	if err != nil || loadedMeta.ID != eid || loadedMeta.Title != "GitHub" {
		t.Fatalf("LoadMetadata = %+v, %v", loadedMeta, err)
	}

	unknownID, _ := id.NewV7(now.Add(time.Second), rand.Reader)
	if _, err := sess.LoadMetadata(ctx, unknownID); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("LoadMetadata unknown: err = %v, want ErrEntryNotFound", err)
	}
	badMeta := ent.Metadata
	badMeta.ID = unknownID
	if err := sess.SaveMetadata(ctx, badMeta); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("SaveMetadata unknown: err = %v, want ErrEntryNotFound", err)
	}
	if err := sess.DeleteEntries(ctx, nil); err != nil {
		t.Fatalf("DeleteEntries empty: %v", err)
	}

	// Closed session rejects every operation with ErrSessionClosed.
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
	if _, err := sess.LoadMetadata(ctx, eid); !errors.Is(err, sqlite.ErrSessionClosed) {
		t.Fatalf("LoadMetadata after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := sess.SaveMetadata(ctx, ent.Metadata); !errors.Is(err, sqlite.ErrSessionClosed) {
		t.Fatalf("SaveMetadata after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := sess.DeleteEntries(ctx, []id.UUID{eid}); !errors.Is(err, sqlite.ErrSessionClosed) {
		t.Fatalf("DeleteEntries after Close: err = %v, want ErrSessionClosed", err)
	}
	if _, err := sess.ListKeySlots(ctx); !errors.Is(err, sqlite.ErrSessionClosed) {
		t.Fatalf("ListKeySlots after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := sess.RemoveKeySlot(ctx, slot.ID); !errors.Is(err, sqlite.ErrSessionClosed) {
		t.Fatalf("RemoveKeySlot after Close: err = %v, want ErrSessionClosed", err)
	}

	// Unsupported PRAGMA user_version fails with ErrUnsupportedVersion.
	rawDB, err := sql.Open("sqlite", vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `PRAGMA user_version = 99;`); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	_ = rawDB.Close()

	cipher4, _ := env.OpenEntryCipher(header, vk)
	if _, err := store.OpenSession(ctx, vaultPath, cipher4); !errors.Is(err, sqlite.ErrUnsupportedVersion) {
		t.Fatalf("unsupported schema version: err = %v, want ErrUnsupportedVersion", err)
	}
}
