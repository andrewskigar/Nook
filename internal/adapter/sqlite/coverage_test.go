package sqlite_test

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestStoreAndSession_CorruptVaultsAndClosedGuards(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	store := sqlite.NewStore()

	header, _ := vault.NewHeader(now, rand.Reader)
	params := vault.DefaultArgon2Params()
	params.Salt = bytes.Repeat([]byte{0x22}, vault.DefaultSaltLength)
	slotID, _ := id.NewV7(now, rand.Reader)
	slot, err := vault.NewMasterPasswordSlot(slotID, header.ID, "Master", params, []byte("wrapped"), now)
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

	// OpenSession guards: missing vault, corrupt SQLite file.
	missingPath := filepath.Join(t.TempDir(), "missing.nook")
	if _, err := store.OpenSession(ctx, missingPath); !errors.Is(err, sqlite.ErrVaultNotFound) {
		t.Fatalf("missing vault: err = %v, want ErrVaultNotFound", err)
	}

	corruptPath := filepath.Join(t.TempDir(), "corrupt.nook")
	if err := os.WriteFile(corruptPath, []byte("definitely not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenSession(ctx, corruptPath); err == nil {
		t.Fatal("expected error opening corrupt vault file")
	}

	// Create a valid Vault, verify LoadMetadataCiphertext, empty delete, and closed-session guards.
	vaultPath := filepath.Join(t.TempDir(), "valid.nook")
	if err := store.CreateVault(ctx, vaultPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	sess, err := store.OpenSession(ctx, vaultPath)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	eid, _ := id.NewV7(now, rand.Reader)
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.InsertEntryCiphertexts(ctx, eid, []byte("meta-blob"), []byte("secret-blob"))
	}); err != nil {
		t.Fatalf("InsertEntryCiphertexts: %v", err)
	}

	loadedMeta, err := sess.LoadMetadataCiphertext(ctx, eid)
	if err != nil || !bytes.Equal(loadedMeta, []byte("meta-blob")) {
		t.Fatalf("LoadMetadataCiphertext = %q, %v", loadedMeta, err)
	}

	unknownID, _ := id.NewV7(now.Add(time.Second), rand.Reader)
	if _, err := sess.LoadMetadataCiphertext(ctx, unknownID); !errors.Is(err, app.ErrCiphertextNotFound) {
		t.Fatalf("LoadMetadataCiphertext unknown: err = %v, want ErrCiphertextNotFound", err)
	}
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.DeleteEntryCiphertexts(ctx, nil)
	}); err != nil {
		t.Fatalf("DeleteEntryCiphertexts empty: %v", err)
	}
	if err := sess.InEntryWriteTx(ctx, nil); err == nil {
		t.Fatal("expected error for nil InEntryWriteTx callback")
	}

	// Closed session rejects every operation with app.ErrSessionClosed.
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
	if _, err := sess.ListMetadataCiphertexts(ctx); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("ListMetadataCiphertexts after Close: err = %v, want ErrSessionClosed", err)
	}
	if _, err := sess.LoadMetadataCiphertext(ctx, eid); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("LoadMetadataCiphertext after Close: err = %v, want ErrSessionClosed", err)
	}
	if _, err := sess.LoadSecretCiphertext(ctx, eid); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("LoadSecretCiphertext after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := sess.InEntryWriteTx(ctx, func(app.EntryWriteTx) error { return nil }); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("InEntryWriteTx after Close: err = %v, want ErrSessionClosed", err)
	}
	if _, err := sess.ListKeySlots(ctx); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("ListKeySlots after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := sess.RemoveKeySlot(ctx, slot.ID); !errors.Is(err, app.ErrSessionClosed) {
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

	if _, err := store.OpenSession(ctx, vaultPath); !errors.Is(err, sqlite.ErrUnsupportedVersion) {
		t.Fatalf("unsupported schema version: err = %v, want ErrUnsupportedVersion", err)
	}
}
