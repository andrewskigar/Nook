package vaultfile_test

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

	"github.com/andrewskigar/nook/internal/adapter/vaultfile"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestStore_CorruptVaultsAndBadArguments(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	store := vaultfile.NewStore(rand.Reader)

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

	vaultKey, err := vault.NewVaultKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer vaultKey.Zero()

	// OpenVault on a file that is not SQLite fails.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.nook")
	if err := os.WriteFile(corruptPath, []byte("definitely not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenVault(ctx, corruptPath, header, vaultKey); err == nil {
		t.Fatal("expected error opening corrupt vault file")
	}

	vaultPath := filepath.Join(t.TempDir(), "valid.nook")
	if err := store.CreateVault(ctx, vaultPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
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

	if _, err := store.OpenVault(ctx, vaultPath, header, vaultKey); !errors.Is(err, vaultfile.ErrUnsupportedVersion) {
		t.Fatalf("unsupported schema version: err = %v, want ErrUnsupportedVersion", err)
	}
}
