package vaultfile

import (
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// The setting belongs to the connection, so it cannot be seen from outside the package.
func TestOpenExistingVaultDB_SyncsEveryCommitToDisk(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	header, err := vault.NewHeader(now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	slotID, err := id.NewV7(now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	params := vault.DefaultArgon2Params()
	params.Salt = make([]byte, vault.DefaultSaltLength)
	slot, err := vault.NewMasterPasswordSlot(slotID, header.ID, "", params, []byte("wrapped"), now)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "vault.nook")
	if err := NewStore(rand.Reader).CreateVault(ctx, path, header, []vault.KeySlot{slot}); err != nil {
		t.Fatal(err)
	}

	db, err := openExistingVaultDB(ctx, path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const full = 2
	var got int
	if err := db.QueryRowContext(ctx, "PRAGMA synchronous;").Scan(&got); err != nil || got != full {
		t.Fatalf("synchronous = %d, err=%v, want %d (FULL)", got, err, full)
	}
}
