package app_test

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time { return c.now }

func newTestInitVaultAction(now time.Time) (*app.InitVault, *sqlite.Store, *crypto.Envelope) {
	store := sqlite.NewStore()
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	action := app.NewInitVault(store, env, rand.Reader, fixedClock{now: now})
	return action, store, env
}

func TestInitVault_CreatesEncryptedVaultAndZeroesMasterPassword(t *testing.T) {
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	action, store, env := newTestInitVaultAction(now)

	vaultPath := filepath.Join(t.TempDir(), "sub", "vault.nook")
	rawPasswordBuf := []byte("correct-horse-battery-staple")
	masterPw := secret.TakeBytes(rawPasswordBuf)

	out, err := action.Execute(context.Background(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: masterPw,
	})
	if err != nil {
		t.Fatalf("InitVault failed: %v", err)
	}

	if !masterPw.IsZeroed() {
		t.Fatal("expected MasterPassword container to be zeroed before Execute returns")
	}
	for i, b := range rawPasswordBuf {
		if b != 0 {
			t.Fatalf("expected backing MasterPassword byte %d to be wiped, got %d", i, b)
		}
	}

	if out.VaultID.IsZero() || out.KeySlotID.IsZero() || !out.CreatedAt.Equal(now) {
		t.Fatalf("unexpected InitVaultOutput: %+v", out)
	}

	header, slots, err := store.ReadVaultMetadata(context.Background(), vaultPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata failed: %v", err)
	}
	if header.ID != out.VaultID || len(slots) != 1 || slots[0].ID != out.KeySlotID {
		t.Fatalf("persisted metadata did not match output: header=%+v slots=%+v", header, slots)
	}

	verifyPw := secret.NewString("correct-horse-battery-staple")
	defer verifyPw.Zero()
	unwrappedKey, err := env.UnwrapMasterPasswordSlot(header, slots[0], verifyPw)
	if err != nil {
		t.Fatalf("expected persisted Master Password KeySlot to unwrap cleanly: %v", err)
	}
	defer unwrappedKey.Zero()
	if unwrappedKey.Len() != vault.VaultKeyLength {
		t.Fatalf("expected %d-byte Vault Key, got %d", vault.VaultKeyLength, unwrappedKey.Len())
	}
}

func TestInitVault_RejectsEmptyPasswordBeforeCreatingFileAndRefusesOverwrite(t *testing.T) {
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	action, store, _ := newTestInitVaultAction(now)

	vaultPath := filepath.Join(t.TempDir(), "vault.nook")
	_, err := action.Execute(context.Background(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: secret.NewString(""),
	})
	if !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("expected ErrEmptyMasterPassword, got %v", err)
	}
	if _, statErr := os.Stat(vaultPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no Vault file created on empty password, got stat err: %v", statErr)
	}

	firstOut, err := action.Execute(context.Background(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: secret.NewString("first-password"),
	})
	if err != nil {
		t.Fatalf("first InitVault failed: %v", err)
	}

	_, err = action.Execute(context.Background(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: secret.NewString("second-password"),
	})
	if !errors.Is(err, vault.ErrVaultAlreadyExists) {
		t.Fatalf("expected ErrVaultAlreadyExists on second InitVault, got %v", err)
	}

	header, _, err := store.ReadVaultMetadata(context.Background(), vaultPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata after rejected overwrite: %v", err)
	}
	if header.ID != firstOut.VaultID {
		t.Fatalf("expected original VaultID %v preserved, got %v", firstOut.VaultID, header.ID)
	}
}
