package app_test

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
	"github.com/andrewskigar/nook/internal/keyslot"
	"github.com/andrewskigar/nook/internal/vaultfile"
)

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time { return c.now }

func newTestNook(now time.Time) (*app.Nook, *vaultfile.Store, *keyslot.Envelope) {
	store := vaultfile.NewStore(rand.Reader)
	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	nook := app.New(app.Config{
		Store:  store,
		Crypto: env,
		Clock:  fixedClock{now: now},
	})
	return nook, store, env
}

func TestInitVault_CreatesEncryptedVaultAndZeroesMasterPassword(t *testing.T) {
	now := time.Date(2026, 12, 7, 18, 0, 0, 0, time.UTC)
	nook, store, env := newTestNook(now)

	vaultPath := filepath.Join(t.TempDir(), "sub", "vault.nook")
	rawPasswordBuf := []byte("correct-horse-battery-staple")
	masterPw := vaulttest.TakeMasterPassword(rawPasswordBuf)

	out, err := nook.InitVault(t.Context(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: masterPw,
	})
	if err != nil {
		t.Fatalf("InitVault failed: %v", err)
	}

	if !masterPw.IsZeroed() {
		t.Fatal("expected MasterPassword container to be zeroed before InitVault returns")
	}
	for i, b := range rawPasswordBuf {
		if b != 0 {
			t.Fatalf("expected backing MasterPassword byte %d to be wiped, got %d", i, b)
		}
	}

	if out.VaultID.IsZero() || out.KeySlotID.IsZero() || !out.CreatedAt.Equal(now) {
		t.Fatalf("unexpected InitVaultOutput: %+v", out)
	}

	header, slots, err := store.ReadVaultMetadata(t.Context(), vaultPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata failed: %v", err)
	}
	if header.ID != out.VaultID || len(slots) != 1 || slots[0].ID != out.KeySlotID {
		t.Fatalf("persisted metadata did not match output: header=%+v slots=%+v", header, slots)
	}

	verifyPw := vaulttest.MasterPassword("correct-horse-battery-staple")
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
	nook, store, _ := newTestNook(now)

	vaultPath := filepath.Join(t.TempDir(), "vault.nook")
	_, err := nook.InitVault(t.Context(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: vault.MasterPassword{},
	})
	if !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("expected ErrEmptyMasterPassword, got %v", err)
	}
	if _, statErr := os.Stat(vaultPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no Vault file created on empty password, got stat err: %v", statErr)
	}

	firstOut, err := nook.InitVault(t.Context(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: vaulttest.MasterPassword("first-password"),
	})
	if err != nil {
		t.Fatalf("first InitVault failed: %v", err)
	}

	_, err = nook.InitVault(t.Context(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: vaulttest.MasterPassword("second-password"),
	})
	if !errors.Is(err, vault.ErrVaultAlreadyExists) {
		t.Fatalf("expected ErrVaultAlreadyExists on second InitVault, got %v", err)
	}

	header, _, err := store.ReadVaultMetadata(t.Context(), vaultPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata after rejected overwrite: %v", err)
	}
	if header.ID != firstOut.VaultID {
		t.Fatalf("expected original VaultID %v preserved, got %v", firstOut.VaultID, header.ID)
	}
}

func TestInitVault_RejectsABlankPath(t *testing.T) {
	nook, _, _ := newTestNook(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	if _, err := nook.InitVault(t.Context(), app.InitVaultInput{
		Path:           "  ",
		MasterPassword: vaulttest.MasterPassword("first-password"),
	}); err == nil {
		t.Fatal("blank path: want error")
	}
}
