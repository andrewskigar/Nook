package app_test

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/vaultfile"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func TestKeySlotActions_ListO1PasswordRotationSlotRevocationAndLockoutGuard(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 8, 14, 30, 0, 0, time.UTC)
	clk := &manualClock{now: t0}

	store := vaultfile.NewStore(rand.Reader)
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	nook := app.New(app.Config{
		Store:  store,
		Crypto: env,
		Clock:  clk,
	})

	vaultPath := filepath.Join(t.TempDir(), "vault.nook")
	initOut, err := nook.InitVault(ctx, app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: vaulttest.MasterPassword("old-master-pw"),
	})
	if err != nil {
		t.Fatalf("InitVault: %v", err)
	}

	// Seed an Entry before rotating the Master Password.
	sess1, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("old-master-pw")},
	})
	if err != nil {
		t.Fatalf("UnlockVault 1: %v", err)
	}
	added, err := sess1.AddEntry(ctx, app.AddEntryInput{
		Title:    "ProductionDB",
		Username: "postgres",
		Secret: &app.AddLoginInput{
			Password: app.ExplicitPassword{Value: secret.NewString("db-super-secret")},
			Notes:    "do not lose",
		},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	// 1. ListKeySlots returns summary metadata without salts or wrapped keys, and RemoveKeySlot blocks removing the sole slot.
	slots, err := sess1.ListKeySlots(ctx)
	if err != nil || len(slots) != 1 || slots[0].ID != initOut.KeySlotID {
		t.Fatalf("unexpected ListKeySlots output: %+v err=%v", slots, err)
	}
	if _, err := sess1.RemoveKeySlot(ctx, app.RemoveKeySlotInput{
		Selector: initOut.KeySlotID.String(),
	}); !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("expected ErrLastKeySlot removing sole slot, got %v", err)
	}
	_ = sess1.Close()

	// Snapshot raw Entry ciphertexts on disk BEFORE Master Password rotation to prove O(1) rotation touches zero Entry rows!
	db, err := sql.Open("sqlite", vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	var beforeMeta, beforeSecret []byte
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.ID.String()).Scan(&beforeMeta, &beforeSecret); err != nil {
		t.Fatalf("snapshot raw entry ciphertexts: %v", err)
	}

	// 2. Wrong current password fails ChangeMasterPassword cleanly.
	if _, err := nook.ChangeMasterPassword(ctx, app.ChangeMasterPasswordInput{
		Path:              vaultPath,
		Credential:        app.MasterPasswordCredential{Password: vaulttest.MasterPassword("wrong-current-pw")},
		NewMasterPassword: vaulttest.MasterPassword("new-master-pw"),
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected ErrInvalidUnlockCredential on wrong current password, got %v", err)
	}

	// 3. Valid ChangeMasterPassword re-wraps Vault Key, zeroes inputs, invalidates old password, and preserves Entry ciphertexts byte-for-byte!
	clk.now = t0.Add(10 * time.Minute)
	rawCur := []byte("old-master-pw")
	rawNew := []byte("new-master-pw")
	rotOut, err := nook.ChangeMasterPassword(ctx, app.ChangeMasterPasswordInput{
		Path:              vaultPath,
		Credential:        app.MasterPasswordCredential{Password: vaulttest.TakeMasterPassword(rawCur)},
		NewMasterPassword: vaulttest.TakeMasterPassword(rawNew),
	})
	if err != nil {
		t.Fatalf("ChangeMasterPassword failed: %v", err)
	}
	for i, b := range rawCur {
		if b != 0 {
			t.Fatalf("expected current Master Password byte %d zeroed, got %d", i, b)
		}
	}
	for i, b := range rawNew {
		if b != 0 {
			t.Fatalf("expected NewMasterPassword byte %d zeroed, got %d", i, b)
		}
	}
	if rotOut.KeySlot.ID == initOut.KeySlotID {
		t.Fatal("expected rotated Master Password KeySlot to receive a fresh SlotID and salt")
	}

	// Old Master Password must immediately fail!
	if _, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("old-master-pw")},
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected old Master Password rejected after rotation, got %v", err)
	}

	// Raw Entry ciphertexts in SQLite MUST be byte-for-byte identical (no Entry re-encryption!).
	var afterMeta, afterSecret []byte
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.ID.String()).Scan(&afterMeta, &afterSecret); err != nil {
		t.Fatalf("read raw entry ciphertexts after rotation: %v", err)
	}
	if !bytes.Equal(beforeMeta, afterMeta) || !bytes.Equal(beforeSecret, afterSecret) {
		t.Fatal("expected ChangeMasterPassword to re-wrap Vault Key in O(1) without rewriting Entry ciphertexts")
	}

	// New Master Password unlocks and decrypts the pre-existing Entry cleanly!
	sess2, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("new-master-pw")},
	})
	if err != nil {
		t.Fatalf("UnlockVault with new password failed: %v", err)
	}
	defer func() { _ = sess2.Close() }()

	got, err := sess2.GetEntry(ctx, app.GetEntryInput{Selector: "ProductionDB"})
	if err != nil {
		t.Fatalf("GetEntry after password rotation failed: %v", err)
	}
	if reveal(t, got, "password") != "db-super-secret" {
		t.Fatal("unexpected decrypted Entry password after Master Password rotation")
	}
	got.Zero()

	// 4. Add a second KeySlot, test RemoveKeySlot abort + revocation, then verify lockout guard re-engages on last slot.
	header, curSlots, _ := store.ReadVaultMetadata(ctx, vaultPath)
	vk, _ := env.UnwrapMasterPasswordSlot(header, curSlots[0], vaulttest.MasterPassword("new-master-pw"))
	secondSlot, _ := env.WrapMasterPasswordSlot(header, vk, vaulttest.MasterPassword("backup-recovery-pw"), "Emergency Backup", clk.now.Add(time.Minute))
	vk.Zero()
	if err := store.AddKeySlot(ctx, vaultPath, secondSlot); err != nil {
		t.Fatalf("seed second slot: %v", err)
	}

	if _, err := sess2.RemoveKeySlot(ctx, app.RemoveKeySlotInput{
		Selector: "Emergency Backup",
		Confirm: func(target vault.KeySlotSummary) (bool, error) {
			return false, nil
		},
	}); !errors.Is(err, app.ErrKeySlotRemovalAborted) {
		t.Fatalf("expected ErrKeySlotRemovalAborted on declined confirmation, got %v", err)
	}

	remOut, err := sess2.RemoveKeySlot(ctx, app.RemoveKeySlotInput{
		Selector: secondSlot.Summary().ShortID(),
	})
	if err != nil || remOut.ID != secondSlot.ID {
		t.Fatalf("RemoveKeySlot failed: out=%+v err=%v", remOut, err)
	}

	// Revoked backup slot can no longer unlock the Vault, and remaining slot is once again protected by ErrLastKeySlot.
	if _, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("backup-recovery-pw")},
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected revoked KeySlot credential rejected, got %v", err)
	}
	if _, err := sess2.RemoveKeySlot(ctx, app.RemoveKeySlotInput{
		Selector: rotOut.KeySlot.ShortID(),
	}); !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("expected ErrLastKeySlot re-engaged on sole remaining slot, got %v", err)
	}
}
