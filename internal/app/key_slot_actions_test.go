package app_test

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
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestKeySlotActions_ListO1PasswordRotationSlotRevocationAndLockoutGuard(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 14, 30, 0, 0, time.UTC)
	clk := &manualClock{now: t0}

	store := sqlite.NewStore()
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	openSession := func(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (app.VaultSession, error) {
		cipher, err := env.NewEntryCipher(header, vaultKey)
		if err != nil {
			return nil, err
		}
		return store.OpenSession(ctx, path, cipher)
	}

	vaultPath := filepath.Join(t.TempDir(), "vault.nook")
	initAct := app.NewInitVault(store, env, rand.Reader, clk)
	unlockAct := app.NewUnlockVault(app.NewVaultKeyAuthenticator(store, env), openSession)
	addAct := app.NewAddEntry(rand.Reader, clk)
	getAct := app.NewGetEntry()
	listSlotsAct := app.NewListKeySlots()
	changePwAct := app.NewChangeMasterPassword(app.NewVaultKeyAuthenticator(store, env), store, env, clk)
	removeSlotAct := app.NewRemoveKeySlot()

	initOut, err := initAct.Execute(ctx, app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: secret.NewString("old-master-pw"),
	})
	if err != nil {
		t.Fatalf("InitVault: %v", err)
	}

	// Seed an Entry before rotating the Master Password.
	sess1, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("old-master-pw")},
	})
	if err != nil {
		t.Fatalf("UnlockVault 1: %v", err)
	}
	added, err := addAct.Execute(ctx, sess1, app.AddEntryInput{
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
	slotsOut, err := listSlotsAct.Execute(ctx, sess1)
	if err != nil || len(slotsOut.Slots) != 1 || slotsOut.Slots[0].ID != initOut.KeySlotID {
		t.Fatalf("unexpected ListKeySlots output: %+v err=%v", slotsOut, err)
	}
	if _, err := removeSlotAct.Execute(ctx, sess1, app.RemoveKeySlotInput{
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
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.Metadata.ID.String()).Scan(&beforeMeta, &beforeSecret); err != nil {
		t.Fatalf("snapshot raw entry ciphertexts: %v", err)
	}

	// 2. Wrong current password fails ChangeMasterPassword cleanly.
	if _, err := changePwAct.Execute(ctx, app.ChangeMasterPasswordInput{
		Path:              vaultPath,
		Credential:        app.MasterPasswordCredential{Password: secret.NewString("wrong-current-pw")},
		NewMasterPassword: secret.NewString("new-master-pw"),
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected ErrInvalidUnlockCredential on wrong current password, got %v", err)
	}

	// 3. Valid ChangeMasterPassword re-wraps Vault Key, zeroes inputs, invalidates old password, and preserves Entry ciphertexts byte-for-byte!
	clk.now = t0.Add(10 * time.Minute)
	rawCur := []byte("old-master-pw")
	rawNew := []byte("new-master-pw")
	rotOut, err := changePwAct.Execute(ctx, app.ChangeMasterPasswordInput{
		Path:              vaultPath,
		Credential:        app.MasterPasswordCredential{Password: secret.TakeBytes(rawCur)},
		NewMasterPassword: secret.TakeBytes(rawNew),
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
	if _, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("old-master-pw")},
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected old Master Password rejected after rotation, got %v", err)
	}

	// Raw Entry ciphertexts in SQLite MUST be byte-for-byte identical (no Entry re-encryption!).
	var afterMeta, afterSecret []byte
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.Metadata.ID.String()).Scan(&afterMeta, &afterSecret); err != nil {
		t.Fatalf("read raw entry ciphertexts after rotation: %v", err)
	}
	if !bytes.Equal(beforeMeta, afterMeta) || !bytes.Equal(beforeSecret, afterSecret) {
		t.Fatal("expected ChangeMasterPassword to re-wrap Vault Key in O(1) without rewriting Entry ciphertexts")
	}

	// New Master Password unlocks and decrypts the pre-existing Entry cleanly!
	sess2, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("new-master-pw")},
	})
	if err != nil {
		t.Fatalf("UnlockVault with new password failed: %v", err)
	}
	defer func() { _ = sess2.Close() }()

	got, err := getAct.Execute(ctx, sess2, app.GetEntryInput{Selector: "ProductionDB"})
	if err != nil {
		t.Fatalf("GetEntry after password rotation failed: %v", err)
	}
	if got.Entry.Secret.(*secret.Login).Password.UnsafeString() != "db-super-secret" {
		t.Fatal("unexpected decrypted Entry password after Master Password rotation")
	}
	got.Entry.Zero()

	// 4. Add a second KeySlot, test RemoveKeySlot abort + revocation, then verify lockout guard re-engages on last slot.
	header, curSlots, _ := store.ReadVaultMetadata(ctx, vaultPath)
	vk, _ := env.UnwrapMasterPasswordSlot(header, curSlots[0], secret.NewString("new-master-pw"))
	secondSlot, _ := env.WrapMasterPasswordSlot(header, vk, secret.NewString("backup-recovery-pw"), "Emergency Backup", clk.now.Add(time.Minute))
	vk.Zero()
	if err := store.AddKeySlot(ctx, vaultPath, secondSlot); err != nil {
		t.Fatalf("seed second slot: %v", err)
	}

	if _, err := removeSlotAct.Execute(ctx, sess2, app.RemoveKeySlotInput{
		Selector: "Emergency Backup",
		Confirm: func(target vault.KeySlotSummary) (bool, error) {
			return false, nil
		},
	}); !errors.Is(err, app.ErrKeySlotRemovalAborted) {
		t.Fatalf("expected ErrKeySlotRemovalAborted on declined confirmation, got %v", err)
	}

	remOut, err := removeSlotAct.Execute(ctx, sess2, app.RemoveKeySlotInput{
		Selector: secondSlot.Summary().ShortID(),
	})
	if err != nil || remOut.Removed.ID != secondSlot.ID {
		t.Fatalf("RemoveKeySlot failed: out=%+v err=%v", remOut, err)
	}

	// Revoked backup slot can no longer unlock the Vault, and remaining slot is once again protected by ErrLastKeySlot.
	if _, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("backup-recovery-pw")},
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected revoked KeySlot credential rejected, got %v", err)
	}
	if _, err := removeSlotAct.Execute(ctx, sess2, app.RemoveKeySlotInput{
		Selector: rotOut.KeySlot.ShortID(),
	}); !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("expected ErrLastKeySlot re-engaged on sole remaining slot, got %v", err)
	}
}
