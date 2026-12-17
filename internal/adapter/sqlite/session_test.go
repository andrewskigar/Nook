package sqlite_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func newTestVaultForSession(t *testing.T, now time.Time) (*sqlite.Store, string) {
	t.Helper()
	vaultPath := filepath.Join(t.TempDir(), "vault.nook")
	header, err := vault.NewHeader(now, rand.Reader)
	if err != nil {
		t.Fatalf("NewHeader: %v", err)
	}
	params := vault.DefaultArgon2Params()
	params.Salt = bytes.Repeat([]byte{0x11}, vault.DefaultSaltLength)
	slotID, err := id.NewV7(now, rand.Reader)
	if err != nil {
		t.Fatalf("NewV7: %v", err)
	}
	slot, err := vault.NewMasterPasswordSlot(slotID, header.ID, "Master Password", params, []byte("wrapped-vault-key"), now)
	if err != nil {
		t.Fatalf("NewMasterPasswordSlot: %v", err)
	}

	store := sqlite.NewStore()
	if err := store.CreateVault(t.Context(), vaultPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	return store, vaultPath
}

func TestSession_OpaqueCiphertextCRUDAndRollback(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 20, 30, 0, 0, time.UTC)
	store, vaultPath := newTestVaultForSession(t, now)

	sess, err := store.OpenSession(ctx, vaultPath)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	eid1, _ := id.NewV7(now, rand.Reader)
	eid2, _ := id.NewV7(now.Add(time.Second), rand.Reader)
	meta1 := []byte("opaque-meta-ciphertext-1")
	sec1 := []byte("opaque-secret-ciphertext-1")
	meta2 := []byte("opaque-meta-ciphertext-2")
	sec2 := []byte("opaque-secret-ciphertext-2")

	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		if err := tx.InsertEntryCiphertexts(ctx, eid1, meta1, sec1); err != nil {
			return err
		}
		return tx.InsertEntryCiphertexts(ctx, eid2, meta2, sec2)
	}); err != nil {
		t.Fatalf("InsertEntryCiphertexts: %v", err)
	}

	rows, err := sess.ListMetadataCiphertexts(ctx)
	if err != nil {
		t.Fatalf("ListMetadataCiphertexts: %v", err)
	}
	if len(rows) != 2 || rows[0].EntryID != eid1 || !bytes.Equal(rows[0].Ciphertext, meta1) ||
		rows[1].EntryID != eid2 || !bytes.Equal(rows[1].Ciphertext, meta2) {
		t.Fatalf("unexpected metadata rows: %+v", rows)
	}

	gotSecret1, err := sess.LoadSecretCiphertext(ctx, eid1)
	if err != nil || !bytes.Equal(gotSecret1, sec1) {
		t.Fatalf("LoadSecretCiphertext = %q, %v", gotSecret1, err)
	}

	missingID, _ := id.NewV7(now.Add(time.Minute), rand.Reader)
	if _, err := sess.LoadSecretCiphertext(ctx, missingID); !errors.Is(err, app.ErrCiphertextNotFound) {
		t.Fatalf("expected ErrCiphertextNotFound for unknown Entry ID, got %v", err)
	}

	// Update Metadata ciphertext only; Secret ciphertext must remain untouched.
	meta1Updated := []byte("opaque-meta-ciphertext-1-updated")
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.UpdateMetadataCiphertext(ctx, eid1, meta1Updated)
	}); err != nil {
		t.Fatalf("UpdateMetadataCiphertext: %v", err)
	}
	gotMeta1, err := sess.LoadMetadataCiphertext(ctx, eid1)
	if err != nil || !bytes.Equal(gotMeta1, meta1Updated) {
		t.Fatalf("LoadMetadataCiphertext = %q, %v", gotMeta1, err)
	}
	gotSecret1After, err := sess.LoadSecretCiphertext(ctx, eid1)
	if err != nil || !bytes.Equal(gotSecret1After, sec1) {
		t.Fatalf("Secret ciphertext changed unexpectedly: %q, %v", gotSecret1After, err)
	}

	// Update both ciphertexts; updating a missing ID must fail with ErrCiphertextNotFound (never resurrect).
	meta1V3 := []byte("opaque-meta-ciphertext-1-v3")
	sec1V3 := []byte("opaque-secret-ciphertext-1-v3")
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.UpdateEntryCiphertexts(ctx, eid1, meta1V3, sec1V3)
	}); err != nil {
		t.Fatalf("UpdateEntryCiphertexts: %v", err)
	}
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.UpdateEntryCiphertexts(ctx, missingID, meta1V3, sec1V3)
	}); !errors.Is(err, app.ErrCiphertextNotFound) {
		t.Fatalf("UpdateEntryCiphertexts missing ID: got %v, want ErrCiphertextNotFound", err)
	}
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.UpdateMetadataCiphertext(ctx, missingID, meta1V3)
	}); !errors.Is(err, app.ErrCiphertextNotFound) {
		t.Fatalf("UpdateMetadataCiphertext missing ID: got %v, want ErrCiphertextNotFound", err)
	}

	// Rolled-back transaction must leave rows unchanged.
	sentinelErr := errors.New("abort tx")
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		if err := tx.DeleteEntryCiphertexts(ctx, []id.UUID{eid1}); err != nil {
			return err
		}
		return sentinelErr
	}); !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinel rollback error, got %v", err)
	}
	if gotMeta, err := sess.LoadMetadataCiphertext(ctx, eid1); err != nil || !bytes.Equal(gotMeta, meta1V3) {
		t.Fatalf("expected rolled-back delete to preserve eid1, got %q, %v", gotMeta, err)
	}

	// Committed delete removes eid1 while keeping eid2 intact.
	if err := sess.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.DeleteEntryCiphertexts(ctx, []id.UUID{eid1})
	}); err != nil {
		t.Fatalf("DeleteEntryCiphertexts: %v", err)
	}
	afterRows, err := sess.ListMetadataCiphertexts(ctx)
	if err != nil || len(afterRows) != 1 || afterRows[0].EntryID != eid2 {
		t.Fatalf("expected only eid2 remaining, got %+v, %v", afterRows, err)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close session: %v", err)
	}
	if _, err := sess.LoadSecretCiphertext(ctx, eid2); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed after Close, got %v", err)
	}
}
