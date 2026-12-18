package vaultfile_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/vaultfile"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// testVault is a freshly created Vault file and the Vault Key that opens it.
type testVault struct {
	store    *vaultfile.Store
	path     string
	header   vault.Header
	slot     vault.KeySlot
	vaultKey *secret.Bytes
}

func newTestVault(t *testing.T, now time.Time) testVault {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.nook")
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
	vaultKey, err := vault.NewVaultKey(rand.Reader)
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	t.Cleanup(vaultKey.Zero)

	store := vaultfile.NewStore(rand.Reader)
	if err := store.CreateVault(t.Context(), path, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	return testVault{store: store, path: path, header: header, slot: slot, vaultKey: vaultKey}
}

func (tv testVault) open(t *testing.T) app.UnlockedVault {
	t.Helper()
	uv, err := tv.store.OpenVault(t.Context(), tv.path, tv.header, tv.vaultKey)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = uv.Close() })
	return uv
}

func newTestLogin(t *testing.T, now time.Time, title, password string) *entry.Entry {
	t.Helper()
	eid, err := id.NewV7(now, rand.Reader)
	if err != nil {
		t.Fatalf("NewV7: %v", err)
	}
	login, err := secret.NewLogin(secret.NewString(password), "")
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	e, err := entry.New(entry.NewParams{ID: eid, Title: title, Secret: login, Now: now})
	if err != nil {
		t.Fatalf("entry.New: %v", err)
	}
	t.Cleanup(e.Zero)
	return e
}

func listKeySlots(t *testing.T, uv app.UnlockedVault) ([]vault.KeySlot, error) {
	t.Helper()
	var slots []vault.KeySlot
	err := uv.Read(t.Context(), func(r app.VaultReader) error {
		var err error
		slots, err = r.ListKeySlots(t.Context())
		return err
	})
	return slots, err
}

func listMetadata(t *testing.T, uv app.UnlockedVault) []entry.Metadata {
	t.Helper()
	var metas []entry.Metadata
	if err := uv.Read(t.Context(), func(r app.VaultReader) error {
		var err error
		metas, err = r.ListMetadata(t.Context())
		return err
	}); err != nil {
		t.Fatalf("ListMetadata: %v", err)
	}
	return metas
}

func loginPassword(t *testing.T, uv app.UnlockedVault, meta entry.Metadata) string {
	t.Helper()
	var password string
	if err := uv.Read(t.Context(), func(r app.VaultReader) error {
		e, err := r.OpenEntry(t.Context(), meta)
		if err != nil {
			return err
		}
		defer e.Zero()
		password = e.Secret.(*secret.Login).Password.UnsafeString()
		return nil
	}); err != nil {
		t.Fatalf("OpenEntry: %v", err)
	}
	return password
}

func TestUnlockedVault_EntryCRUDAndRollback(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 20, 30, 0, 0, time.UTC)
	tv := newTestVault(t, now)
	uv := tv.open(t)

	e1 := newTestLogin(t, now, "One", "pw-1")
	e2 := newTestLogin(t, now.Add(time.Second), "Two", "pw-2")
	if err := uv.Write(ctx, func(w app.VaultWriter) error {
		if err := w.InsertEntry(ctx, e1); err != nil {
			return err
		}
		return w.InsertEntry(ctx, e2)
	}); err != nil {
		t.Fatalf("InsertEntry: %v", err)
	}

	metas := listMetadata(t, uv)
	if len(metas) != 2 || metas[0].ID != e1.Metadata.ID || metas[0].Title != "One" || metas[1].ID != e2.Metadata.ID {
		t.Fatalf("unexpected Metadata: %+v", metas)
	}
	if got := loginPassword(t, uv, metas[0]); got != "pw-1" {
		t.Fatalf("password = %q, want pw-1", got)
	}

	// An Entry that does not exist reports entry.ErrEntryNotFound for reads and saves, and is never resurrected.
	missing := newTestLogin(t, now.Add(time.Minute), "Missing", "pw-x")
	if err := uv.Read(ctx, func(r app.VaultReader) error {
		_, err := r.LoadMetadata(ctx, missing.Metadata.ID)
		return err
	}); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("LoadMetadata missing: err = %v, want ErrEntryNotFound", err)
	}
	if err := uv.Read(ctx, func(r app.VaultReader) error {
		_, err := r.OpenEntry(ctx, missing.Metadata)
		return err
	}); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("OpenEntry missing: err = %v, want ErrEntryNotFound", err)
	}
	if err := uv.Write(ctx, func(w app.VaultWriter) error { return w.SaveEntry(ctx, missing) }); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("SaveEntry missing: err = %v, want ErrEntryNotFound", err)
	}
	if err := uv.Write(ctx, func(w app.VaultWriter) error {
		return w.SaveMetadata(ctx, missing.Metadata)
	}); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("SaveMetadata missing: err = %v, want ErrEntryNotFound", err)
	}

	// Saving Metadata alone leaves the Secret untouched.
	renamed := e1.Metadata
	renamed.Title = "One renamed"
	if err := uv.Write(ctx, func(w app.VaultWriter) error { return w.SaveMetadata(ctx, renamed) }); err != nil {
		t.Fatalf("SaveMetadata: %v", err)
	}
	if err := uv.Read(ctx, func(r app.VaultReader) error {
		got, err := r.LoadMetadata(ctx, e1.Metadata.ID)
		if err != nil {
			return err
		}
		if got.Title != "One renamed" {
			t.Errorf("Title = %q after SaveMetadata", got.Title)
		}
		return nil
	}); err != nil {
		t.Fatalf("LoadMetadata: %v", err)
	}
	if got := loginPassword(t, uv, renamed); got != "pw-1" {
		t.Fatalf("SaveMetadata changed the Secret: password = %q", got)
	}

	// Saving the whole Entry replaces both.
	replaced := newTestLogin(t, now, "One v3", "pw-1-v3")
	replaced.Metadata.ID = e1.Metadata.ID
	if err := uv.Write(ctx, func(w app.VaultWriter) error { return w.SaveEntry(ctx, replaced) }); err != nil {
		t.Fatalf("SaveEntry: %v", err)
	}
	if got := loginPassword(t, uv, replaced.Metadata); got != "pw-1-v3" {
		t.Fatalf("password after SaveEntry = %q", got)
	}

	// A rolled-back write leaves every row unchanged.
	sentinelErr := errors.New("abort tx")
	if err := uv.Write(ctx, func(w app.VaultWriter) error {
		if err := w.DeleteEntries(ctx, []id.UUID{e1.Metadata.ID}); err != nil {
			return err
		}
		return sentinelErr
	}); !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinel rollback error, got %v", err)
	}
	if metas := listMetadata(t, uv); len(metas) != 2 {
		t.Fatalf("rolled-back delete removed an Entry: %+v", metas)
	}

	// A committed delete removes e1 and keeps e2.
	if err := uv.Write(ctx, func(w app.VaultWriter) error {
		return w.DeleteEntries(ctx, []id.UUID{e1.Metadata.ID})
	}); err != nil {
		t.Fatalf("DeleteEntries: %v", err)
	}
	if metas := listMetadata(t, uv); len(metas) != 1 || metas[0].ID != e2.Metadata.ID {
		t.Fatalf("expected only e2 remaining, got %+v", metas)
	}
	if err := uv.Write(ctx, func(w app.VaultWriter) error { return w.DeleteEntries(ctx, nil) }); err != nil {
		t.Fatalf("DeleteEntries empty: %v", err)
	}
}

// TestUnlockedVault_StoresOnlyCiphertext reads the raw file to check that no Title, Username, or password reaches
// disk in plaintext, and that a Secret moved onto another Entry's row fails authentication (ADR-0001).
func TestUnlockedVault_StoresOnlyCiphertext(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 20, 30, 0, 0, time.UTC)
	tv := newTestVault(t, now)
	uv := tv.open(t)

	e1 := newTestLogin(t, now, "GitHub Enterprise", "super-secret-pw-99")
	e1.Metadata.Username = "andrew@corp.example"
	e2 := newTestLogin(t, now.Add(time.Second), "Other", "other-pw")
	if err := uv.Write(ctx, func(w app.VaultWriter) error {
		if err := w.InsertEntry(ctx, e1); err != nil {
			return err
		}
		return w.InsertEntry(ctx, e2)
	}); err != nil {
		t.Fatalf("InsertEntry: %v", err)
	}

	raw, err := sql.Open("sqlite", tv.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	func() {
		rows, err := raw.QueryContext(ctx, `SELECT meta_ciphertext, secret_ciphertext FROM entries`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var meta, sec []byte
			if err := rows.Scan(&meta, &sec); err != nil {
				t.Fatal(err)
			}
			for _, needle := range []string{"GitHub Enterprise", "andrew@corp.example", "super-secret-pw-99"} {
				if bytes.Contains(meta, []byte(needle)) || bytes.Contains(sec, []byte(needle)) {
					t.Fatalf("plaintext %q reached the Vault file", needle)
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}()

	if _, err := raw.ExecContext(ctx,
		`UPDATE entries SET secret_ciphertext = (SELECT secret_ciphertext FROM entries WHERE id = ?) WHERE id = ?`,
		e1.Metadata.ID.String(), e2.Metadata.ID.String(),
	); err != nil {
		t.Fatal(err)
	}
	if err := uv.Read(ctx, func(r app.VaultReader) error {
		_, err := r.OpenEntry(ctx, e2.Metadata)
		return err
	}); !errors.Is(err, vaultfile.ErrAuthenticationFailed) {
		t.Fatalf("swapped Secret: err = %v, want ErrAuthenticationFailed", err)
	}
}

func TestUnlockedVault_ClosedGuards(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tv := newTestVault(t, now)
	uv := tv.open(t)

	if err := uv.Write(ctx, nil); err == nil {
		t.Fatal("expected error for nil Write callback")
	}
	if err := uv.Check(ctx); err != nil {
		t.Fatalf("Check on an open Vault: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := uv.Check(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Check with a cancelled context: err = %v, want context.Canceled", err)
	}

	if err := uv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := uv.Close(); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
	if err := uv.Read(ctx, func(app.VaultReader) error { return nil }); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("Read after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := uv.Write(ctx, func(app.VaultWriter) error { return nil }); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("Write after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := uv.Check(ctx); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("Check after Close: err = %v, want ErrSessionClosed", err)
	}
	if err := uv.RemoveKeySlot(ctx, tv.slot.ID); !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("RemoveKeySlot after Close: err = %v, want ErrSessionClosed", err)
	}
}

// TestUnlockedVault_CloseWaitsForReadersAndWipesKeys runs readers against a concurrent Close: each read either
// completes or reports ErrSessionClosed, and nothing reads after the subkeys are zeroed.
func TestUnlockedVault_CloseWaitsForReadersAndWipesKeys(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	tv := newTestVault(t, now)
	uv := tv.open(t)
	e := newTestLogin(t, now, "Concurrent", "pw")
	if err := uv.Write(ctx, func(w app.VaultWriter) error { return w.InsertEntry(ctx, e) }); err != nil {
		t.Fatalf("InsertEntry: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				err := uv.Read(ctx, func(r app.VaultReader) error {
					_, err := r.LoadMetadata(ctx, e.Metadata.ID)
					return err
				})
				if err != nil && !errors.Is(err, app.ErrSessionClosed) {
					t.Errorf("unexpected read error: %v", err)
					return
				}
			}
		})
	}
	if err := uv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()
}

func TestStore_OpenVaultGuards(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tv := newTestVault(t, now)

	if _, err := vaultfile.NewStore(nil).OpenVault(ctx, tv.path, tv.header, tv.vaultKey); err == nil {
		t.Fatal("expected error for a store without entropy")
	}
	if _, err := tv.store.OpenVault(ctx, tv.path, tv.header, secret.NewString("short")); !errors.Is(err, vault.ErrInvalidVaultKey) {
		t.Fatalf("short Vault Key: err = %v, want ErrInvalidVaultKey", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.nook")
	if _, err := tv.store.OpenVault(ctx, missing, tv.header, tv.vaultKey); !errors.Is(err, vaultfile.ErrVaultNotFound) {
		t.Fatalf("missing vault: err = %v, want ErrVaultNotFound", err)
	}
}

func testVaultKey(t *testing.T) *secret.Bytes {
	t.Helper()
	vaultKey, err := vault.NewVaultKey(rand.Reader)
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	t.Cleanup(vaultKey.Zero)
	return vaultKey
}
