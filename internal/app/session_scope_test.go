package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

// panickingStore opens real sessions that panic on reads, standing in for a bug below an action. Secret and Key Slot
// reads always panic; Entry Metadata reads panic, inside and outside write transactions, when metadata is set.
type panickingStore struct {
	app.VaultStore
	metadata bool
}

func (s panickingStore) OpenVault(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (app.UnlockedVault, error) {
	uv, err := s.VaultStore.OpenVault(ctx, path, header, vaultKey)
	if err != nil {
		return nil, err
	}
	return panickingVault{UnlockedVault: uv, metadata: s.metadata}, nil
}

// panickingVault hands actions scopes that panic while the real Vault's lock and write transaction are held.
type panickingVault struct {
	app.UnlockedVault
	metadata bool
}

func (v panickingVault) Read(ctx context.Context, fn func(r app.VaultReader) error) error {
	return v.UnlockedVault.Read(ctx, func(r app.VaultReader) error {
		return fn(panickingReader{VaultReader: r, metadata: v.metadata})
	})
}

func (v panickingVault) Write(ctx context.Context, fn func(w app.VaultWriter) error) error {
	return v.UnlockedVault.Write(ctx, func(w app.VaultWriter) error {
		return fn(panickingWriter{VaultWriter: w})
	})
}

type panickingReader struct {
	app.VaultReader
	metadata bool
}

func (r panickingReader) ListMetadata(ctx context.Context) ([]entry.Metadata, error) {
	if r.metadata {
		panic("metadata read failed")
	}
	return r.VaultReader.ListMetadata(ctx)
}

func (panickingReader) OpenEntry(context.Context, entry.Metadata) (*entry.Entry, error) {
	panic("secret read failed")
}

func (panickingReader) ListKeySlots(context.Context) ([]vault.KeySlot, error) {
	panic("key slot read failed")
}

type panickingWriter struct {
	app.VaultWriter
}

func (panickingWriter) ListMetadata(context.Context) ([]entry.Metadata, error) {
	panic("metadata read failed")
}

func (panickingWriter) InsertEntry(context.Context, *entry.Entry) error {
	panic("insert failed")
}

// assertPanicLeavesVaultUsable runs a panicking action on its own session, then requires that the session still closes
// (so key material is wiped) and that another session can still write (so no write transaction is left open).
func assertPanicLeavesVaultUsable(t *testing.T, h entryTestHarness, nook *app.Nook, action func(*app.VaultSession)) {
	t.Helper()
	sess, err := nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-secret-123")},
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected the store panic to reach the caller")
			}
		}()
		action(sess)
	}()

	closed := make(chan error, 1)
	go func() { closed <- sess.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close after panic: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked: the panicking action left the session locked, so key material cannot be wiped")
	}

	if _, err := h.unlock(t).AddEntry(t.Context(), app.AddEntryInput{
		Title:  "Written after panic",
		Secret: &app.AddSecureNoteInput{Content: secret.NewString("note")},
	}); err != nil {
		t.Fatalf("write from another session after panic: %v", err)
	}
}

func newPanickingNook(h entryTestHarness, metadata bool) *app.Nook {
	return app.New(app.Config{
		Store:         panickingStore{VaultStore: h.store, metadata: metadata},
		Crypto:        h.env,
		IdentityFiles: failingIdentityWriter{},
		Clock:         h.clock,
	})
}

func TestVaultSession_PanicDuringReadActionDoesNotBlockClose(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC))
	if _, err := h.unlock(t).AddEntry(ctx, app.AddEntryInput{
		Title:  "Bastion",
		Secret: &app.AddSSHKeyInput{Source: app.GenerateSSHKey{}},
	}); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	ref, err := entry.ParseSecretReference("nook://Bastion")
	if err != nil {
		t.Fatalf("ParseSecretReference: %v", err)
	}

	nook := newPanickingNook(h, false)
	for name, action := range map[string]func(*app.VaultSession){
		"GetEntry":     func(s *app.VaultSession) { _, _ = s.GetEntry(ctx, app.GetEntryInput{Selector: "Bastion"}) },
		"ListKeySlots": func(s *app.VaultSession) { _, _ = s.ListKeySlots(ctx) },
		"ResolveSecretReferences": func(s *app.VaultSession) {
			_, _ = s.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{
				Bindings: []app.SecretReferenceBinding{{Name: "KEY", Reference: ref}},
			})
		},
		"ExportSSHKey": func(s *app.VaultSession) {
			_, _ = s.ExportSSHKey(ctx, app.ExportSSHKeyInput{Selector: "Bastion", Path: filepath.Join(t.TempDir(), "id")})
		},
	} {
		t.Run(name, func(t *testing.T) { assertPanicLeavesVaultUsable(t, h, nook, action) })
	}
}

func TestVaultSession_PanicDuringMutatingActionDoesNotBlockClose(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 11, 10, 0, 0, time.UTC))

	nook := newPanickingNook(h, true)
	target := app.TransitionEntryInput{Selector: "x"}
	for name, action := range map[string]func(*app.VaultSession){
		"AddEntry": func(s *app.VaultSession) {
			_, _ = s.AddEntry(ctx, app.AddEntryInput{
				Title:  "Note",
				Secret: &app.AddSecureNoteInput{Content: secret.NewString("note")},
			})
		},
		"ArchiveEntry": func(s *app.VaultSession) { _, _ = s.ArchiveEntry(ctx, target) },
		"TrashEntry":   func(s *app.VaultSession) { _, _ = s.TrashEntry(ctx, target) },
		"RestoreEntry": func(s *app.VaultSession) { _, _ = s.RestoreEntry(ctx, target) },
		"UpdateEntry": func(s *app.VaultSession) {
			_, _ = s.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "x", Title: new("y")})
		},
		"PurgeEntries":  func(s *app.VaultSession) { _, _ = s.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "x"}) },
		"RemoveKeySlot": func(s *app.VaultSession) { _, _ = s.RemoveKeySlot(ctx, app.RemoveKeySlotInput{Selector: "x"}) },
	} {
		t.Run(name, func(t *testing.T) { assertPanicLeavesVaultUsable(t, h, nook, action) })
	}
}

type failingIdentityWriter struct{}

func (failingIdentityWriter) WriteKeypair(app.IdentityKeypairWrite) (string, error) {
	return "", errors.New("identity files must not be written")
}

func TestReadActions_ClosedSessionReportsErrSessionClosed(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 11, 5, 0, 0, time.UTC))
	sess := h.unlock(t)
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	for name, action := range map[string]func() error{
		"GetEntry":    func() error { _, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "x"}); return err },
		"ListEntries": func() error { _, err := sess.ListEntries(ctx, entry.Filter{}); return err },
		"ListKeySlots": func() error {
			_, err := sess.ListKeySlots(ctx)
			return err
		},
		"ResolveSecretReferences": func() error {
			_, err := sess.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{})
			return err
		},
		"ExportSSHKey": func() error {
			_, err := sess.ExportSSHKey(ctx, app.ExportSSHKeyInput{Selector: "x", Path: "id"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := action(); !errors.Is(err, app.ErrSessionClosed) {
				t.Fatalf("err = %v, want ErrSessionClosed", err)
			}
		})
	}
}

func TestExportSSHKeyInput_ValidateNeedsPathOrHomeDir(t *testing.T) {
	if err := (app.ExportSSHKeyInput{Selector: "Bastion", Path: " ", HomeDir: " "}).Validate(); err == nil {
		t.Fatal("expected an error when neither Path nor HomeDir is known")
	}
	for _, in := range []app.ExportSSHKeyInput{{Path: "id_prod"}, {HomeDir: "/home/ops"}} {
		if err := in.Validate(); err != nil {
			t.Fatalf("Validate(%+v) = %v", in, err)
		}
	}
}

func TestPurgeEntriesInput_ValidateNeedsExactlyOneTarget(t *testing.T) {
	if err := (app.PurgeEntriesInput{Selector: "Old", AllTrashed: true}).Validate(); err == nil {
		t.Fatal("expected an error for both a selector and all-trashed mode")
	}
	if err := (app.PurgeEntriesInput{Selector: "  "}).Validate(); !errors.Is(err, entry.ErrEmptySelector) {
		t.Fatalf("blank selector: err = %v, want ErrEmptySelector", err)
	}
	for _, in := range []app.PurgeEntriesInput{{Selector: "Old"}, {AllTrashed: true}} {
		if err := in.Validate(); err != nil {
			t.Fatalf("Validate(%+v) = %v", in, err)
		}
	}
}

func TestRemoveKeySlotInput_ValidateNeedsSelector(t *testing.T) {
	if err := (app.RemoveKeySlotInput{Selector: " "}).Validate(); !errors.Is(err, vault.ErrEmptyKeySlotSelector) {
		t.Fatalf("blank selector: err = %v, want ErrEmptyKeySlotSelector", err)
	}
	if err := (app.RemoveKeySlotInput{Selector: "Laptop"}).Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
}

// closeWhileAsking closes sess from another goroutine, as an idle auto-lock timer would while the user is being asked.
func closeWhileAsking(t *testing.T, sess *app.VaultSession) {
	t.Helper()
	closed := make(chan error, 1)
	go func() { closed <- sess.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close while asking: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Close blocked while the user was being asked")
	}
}

func TestMutatingActions_SessionClosedWhileAskingChangesNothing(t *testing.T) {
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 11, 20, 0, 0, time.UTC))

	t.Run("AddEntry during SSH passphrase prompt", func(t *testing.T) {
		ctx := t.Context()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("key-pass"))
		if err != nil {
			t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
		}
		sess := h.unlock(t)
		_, err = sess.AddEntry(ctx, app.AddEntryInput{
			Title: "Bastion",
			Secret: &app.AddSSHKeyInput{Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(pem.EncodeToMemory(block)),
				RequestPassphrase: func() (*secret.Bytes, error) {
					closeWhileAsking(t, sess)
					return secret.NewString("key-pass"), nil
				},
			}},
		})
		if !errors.Is(err, app.ErrSessionClosed) {
			t.Fatalf("err = %v, want ErrSessionClosed", err)
		}
		if all, err := h.unlock(t).ListEntries(ctx, entry.Filter{AllStatuses: true}); err != nil || len(all) != 0 {
			t.Fatalf("expected no Entry added, got %d (err=%v)", len(all), err)
		}
	})

	t.Run("UpdateEntry during Secret prompt", func(t *testing.T) {
		ctx := t.Context()
		h := newEntryTestHarness(t, time.Date(2026, 12, 17, 11, 30, 0, 0, time.UTC))
		sess := h.unlock(t)
		addLogin(t, sess, "GitHub")
		raw := []byte("pw-late")
		_, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
			Selector: "GitHub",
			Title:    new("Renamed"),
			RequestSecret: func(context.Context, entry.Metadata) (app.UpdateSecretInput, error) {
				closeWhileAsking(t, sess)
				return newPassword(raw), nil
			},
		})
		if !errors.Is(err, app.ErrSessionClosed) {
			t.Fatalf("err = %v, want ErrSessionClosed", err)
		}
		requireWiped(t, raw)
		if metas, err := h.unlock(t).ListEntries(ctx, entry.Filter{}); err != nil || len(metas) != 1 || metas[0].Title != "GitHub" {
			t.Fatalf("expected the Entry unchanged, got %+v (err=%v)", metas, err)
		}
	})

	t.Run("RemoveKeySlot during confirmation", func(t *testing.T) {
		ctx := t.Context()
		passkeys := newFakePasskeyProvider()
		nook := app.New(app.Config{Store: h.store, Crypto: h.env, Passkeys: passkeys, Clock: h.clock})
		if _, err := nook.AddPasskeySlot(ctx, app.AddPasskeySlotInput{
			Path:       h.vaultPath,
			Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-secret-123")},
			Label:      "Spare",
		}); err != nil {
			t.Fatalf("AddPasskeySlot: %v", err)
		}
		sess := h.unlock(t)
		_, err := sess.RemoveKeySlot(ctx, app.RemoveKeySlotInput{
			Selector: "Spare",
			Confirm: func(vault.KeySlotSummary) (bool, error) {
				closeWhileAsking(t, sess)
				return true, nil
			},
		})
		if !errors.Is(err, app.ErrSessionClosed) {
			t.Fatalf("err = %v, want ErrSessionClosed", err)
		}
		if slots, err := h.unlock(t).ListKeySlots(ctx); err != nil || len(slots) != 2 {
			t.Fatalf("expected both Key Slots kept, got %d (err=%v)", len(slots), err)
		}
	})
}
