package app_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// panickingStore opens real sessions whose Secret and Key Slot reads panic, standing in for a bug below an action.
type panickingStore struct {
	app.VaultStore
}

func (s panickingStore) OpenSession(ctx context.Context, path string) (app.SessionStore, error) {
	sess, err := s.VaultStore.OpenSession(ctx, path)
	if err != nil {
		return nil, err
	}
	return panickingSessionStore{SessionStore: sess}, nil
}

type panickingSessionStore struct {
	app.SessionStore
}

func (panickingSessionStore) LoadSecretCiphertext(context.Context, id.UUID) ([]byte, error) {
	panic("secret read failed")
}

func (panickingSessionStore) ListKeySlots(context.Context) ([]vault.KeySlot, error) {
	panic("key slot read failed")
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

	nook := app.New(app.Config{
		Store:         panickingStore{VaultStore: h.store},
		Crypto:        h.env,
		IdentityFiles: failingIdentityWriter{},
		Clock:         h.clock,
	})

	for name, action := range map[string]func(*app.VaultSession){
		"GetEntry":     func(s *app.VaultSession) { _, _ = s.GetEntry(ctx, "Bastion") },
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
		t.Run(name, func(t *testing.T) {
			sess, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
				Path:       h.vaultPath,
				Credential: app.MasterPasswordCredential{Password: secret.NewString("master-secret-123")},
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
		})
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
		"GetEntry":    func() error { _, err := sess.GetEntry(ctx, "x"); return err },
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
