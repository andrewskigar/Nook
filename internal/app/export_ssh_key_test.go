package app_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/identityfile"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// racingPublicWriter wraps the real filesystem adapter and simulates another process creating <path>.pub after
// the export's existence check but before its public key write, forcing the public write to fail.
type racingPublicWriter struct {
	*identityfile.Writer
}

func (w racingPublicWriter) WritePublic(path string, content []byte) error {
	if err := os.WriteFile(path, []byte("racer public key"), 0o644); err != nil {
		return err
	}
	return w.Writer.WritePublic(path, content)
}

// The CLI cannot reach a failing public key write after a successful pre-check, so rollback is exercised here
// against real files on disk.
func TestExportSSHKey_FailedPublicWriteRemovesJustCreatedPrivateKey(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC))

	racingNook := app.New(app.Config{
		Store:         h.store,
		Crypto:        h.env,
		IdentityFiles: racingPublicWriter{identityfile.NewWriter()},
		Clock:         h.clock,
	})
	sess, err := racingNook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("master-secret-123")},
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Deploy",
		Secret: &app.AddSSHKeyInput{Source: app.GenerateSSHKey{}},
	}); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	keyPath := filepath.Join(t.TempDir(), "id_deploy")
	_, err = sess.ExportSSHKey(ctx, app.ExportSSHKeyInput{
		Selector:      "Deploy",
		Path:          keyPath,
		IncludePublic: true,
	})
	if !errors.Is(err, app.ErrIdentityFileExists) {
		t.Fatalf("expected ErrIdentityFileExists from the racing public key, got %v", err)
	}

	if _, statErr := os.Lstat(keyPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("private key file was left behind after failed public write (err=%v)", statErr)
	}
	got, readErr := os.ReadFile(keyPath + ".pub")
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != "racer public key" {
		t.Fatalf("racing public key file was modified: %q", got)
	}
}
