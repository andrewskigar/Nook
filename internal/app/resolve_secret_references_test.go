package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func TestResolveSecretReferences_ActiveDedupExpiryAndInactiveRejection(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	// Empty bindings succeeds immediately without touching storage.
	emptyOut, err := sess.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{})
	if err != nil || len(emptyOut.Bindings) != 0 {
		t.Fatalf("empty ResolveSecretReferences = %+v, %v", emptyOut, err)
	}

	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:    "Prod DB",
		Username: "postgres",
		Secret: &app.AddLoginInput{
			Password: app.ExplicitPassword{Value: secret.NewString("db-pw-99")},
			Notes:    "primary cluster",
		},
	}); err != nil {
		t.Fatalf("add Prod DB: %v", err)
	}
	pastExp := t0.Add(-time.Hour)
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "CI Token",
		Secret: &app.AddAPITokenInput{
			Token:     secret.NewString("tok-expired-1"),
			ExpiresAt: &pastExp,
		},
	}); err != nil {
		t.Fatalf("add CI Token: %v", err)
	}
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Retired",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("old-pw")}},
	}); err != nil {
		t.Fatalf("add Retired: %v", err)
	}
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Retired"}); err != nil {
		t.Fatalf("ArchiveEntry: %v", err)
	}

	refPass, _ := entry.ParseSecretReference("nook://Prod DB")
	refUser, _ := entry.ParseSecretReference("nook://Prod DB/username")
	refTok, _ := entry.ParseSecretReference("nook://CI Token")

	out, err := sess.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{Bindings: []app.SecretReferenceBinding{
		{Name: "DB_PASS", Reference: refPass},
		{Name: "DB_USER", Reference: refUser},
		{Name: "CI_TOKEN", Reference: refTok},
	}})
	if err != nil {
		t.Fatalf("ResolveSecretReferences: %v", err)
	}
	if len(out.Bindings) != 3 {
		t.Fatalf("expected 3 bindings, got %d", len(out.Bindings))
	}
	if out.Bindings[0].Value.UnsafeString() != "db-pw-99" || !out.Bindings[0].Sensitive {
		t.Fatalf("unexpected DB_PASS binding: %+v", out.Bindings[0])
	}
	if out.Bindings[1].Value.UnsafeString() != "postgres" || out.Bindings[1].Sensitive {
		t.Fatalf("unexpected DB_USER binding: %+v", out.Bindings[1])
	}
	if out.Bindings[2].Value.UnsafeString() != "tok-expired-1" || !out.Bindings[2].Expired || out.Bindings[2].ExpiresAt == nil {
		t.Fatalf("unexpected expired CI_TOKEN binding: %+v", out.Bindings[2])
	}
	out.Zero()
	if !out.Bindings[0].Value.IsZeroed() {
		t.Fatal("expected ResolveSecretReferencesOutput.Zero() to wipe resolved secret buffers")
	}

	// Archived Entry fails with ErrInactiveSecretReference.
	refArchived, _ := entry.ParseSecretReference("nook://Retired")
	if _, err := sess.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{Bindings: []app.SecretReferenceBinding{{Name: "OLD", Reference: refArchived}}}); !errors.Is(err, entry.ErrInactiveSecretReference) {
		t.Fatalf("archived reference: err = %v, want ErrInactiveSecretReference", err)
	}

	// Multiple non-Active Entries sharing a title must ALSO report ErrInactiveSecretReference (not ErrEntryNotFound).
	retired2, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Retired",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("old-pw-2")}},
	})
	if err != nil {
		t.Fatalf("add Retired 2: %v", err)
	}
	if _, err := sess.TrashEntry(ctx, app.TransitionEntryInput{Selector: retired2.ID.String()}); err != nil {
		t.Fatalf("TrashEntry Retired 2: %v", err)
	}
	if _, err := sess.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{Bindings: []app.SecretReferenceBinding{{Name: "OLD_DUP", Reference: refArchived}}}); !errors.Is(err, entry.ErrInactiveSecretReference) {
		t.Fatalf("multiple non-Active references: err = %v, want ErrInactiveSecretReference", err)
	}

	// Unknown Entry fails with ErrEntryNotFound.
	refMissing, _ := entry.ParseSecretReference("nook://DoesNotExist")
	if _, err := sess.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{Bindings: []app.SecretReferenceBinding{{Name: "MISSING", Reference: refMissing}}}); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("missing reference: err = %v, want ErrEntryNotFound", err)
	}

	// Unknown field fails cleanly and zeroes already-resolved bindings.
	refBadField, _ := entry.ParseSecretReference("nook://Prod DB/nonexistent")
	if _, err := sess.ResolveSecretReferences(ctx, app.ResolveSecretReferencesInput{Bindings: []app.SecretReferenceBinding{
		{Name: "DB_PASS", Reference: refPass},
		{Name: "BAD", Reference: refBadField},
	}}); err == nil {
		t.Fatal("expected error for unknown Entry field")
	}
}

func TestExportSSHKey_DefaultFilenamesAndValidationGuards(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	// Seed Ed25519, RSA, ECDSA, and a Login Entry.
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "EdKey",
		Secret: &app.AddSSHKeyInput{Source: app.GenerateSSHKey{}},
	}); err != nil {
		t.Fatal(err)
	}
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaBlock, _ := ssh.MarshalPrivateKey(rsaPriv, "")
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "RSAKey",
		Secret: &app.AddSSHKeyInput{Source: app.ImportSSHKey{PrivateKey: secret.NewBytes(pem.EncodeToMemory(rsaBlock))}},
	}); err != nil {
		t.Fatal(err)
	}
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecBlock, _ := ssh.MarshalPrivateKey(ecPriv, "")
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "ECKey",
		Secret: &app.AddSSHKeyInput{Source: app.ImportSSHKey{PrivateKey: secret.NewBytes(pem.EncodeToMemory(ecBlock))}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "NotSSH",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw")}},
	}); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	for title, wantName := range map[string]string{
		"EdKey":  "id_ed25519",
		"RSAKey": "id_rsa",
		"ECKey":  "id_ecdsa",
	} {
		out, err := sess.ExportSSHKey(ctx, app.ExportSSHKeyInput{
			Selector:      title,
			HomeDir:       home,
			IncludePublic: true,
		})
		if err != nil {
			t.Fatalf("ExportSSHKey(%s): %v", title, err)
		}
		if filepath.Base(out.PrivateKeyPath) != wantName || filepath.Base(out.PublicKeyPath) != wantName+".pub" {
			t.Fatalf("ExportSSHKey(%s) paths = %q / %q, want %s", title, out.PrivateKeyPath, out.PublicKeyPath, wantName)
		}
	}

	if _, err := sess.ExportSSHKey(ctx, app.ExportSSHKeyInput{Selector: "EdKey"}); err == nil {
		t.Fatal("expected error when both Path and HomeDir are empty")
	}
	if _, err := sess.ExportSSHKey(ctx, app.ExportSSHKeyInput{Selector: "NotSSH", HomeDir: home}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("non-SSH ExportSSHKey: err = %v, want ErrKindMismatch", err)
	}

	// Unconfigured IdentityFiles returns an error cleanly.
	noWriterNook := app.New(app.Config{Store: h.store, Crypto: h.env, Clock: h.clock})
	noWriterSess, err := noWriterNook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-secret-123")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = noWriterSess.Close() }()
	if _, err := noWriterSess.ExportSSHKey(ctx, app.ExportSSHKeyInput{Selector: "EdKey", HomeDir: home}); err == nil {
		t.Fatal("expected error when IdentityFileWriter is not configured")
	}
}

func TestNookAndVaultSession_NilAndCancelledContextGuards(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	var nilNook *app.Nook
	if _, err := nilNook.GeneratePassword(t.Context(), secret.PasswordPolicy{}); err == nil {
		t.Fatal("expected error on nil Nook.GeneratePassword")
	}
	if _, err := nilNook.InitVault(t.Context(), app.InitVaultInput{}); err == nil {
		t.Fatal("expected error on nil Nook.InitVault")
	}
	if _, err := nilNook.UnlockVault(t.Context(), app.UnlockVaultInput{}); err == nil {
		t.Fatal("expected error on nil Nook.UnlockVault")
	}
	if _, err := nilNook.AddPasskeySlot(t.Context(), app.AddPasskeySlotInput{}); err == nil {
		t.Fatal("expected error on nil Nook.AddPasskeySlot")
	}
	if _, err := nilNook.ChangeMasterPassword(t.Context(), app.ChangeMasterPasswordInput{}); err == nil {
		t.Fatal("expected error on nil Nook.ChangeMasterPassword")
	}

	unconfigured := app.New(app.Config{})
	if _, err := unconfigured.InitVault(t.Context(), app.InitVaultInput{Path: "v.nook", MasterPassword: vaulttest.MasterPassword("pw")}); err == nil {
		t.Fatal("expected error on unconfigured InitVault")
	}
	if _, err := unconfigured.UnlockVault(t.Context(), app.UnlockVaultInput{Path: "v.nook", Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("pw")}}); err == nil {
		t.Fatal("expected error on unconfigured UnlockVault")
	}

	var nilSess *app.VaultSession
	if err := nilSess.Close(); err != nil {
		t.Fatalf("nil Close should succeed, got %v", err)
	}
	if _, err := nilSess.AddEntry(t.Context(), app.AddEntryInput{Title: "x"}); err == nil {
		t.Fatal("expected error on nil session AddEntry")
	}
	if _, err := nilSess.UpdateEntry(t.Context(), app.UpdateEntryInput{Selector: "x", Title: new("y")}); err == nil {
		t.Fatal("expected error on nil session UpdateEntry")
	}
	if _, err := nilSess.GetEntry(t.Context(), app.GetEntryInput{Selector: "x"}); err == nil {
		t.Fatal("expected error on nil session GetEntry")
	}
	if _, err := nilSess.ListEntries(t.Context(), entry.Filter{}); err == nil {
		t.Fatal("expected error on nil session ListEntries")
	}
	if _, err := nilSess.ArchiveEntry(t.Context(), app.TransitionEntryInput{Selector: "x"}); err == nil {
		t.Fatal("expected error on nil session ArchiveEntry")
	}
	if _, err := nilSess.PurgeEntries(t.Context(), app.PurgeEntriesInput{Selector: "x"}); err == nil {
		t.Fatal("expected error on nil session PurgeEntries")
	}
	if _, err := nilSess.ListKeySlots(t.Context()); err == nil {
		t.Fatal("expected error on nil session ListKeySlots")
	}
	if _, err := nilSess.RemoveKeySlot(t.Context(), app.RemoveKeySlotInput{Selector: "x"}); err == nil {
		t.Fatal("expected error on nil session RemoveKeySlot")
	}
	if _, err := nilSess.ResolveSecretReferences(cancelled, app.ResolveSecretReferencesInput{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ResolveSecretReferences: err = %v, want context.Canceled", err)
	}
}
