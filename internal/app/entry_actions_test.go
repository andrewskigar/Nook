package app_test

import (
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
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

type entryTestHarness struct {
	vaultPath string
	init      *app.InitVault
	unlock    *app.UnlockVault
	add       *app.AddEntry
	get       *app.GetEntry
}

func newEntryTestHarness(t *testing.T, now time.Time) entryTestHarness {
	t.Helper()
	store := sqlite.NewStore()
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	clock := fixedClock{now: now}
	openSession := func(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (app.VaultSession, error) {
		cipher, err := env.NewEntryCipher(header, vaultKey)
		if err != nil {
			return nil, err
		}
		return store.OpenSession(ctx, path, cipher)
	}

	vaultPath := filepath.Join(t.TempDir(), "vault.nook")
	initAct := app.NewInitVault(store, env, rand.Reader, clock)
	if _, err := initAct.Execute(context.Background(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	}); err != nil {
		t.Fatalf("InitVault failed: %v", err)
	}

	return entryTestHarness{
		vaultPath: vaultPath,
		init:      initAct,
		unlock:    app.NewUnlockVault(store, env, openSession),
		add:       app.NewAddEntry(rand.Reader, clock, app.WithAddEntrySSHCodec(env)),
		get:       app.NewGetEntry(),
	}
}

func TestUnlockAddAndGetEntry_RoundTripInlineGenerationAndWrongPasswordRejection(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 21, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)

	// Wrong Master Password must fail cleanly with ErrInvalidUnlockCredential.
	if _, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("wrong-password"),
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected ErrInvalidUnlockCredential, got %v", err)
	}

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	})
	if err != nil {
		t.Fatalf("UnlockVault failed: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// 1. Add Entry with explicit password buffer (must zero input buffer).
	rawPw := []byte("explicit-login-password")
	added1, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title:      "GitLab",
		Username:   "andrew",
		PrimaryURL: "https://gitlab.com",
		Tags:       []string{"Dev", "Code"},
		Login: &app.AddLoginInput{
			Password: app.ExplicitPassword{Value: secret.TakeBytes(rawPw)},
			Notes:    "personal token backup",
		},
	})
	if err != nil {
		t.Fatalf("AddEntry explicit failed: %v", err)
	}
	for i, b := range rawPw {
		if b != 0 {
			t.Fatalf("expected AddEntry to wipe input password byte %d, got %d", i, b)
		}
	}

	// 2. Add Entry with inline PasswordPolicy generation and explicit KindLogin.
	genPolicy := secret.DefaultPassphrasePolicy()
	added2, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:     secret.KindLogin,
		Title:    "AWS Production",
		Username: "admin@corp.example",
		Login: &app.AddLoginInput{
			Password: app.GeneratedPassword{Policy: genPolicy},
		},
	})
	if err != nil {
		t.Fatalf("AddEntry generated failed: %v", err)
	}

	// Retrieve Entry 1 by case-insensitive Title.
	got1, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "gitlab"})
	if err != nil {
		t.Fatalf("GetEntry by title failed: %v", err)
	}
	defer got1.Entry.Zero()

	login1 := got1.Entry.Secret.(*secret.Login)
	if got1.Entry.Metadata.ID != added1.Metadata.ID || login1.Password.UnsafeString() != "explicit-login-password" || login1.Notes != "personal token backup" {
		t.Fatalf("unexpected Entry 1: meta=%+v notes=%q", got1.Entry.Metadata, login1.Notes)
	}

	// Retrieve Entry 2 by ShortID prefix.
	got2, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: added2.Metadata.ShortID()})
	if err != nil {
		t.Fatalf("GetEntry by ShortID prefix failed: %v", err)
	}
	defer got2.Entry.Zero()

	login2 := got2.Entry.Secret.(*secret.Login)
	if login2.Password.Len() == 0 {
		t.Fatal("expected generated passphrase secret to be non-empty")
	}
}

func TestGetEntry_DuplicateTitleDisambiguatesWithoutDecryptingSecretsAndDetectsTampering(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 21, 30, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	e1, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title:    "GitHub",
		Username: "personal@example.com",
		Login:    &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-personal")}},
	})
	if err != nil {
		t.Fatalf("add GitHub 1: %v", err)
	}
	e2, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title:    "GitHub",
		Username: "work@corp.com",
		Login:    &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-work")}},
	})
	if err != nil {
		t.Fatalf("add GitHub 2: %v", err)
	}

	// Corrupt e2's secret_ciphertext on disk: disambiguation on "GitHub" MUST still return
	// AmbiguousSelectorError (proving no Secret ciphertexts are decrypted during ambiguous lookup),
	// while explicit GetEntry(e2.ID) MUST fail AEAD authentication!
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.Exec(`UPDATE entries SET secret_ciphertext = X'0011223344' WHERE id = ?`, e2.Metadata.ID.String()); err != nil {
		t.Fatalf("corrupt e2 secret_ciphertext: %v", err)
	}

	_, err = h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "GitHub"})
	var ambErr *entry.AmbiguousSelectorError
	if !errors.As(err, &ambErr) || len(ambErr.Matches) != 2 {
		t.Fatalf("expected AmbiguousSelectorError with 2 matches without touching Secret blobs, got %v", err)
	}

	// Explicit lookup of uncorrupted e1 by full ID succeeds.
	got1, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: e1.Metadata.ID.String()})
	if err != nil {
		t.Fatalf("GetEntry e1 by ID: %v", err)
	}
	got1.Entry.Zero()

	// Explicit lookup of corrupted e2 by full ID fails AEAD authentication.
	if _, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: e2.Metadata.ID.String()}); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for tampered e2 secret_ciphertext, got %v", err)
	}

	// Swapping e1's secret_ciphertext onto e2's row must ALSO fail AEAD AAD check!
	_, err = db.Exec(
		`UPDATE entries SET secret_ciphertext = (SELECT secret_ciphertext FROM entries WHERE id = ?) WHERE id = ?`,
		e1.Metadata.ID.String(),
		e2.Metadata.ID.String(),
	)
	if err != nil {
		t.Fatalf("swap secret_ciphertext across rows: %v", err)
	}
	if _, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: e2.Metadata.ID.String()}); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when secret_ciphertext is swapped across Entry IDs, got %v", err)
	}
}

func TestAddEntry_RejectsUnknownKindAndMismatchedKindInputsWhileZeroingSecrets(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	raw1 := []byte("secret-1")
	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.Kind("totp"),
		Title: "Bad Kind",
		Login: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.TakeBytes(raw1)}},
	}); !errors.Is(err, secret.ErrUnsupportedKind) {
		t.Fatalf("expected ErrUnsupportedKind, got %v", err)
	}
	for i, b := range raw1 {
		if b != 0 {
			t.Fatalf("expected raw1 byte %d wiped on error, got %d", i, b)
		}
	}

	raw2 := []byte("secret-2")
	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSecureNote,
		Title: "Mismatched Note",
		Login: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.TakeBytes(raw2)}},
	}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch when Login input is passed for secure-note, got %v", err)
	}
	for i, b := range raw2 {
		if b != 0 {
			t.Fatalf("expected raw2 byte %d wiped on mismatch error, got %d", i, b)
		}
	}
}
