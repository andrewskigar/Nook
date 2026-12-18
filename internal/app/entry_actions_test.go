package app_test

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
	"github.com/andrewskigar/nook/internal/identityfile"
	"github.com/andrewskigar/nook/internal/keyslot"
	"github.com/andrewskigar/nook/internal/sshkey"
	"github.com/andrewskigar/nook/internal/vaultfile"
)

type entryTestHarness struct {
	vaultPath string
	store     *vaultfile.Store
	env       *keyslot.Envelope
	clock     *manualClock
	nook      *app.Nook
}

func newEntryTestHarness(t *testing.T, now time.Time) entryTestHarness {
	t.Helper()
	store := vaultfile.NewStore(rand.Reader)
	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	clock := &manualClock{now: now}
	nook := app.New(app.Config{
		Store:         store,
		Crypto:        env,
		SSHKeys:       sshkey.NewCodec(rand.Reader),
		IdentityFiles: identityfile.NewWriter(),
		Clock:         clock,
	})

	vaultPath := filepath.Join(t.TempDir(), "vault.nook")
	if _, err := nook.InitVault(t.Context(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: vaulttest.MasterPassword("master-secret-123"),
	}); err != nil {
		t.Fatalf("InitVault failed: %v", err)
	}

	return entryTestHarness{
		vaultPath: vaultPath,
		store:     store,
		env:       env,
		clock:     clock,
		nook:      nook,
	}
}

func (h entryTestHarness) unlock(t *testing.T) *app.VaultSession {
	t.Helper()
	sess, err := h.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-secret-123")},
	})
	if err != nil {
		t.Fatalf("UnlockVault failed: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

// reveal returns the plaintext of one Entry field by the name `nook get --field` accepts.
func reveal(t *testing.T, got app.GetEntryOutput, name string) string {
	t.Helper()
	f, err := got.Metadata.SelectField(got.Fields, name)
	if err != nil {
		t.Fatalf("SelectField(%q): %v", name, err)
	}
	return f.Reveal()
}

func TestUnlockAddAndGetEntry_RoundTripInlineGenerationAndWrongPasswordRejection(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 21, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)

	// Wrong Master Password must fail cleanly with ErrInvalidUnlockCredential.
	if _, err := h.nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("wrong-password")},
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected ErrInvalidUnlockCredential, got %v", err)
	}

	sess := h.unlock(t)

	// 1. Add Entry with explicit password buffer (must zero input buffer).
	rawPw := []byte("explicit-login-password")
	added1, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "GitLab",
		Username:   "andrew",
		PrimaryURL: "https://gitlab.com",
		Tags:       []string{"Dev", "Code"},
		Secret: &app.AddLoginInput{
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
	added2, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:    "AWS Production",
		Username: "admin@corp.example",
		Secret: &app.AddLoginInput{
			Password: app.GeneratedPassword{Policy: genPolicy},
		},
	})
	if err != nil {
		t.Fatalf("AddEntry generated failed: %v", err)
	}

	// Retrieve Entry 1 by case-insensitive Title.
	got1, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "gitlab"})
	if err != nil {
		t.Fatalf("GetEntry by title failed: %v", err)
	}
	defer got1.Zero()

	if got1.Metadata.ID != added1.ID || reveal(t, got1, "password") != "explicit-login-password" || reveal(t, got1, "notes") != "personal token backup" {
		t.Fatalf("unexpected Entry 1: meta=%+v notes=%q", got1.Metadata, reveal(t, got1, "notes"))
	}

	// Retrieve Entry 2 by ShortID prefix.
	got2, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: added2.ShortID()})
	if err != nil {
		t.Fatalf("GetEntry by ShortID prefix failed: %v", err)
	}
	defer got2.Zero()

	if reveal(t, got2, "password") == "" {
		t.Fatal("expected generated passphrase secret to be non-empty")
	}
}

func TestGetEntry_DuplicateTitleDisambiguatesWithoutDecryptingSecretsAndDetectsTampering(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 21, 30, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)
	sess := h.unlock(t)

	e1, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:    "GitHub",
		Username: "personal@example.com",
		Secret:   &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-personal")}},
	})
	if err != nil {
		t.Fatalf("add GitHub 1: %v", err)
	}
	e2, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:    "GitHub",
		Username: "work@corp.com",
		Secret:   &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-work")}},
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

	if _, err := db.Exec(`UPDATE entries SET secret_ciphertext = X'0011223344' WHERE id = ?`, e2.ID.String()); err != nil {
		t.Fatalf("corrupt e2 secret_ciphertext: %v", err)
	}

	_, err = sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub"})
	if ambErr, ok := errors.AsType[*entry.AmbiguousSelectorError](err); !ok || len(ambErr.Matches) != 2 {
		t.Fatalf("expected AmbiguousSelectorError with 2 matches without touching Secret ciphertexts, got %v", err)
	}

	// Explicit lookup of uncorrupted e1 by full ID succeeds.
	got1, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: e1.ID.String()})
	if err != nil {
		t.Fatalf("GetEntry e1 by ID: %v", err)
	}
	got1.Zero()

	// Explicit lookup of corrupted e2 by full ID fails AEAD authentication.
	if _, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: e2.ID.String()}); !errors.Is(err, vaultfile.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for tampered e2 secret_ciphertext, got %v", err)
	}

	// Swapping e1's secret_ciphertext onto e2's row must ALSO fail AEAD AAD check!
	_, err = db.Exec(
		`UPDATE entries SET secret_ciphertext = (SELECT secret_ciphertext FROM entries WHERE id = ?) WHERE id = ?`,
		e1.ID.String(),
		e2.ID.String(),
	)
	if err != nil {
		t.Fatalf("swap secret_ciphertext across rows: %v", err)
	}
	if _, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: e2.ID.String()}); !errors.Is(err, vaultfile.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when secret_ciphertext is swapped across Entry IDs, got %v", err)
	}
}

func TestAddEntry_RejectedEntryWipesSecretInputBuffers(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)
	sess := h.unlock(t)

	raw := []byte("secret-1")
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "   ",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.TakeBytes(raw)}},
	}); !errors.Is(err, entry.ErrEmptyTitle) {
		t.Fatalf("expected ErrEmptyTitle, got %v", err)
	}
	for i, b := range raw {
		if b != 0 {
			t.Fatalf("expected raw byte %d wiped on error, got %d", i, b)
		}
	}

	if _, err := sess.AddEntry(ctx, app.AddEntryInput{Title: "No Secret"}); !errors.Is(err, entry.ErrMissingSecret) {
		t.Fatalf("expected an input without a Secret to fail with ErrMissingSecret, got %v", err)
	}
}
