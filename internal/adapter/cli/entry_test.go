package cli_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/identityfile"
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

type cliFakePasskeyProvider struct {
	counter     int
	deviceSeeds map[string][]byte
}

func newCLIFakePasskeyProvider() *cliFakePasskeyProvider {
	return &cliFakePasskeyProvider{deviceSeeds: make(map[string][]byte)}
}

func (f *cliFakePasskeyProvider) Enroll(_ context.Context, req app.PasskeyRegistration) (app.PasskeyEnrollment, error) {
	f.counter++
	credID := []byte(fmt.Sprintf("cli-passkey-%d", f.counter))
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	f.deviceSeeds[string(credID)] = seed
	mac := hmac.New(sha256.New, seed)
	mac.Write(req.Salt)
	return app.PasskeyEnrollment{
		CredentialID: credID,
		PRFSecret:    secret.TakeBytes(mac.Sum(nil)),
	}, nil
}

func (f *cliFakePasskeyProvider) AssertPRF(_ context.Context, req app.PasskeyAssertion) (*secret.Bytes, error) {
	seed, ok := f.deviceSeeds[string(req.CredentialID)]
	if !ok {
		return nil, errors.New("unknown passkey credential")
	}
	mac := hmac.New(sha256.New, seed)
	mac.Write(req.Salt)
	return secret.TakeBytes(mac.Sum(nil)), nil
}

type cliVaultHarness struct {
	vaultPath string
	store     *sqlite.Store
	env       *crypto.Envelope
	passkeys  *cliFakePasskeyProvider
	clock     app.Clock
	extraEnv  map[string]string
	// home is returned by the injected UserHomeDir lookup; when empty the lookup fails so tests never touch the real home.
	home string
}

func newCLIVaultHarness(t *testing.T, masterPassword string) cliVaultHarness {
	t.Helper()
	store := sqlite.NewStore()
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	vaultPath := filepath.Join(t.TempDir(), "cli.nook")
	initAct := app.NewInitVault(store, env, rand.Reader, app.SystemClock{})
	if _, err := initAct.Execute(context.Background(), app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: secret.NewString(masterPassword),
	}); err != nil {
		t.Fatalf("seed InitVault: %v", err)
	}
	return cliVaultHarness{
		vaultPath: vaultPath,
		store:     store,
		env:       env,
		passkeys:  newCLIFakePasskeyProvider(),
	}
}

func (h cliVaultHarness) deps(in string, out, errOut *bytes.Buffer, prompter cli.SecretPrompter, clip cli.Clipboard) cli.Dependencies {
	openSession := func(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (app.VaultSession, error) {
		cipher, err := h.env.NewEntryCipher(header, vaultKey)
		if err != nil {
			return nil, err
		}
		return h.store.OpenSession(ctx, path, cipher)
	}
	if clip == nil {
		clip = &fakeClipboard{}
	}
	clk := h.clock
	if clk == nil {
		clk = app.SystemClock{}
	}
	auth := app.NewVaultKeyAuthenticator(h.store, h.env, app.WithPasskeyAuthentication(h.env, h.passkeys))
	return cli.Dependencies{
		Actions: app.Actions{
			GeneratePassword:        app.NewGeneratePassword(rand.Reader),
			InitVault:               app.NewInitVault(h.store, h.env, rand.Reader, clk, app.WithInitPasskey(h.env, h.passkeys)),
			UnlockVault:             app.NewUnlockVault(auth, openSession),
			AddEntry:                app.NewAddEntry(rand.Reader, clk, app.WithAddEntrySSHCodec(h.env)),
			GetEntry:                app.NewGetEntry(),
			ListEntries:             app.NewListEntries(),
			UpdateEntry:             app.NewUpdateEntry(rand.Reader, clk, app.WithUpdateEntrySSHCodec(h.env)),
			ArchiveEntry:            app.NewArchiveEntry(clk),
			DeleteEntry:             app.NewDeleteEntry(clk),
			RestoreEntry:            app.NewRestoreEntry(clk),
			PurgeEntries:            app.NewPurgeEntries(),
			ListKeySlots:            app.NewListKeySlots(),
			AddPasskeySlot:          app.NewAddPasskeySlot(auth, h.store, h.env, h.passkeys, rand.Reader, clk),
			ChangeMasterPassword:    app.NewChangeMasterPassword(auth, h.store, h.env, clk),
			RemoveKeySlot:           app.NewRemoveKeySlot(),
			ExportSSHKey:            app.NewExportSSHKey(identityfile.NewWriter()),
			ResolveSecretReferences: app.NewResolveSecretReferences(clk),
		},
		Clipboard: clip,
		Prompter:  prompter,
		Clock:     clk,
		Getenv: func(k string) string {
			if h.extraEnv != nil {
				if v, ok := h.extraEnv[k]; ok {
					return v
				}
			}
			if k == "NOOK_VAULT" {
				return h.vaultPath
			}
			return ""
		},
		Environ: func() []string {
			base := os.Environ()
			if h.extraEnv == nil {
				return base
			}
			out := make([]string, 0, len(base)+len(h.extraEnv))
			out = append(out, base...)
			for k, v := range h.extraEnv {
				out = append(out, k+"="+v)
			}
			return out
		},
		UserHomeDir: func() (string, error) {
			if h.home == "" {
				return "", errors.New("home directory not configured in test harness")
			}
			return h.home, nil
		},
		In:  strings.NewReader(in),
		Out: out,
		Err: errOut,
	}
}

func TestAddAndGetCommands_MaskedDefaultRevealClipboardFieldAndJSON(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// 1. Interactive add (prompt 1: Master Password, prompt 2: Login Password).
	addPrompter := &queuedPrompter{answers: []string{"master-pass", "super-secret-gh-token"}}
	err := cli.Execute(ctx, []string{
		"add", "GitHub",
		"--username", "andrew@example.com",
		"--url", "https://github.com",
		"--tag", "Dev",
		"--tag", "Git",
		"--notes", "personal recovery note",
	}, h.deps("", &out, &errOut, addPrompter, nil))
	if err != nil {
		t.Fatalf("nook add failed: %v", err)
	}
	if strings.Contains(out.String(), "super-secret-gh-token") {
		t.Fatalf("nook add must not print secret password, got %q", out.String())
	}

	// 2. Default nook get MUST mask password with •••••••• and never include plaintext password.
	out.Reset()
	err = cli.Execute(ctx, []string{"get", "github"}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass"},
	}, nil))
	if err != nil {
		t.Fatalf("nook get masked failed: %v", err)
	}
	if strings.Contains(out.String(), "super-secret-gh-token") {
		t.Fatalf("expected password masked by default, but found plaintext in:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "••••••••") || !strings.Contains(out.String(), "andrew@example.com") {
		t.Fatalf("expected masked dots and username in default get output, got:\n%s", out.String())
	}

	// 3. nook get --reveal prints plaintext password.
	out.Reset()
	err = cli.Execute(ctx, []string{"get", "GitHub", "--reveal"}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass"},
	}, nil))
	if err != nil {
		t.Fatalf("nook get --reveal failed: %v", err)
	}
	if !strings.Contains(out.String(), "super-secret-gh-token") {
		t.Fatalf("expected revealed password in output, got:\n%s", out.String())
	}

	// 4. nook get --clip copies password to clipboard without printing secret to stdout,
	// and --clip --field copies any requested Metadata/Secret field to clipboard.
	out.Reset()
	clip := &fakeClipboard{}
	err = cli.Execute(ctx, []string{"get", "GitHub", "--clip"}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass"},
	}, clip))
	if err != nil {
		t.Fatalf("nook get --clip failed: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout on --clip, got %q", out.String())
	}
	if clip.copied != "super-secret-gh-token" {
		t.Fatalf("expected clipboard to receive password, got %q", clip.copied)
	}

	out.Reset()
	clipField := &fakeClipboard{}
	err = cli.Execute(ctx, []string{"get", "GitHub", "--clip", "--field", "username", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, clipField))
	if err != nil {
		t.Fatalf("nook get --clip --field username failed: %v", err)
	}
	if out.Len() != 0 || clipField.copied != "andrew@example.com" {
		t.Fatalf("expected empty stdout and clipboard='andrew@example.com', got stdout=%q clip=%q", out.String(), clipField.copied)
	}
	if err := cli.Execute(ctx, []string{"get", "GitHub", "--clip", "--field", "nonexistent", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, clipField)); err == nil {
		t.Fatal("expected error for unknown field with --clip --field")
	}

	// 5. nook get --field password --password-stdin outputs raw password for piping.
	out.Reset()
	err = cli.Execute(ctx, []string{"get", "GitHub", "--field", "password", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook get --field password failed: %v", err)
	}
	if out.String() != "super-secret-gh-token\n" {
		t.Fatalf("expected raw password line, got %q", out.String())
	}

	// 6. nook get --json emits structured Entry Metadata and Login Secret.
	out.Reset()
	err = cli.Execute(ctx, []string{"get", "GitHub", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook get --json failed: %v", err)
	}
	var gotJSON struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Username string `json:"username"`
		Password string `json:"password"`
		Notes    string `json:"notes"`
	}
	if err := json.Unmarshal(out.Bytes(), &gotJSON); err != nil {
		t.Fatalf("unmarshal get json %q: %v", out.String(), err)
	}
	if gotJSON.Title != "GitHub" || gotJSON.Password != "super-secret-gh-token" || gotJSON.Notes != "personal recovery note" {
		t.Fatalf("unexpected get json payload: %+v", gotJSON)
	}
}

func TestAddAndGetCommands_InlineGenerateDuplicateDisambiguationAndForbiddenPasswordFlags(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// Add two Entries sharing Title "GitHub": one via --generate passphrase, one via stdin login password.
	err := cli.Execute(ctx, []string{
		"add", "GitHub",
		"--username", "personal@example.com",
		"--generate", "--passphrase", "--words", "4",
		"--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("add generated GitHub 1 failed: %v", err)
	}

	out.Reset()
	err = cli.Execute(ctx, []string{
		"add", "GitHub",
		"--username", "work@corp.com",
		"--password-stdin",
		"--json",
	}, h.deps("piped-work-password\n", &out, &errOut, &queuedPrompter{answers: []string{"master-pass"}}, nil))
	if err != nil {
		t.Fatalf("add piped GitHub 2 failed: %v", err)
	}
	var added2 struct {
		ID      string `json:"id"`
		ShortID string `json:"short_id"`
	}
	if err := json.Unmarshal(out.Bytes(), &added2); err != nil {
		t.Fatalf("unmarshal add json: %v", err)
	}

	// Ambiguous lookup by Title "GitHub" must fail with AmbiguousSelectorError listing both usernames and short IDs.
	out.Reset()
	err = cli.Execute(ctx, []string{"get", "GitHub", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	var ambErr *entry.AmbiguousSelectorError
	if !errors.As(err, &ambErr) {
		t.Fatalf("expected AmbiguousSelectorError on duplicate title, got %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "personal@example.com") || !strings.Contains(msg, "work@corp.com") || !strings.Contains(msg, added2.ShortID) {
		t.Fatalf("expected disambiguation list to include short IDs and usernames, got:\n%s", msg)
	}

	// Lookup using the disambiguated ShortID succeeds and returns the exact Entry!
	out.Reset()
	err = cli.Execute(ctx, []string{"get", added2.ShortID, "--field", "password", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook get by ShortID failed: %v", err)
	}
	if out.String() != "piped-work-password\n" {
		t.Fatalf("expected 'piped-work-password\\n', got %q", out.String())
	}

	// Passing --password flag on nook add or nook get must be rejected!
	if err := cli.Execute(ctx, []string{"add", "AWS", "--password", "leaked"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected nook add to reject --password flag")
	}
	if err := cli.Execute(ctx, []string{"get", "GitHub", "--password", "leaked"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected nook get to reject --password flag")
	}

	// Explicit --kind login works identically, while unknown --kind fails fast before prompting for Master Password!
	out.Reset()
	if err := cli.Execute(ctx, []string{
		"add", "GitLab", "--kind", "login", "--generate", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("add --kind login failed: %v", err)
	}
	if err := cli.Execute(ctx, []string{"add", "Bad", "--kind", "totp"}, h.deps("", &out, &errOut, nil, nil)); !errors.Is(err, secret.ErrUnsupportedKind) {
		t.Fatalf("expected ErrUnsupportedKind before prompting for Master Password, got %v", err)
	}
}
