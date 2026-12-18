package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/vaultfile"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

type queuedPrompter struct {
	answers []string
	prompts []string
}

func (p *queuedPrompter) PromptSecret(ctx context.Context, prompt string) (*secret.Bytes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.prompts = append(p.prompts, prompt)
	if len(p.answers) == 0 {
		return nil, errors.New("no queued prompt answer")
	}
	ans := p.answers[0]
	p.answers = p.answers[1:]
	return secret.NewString(ans), nil
}

func (p *queuedPrompter) PromptMultiLineSecret(ctx context.Context, prompt string) (*secret.Bytes, error) {
	return p.PromptSecret(ctx, prompt)
}

func newInitTestDeps(in string, out, errOut *bytes.Buffer, prompter cli.SecretPrompter, envMap map[string]string) (cli.Dependencies, *vaultfile.Store, *crypto.Envelope) {
	store := vaultfile.NewStore(rand.Reader)
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	return cli.Dependencies{
		App: app.New(app.Config{
			Store:  store,
			Crypto: env,
		}),
		Clipboard: &fakeClipboard{},
		Prompter:  prompter,
		Getenv: func(k string) string {
			if envMap == nil {
				return ""
			}
			return envMap[k]
		},
		In:  strings.NewReader(in),
		Out: out,
		Err: errOut,
	}, store, env
}

func TestInitCommand_InteractivePromptAndEnvPathOverride(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "env-dir", "my.nook")
	var out, errOut bytes.Buffer
	prompter := &queuedPrompter{
		answers: []string{"correct-horse-battery-staple", "correct-horse-battery-staple"},
	}

	deps, store, env := newInitTestDeps("", &out, &errOut, prompter, map[string]string{
		"NOOK_VAULT": vaultPath,
	})

	err := cli.Execute(context.Background(), []string{"init", "--json"}, deps)
	if err != nil {
		t.Fatalf("nook init failed: %v", err)
	}
	if len(prompter.prompts) != 2 {
		t.Fatalf("expected 2 hidden prompts (enter + confirm), got %d", len(prompter.prompts))
	}

	var resp struct {
		VaultID   string    `json:"vault_id"`
		KeySlotID string    `json:"key_slot_id"`
		Path      string    `json:"path"`
		CreatedAt time.Time `json:"created_at"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal init json %q: %v", out.String(), err)
	}
	if resp.Path != vaultPath || resp.VaultID == "" || resp.KeySlotID == "" {
		t.Fatalf("unexpected init json response: %+v", resp)
	}
	if strings.Contains(errOut.String(), "shorter than") {
		t.Fatalf("did not expect short-password warning for strong password, got stderr %q", errOut.String())
	}

	header, slots, err := store.ReadVaultMetadata(context.Background(), vaultPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata failed: %v", err)
	}
	pw := vaulttest.MasterPassword("correct-horse-battery-staple")
	defer pw.Zero()
	vk, err := env.UnwrapMasterPasswordSlot(header, slots[0], pw)
	if err != nil {
		t.Fatalf("unwrap initialized Vault Key failed: %v", err)
	}
	vk.Zero()
}

func TestInitCommand_PasswordStdinFlagOverrideAndRefusesOverwrite(t *testing.T) {
	flagPath := filepath.Join(t.TempDir(), "flag.nook")
	envPath := filepath.Join(t.TempDir(), "ignored-env.nook")
	var out, errOut bytes.Buffer

	deps, store, env := newInitTestDeps("piped-master-secret\r\n", &out, &errOut, nil, map[string]string{
		"NOOK_VAULT": envPath,
	})

	err := cli.Execute(context.Background(), []string{"--vault", flagPath, "init", "--password-stdin"}, deps)
	if err != nil {
		t.Fatalf("nook init --password-stdin failed: %v", err)
	}
	if _, statErr := os.Stat(envPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("expected --vault flag to take precedence over NOOK_VAULT")
	}

	header, slots, err := store.ReadVaultMetadata(context.Background(), flagPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata failed: %v", err)
	}
	pw := vaulttest.MasterPassword("piped-master-secret")
	defer pw.Zero()
	vk, err := env.UnwrapMasterPasswordSlot(header, slots[0], pw)
	if err != nil {
		t.Fatalf("expected newline-trimmed stdin password to unwrap Vault Key: %v", err)
	}
	vk.Zero()

	deps2, _, _ := newInitTestDeps("another-password\n", &out, &errOut, nil, nil)
	err = cli.Execute(context.Background(), []string{"--vault", flagPath, "init", "--password-stdin"}, deps2)
	if !errors.Is(err, vault.ErrVaultAlreadyExists) {
		t.Fatalf("expected ErrVaultAlreadyExists on second init, got %v", err)
	}
}

func TestInitCommand_RejectsMismatchEmptyStdinAndForbiddenPasswordFlags(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "never-created.nook")
	var out, errOut bytes.Buffer

	mismatchDeps, _, _ := newInitTestDeps("", &out, &errOut, &queuedPrompter{
		answers: []string{"first-secret", "different-secret"},
	}, nil)
	err := cli.Execute(context.Background(), []string{"--vault", vaultPath, "init"}, mismatchDeps)
	if !errors.Is(err, vault.ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}
	if _, statErr := os.Stat(vaultPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("expected no file created on password mismatch")
	}

	emptyStdinDeps, _, _ := newInitTestDeps("\n", &out, &errOut, nil, nil)
	err = cli.Execute(context.Background(), []string{"--vault", vaultPath, "init", "--password-stdin"}, emptyStdinDeps)
	if !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("expected ErrEmptyMasterPassword for empty stdin, got %v", err)
	}

	flagDeps, _, _ := newInitTestDeps("", &out, &errOut, nil, nil)
	if err := cli.Execute(context.Background(), []string{"--vault", vaultPath, "init", "--password", "leaked"}, flagDeps); err == nil {
		t.Fatal("expected CLI to reject --password flag")
	}
	if err := cli.Execute(context.Background(), []string{"--vault", vaultPath, "init", "--master-password", "leaked"}, flagDeps); err == nil {
		t.Fatal("expected CLI to reject --master-password flag")
	}
}

func TestInitCommand_UsesDefaultOSApplicationPathWhenNoOverrideIsSet(t *testing.T) {
	fakeAppData := t.TempDir()
	var out, errOut bytes.Buffer

	deps, store, _ := newInitTestDeps("default-path-secret\n", &out, &errOut, nil, map[string]string{
		"LOCALAPPDATA":  fakeAppData,
		"XDG_DATA_HOME": fakeAppData,
		"HOME":          fakeAppData,
	})

	if err := cli.Execute(context.Background(), []string{"init", "--password-stdin"}, deps); err != nil {
		t.Fatalf("nook init default path failed: %v", err)
	}

	expectedPath := filepath.Join(fakeAppData, "nook", "vault.nook")
	if runtime.GOOS == "darwin" {
		expectedPath = filepath.Join(fakeAppData, "Library", "Application Support", "nook", "vault.nook")
	}
	if _, _, err := store.ReadVaultMetadata(context.Background(), expectedPath); err != nil {
		t.Fatalf("expected Vault created at default OS path %s: %v", expectedPath, err)
	}
}
