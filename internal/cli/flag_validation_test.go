package cli_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/andrewskigar/nook/internal/cli"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/secretio"
)

func TestCLI_StrictFlagValidationAndFailFastPreUnlock(t *testing.T) {
	ctx := t.Context()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// Seed a Secure Note for update fail-fast verification.
	if err := cli.Execute(ctx, []string{
		"add", "Recovery", "--kind", "secure-note", "--master-password-stdin", "--secret-stdin",
	}, h.deps("master-pass\nline-1\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("seed Secure Note: %v", err)
	}

	// All of these must fail BEFORE unlocking the Vault or invoking any interactive prompt.
	preUnlockBadArgs := map[string][]string{
		"init --passkey-label without --with-passkey": {"init", "--passkey-label", "YubiKey"},
		"generate -n with --clip":                     {"generate", "--clip", "-n"},
		"generate -n with --json":                     {"generate", "--json", "-n"},
		"get whitespace --field":                      {"get", "Recovery", "--field", "   "},
		"get -n without --field":                      {"get", "Recovery", "-n"},
		"get -n with --field and --clip":              {"get", "Recovery", "--field", "content", "--clip", "-n"},
		"add blank title":                             {"add", "  "},
		"add empty --from-file":                       {"add", "N", "--kind", "secure-note", "--from-file", ""},
		"update without any change":                   {"update", "Recovery"},
		"update whitespace --from-file":               {"update", "Recovery", "--from-file", "   "},
		"ssh export whitespace explicit path":         {"ssh", "export", "Recovery", "   "},
	}

	for name, args := range preUnlockBadArgs {
		t.Run(name, func(t *testing.T) {
			out.Reset()
			errOut.Reset()
			prompted := false
			guard := &callbackPrompter{onPrompt: func() { prompted = true }}
			if err := cli.Execute(ctx, args, h.deps("", &out, &errOut, guard, &fakeClipboard{})); err == nil {
				t.Fatalf("%s: expected error, got nil", name)
			}
			if prompted {
				t.Fatalf("%s: should fail before prompting/unlocking", name)
			}
		})
	}

	// add secure-note with --username/--url fails fast with ErrSecureNoteDisallowsCredentialMetadata BEFORE unlocking.
	for _, flagArgs := range [][]string{
		{"add", "BadNote", "--kind", "secure-note", "-u", "alice"},
		{"add", "BadNote", "--kind", "secure-note", "--url", "https://example.com"},
	} {
		out.Reset()
		errOut.Reset()
		prompted := false
		guard := &callbackPrompter{onPrompt: func() { prompted = true }}
		err := cli.Execute(ctx, flagArgs, h.deps("", &out, &errOut, guard, nil))
		if !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
			t.Fatalf("%v: err = %v, want ErrSecureNoteDisallowsCredentialMetadata", flagArgs, err)
		}
		if prompted {
			t.Fatalf("%v: should fail before unlocking/prompting", flagArgs)
		}
	}

	// update secure-note with --username and --prompt-secret fails BEFORE prompting for replacement content.
	out.Reset()
	errOut.Reset()
	prompted := false
	guard := &callbackPrompter{onPrompt: func() { prompted = true }}
	err := cli.Execute(ctx, []string{
		"update", "Recovery", "-u", "alice", "--prompt-secret", "--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, guard, nil))
	if !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("update secure-note -u --prompt-secret: err = %v, want ErrSecureNoteDisallowsCredentialMetadata", err)
	}
	if prompted {
		t.Fatal("update secure-note -u --prompt-secret should fail before prompting for replacement secret")
	}
}

func TestUpdateCommand_ReportsProblemsBeforePromptingForSecret(t *testing.T) {
	ctx := t.Context()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer
	for _, args := range [][]string{
		{"add", "GitHub", "--master-password-stdin", "--secret-stdin"},
		{"add", "Retired", "--master-password-stdin", "--secret-stdin"},
		{"archive", "Retired", "--master-password-stdin"},
	} {
		if err := cli.Execute(ctx, args, h.deps("master-pass\npw-1\n", &out, &errOut, nil, nil)); err != nil {
			t.Fatalf("seed %v: %v", args, err)
		}
	}

	for name, tc := range map[string]struct {
		args []string
		want error
	}{
		"missing Entry":           {[]string{"update", "Nope"}, entry.ErrEntryNotFound},
		"Archived Entry":          {[]string{"update", "Retired"}, entry.ErrEntryNotActive},
		"empty Title":             {[]string{"update", "GitHub", "--title", " "}, entry.ErrEmptyTitle},
		"option for another Kind": {[]string{"update", "GitHub", "--scope", "repo"}, entry.ErrKindMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			prompted := false
			guard := &callbackPrompter{onPrompt: func() { prompted = true }}
			err := cli.Execute(ctx, append(tc.args, "--prompt-secret", "--master-password-stdin"), h.deps("master-pass\n", &out, &errOut, guard, nil))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if prompted {
				t.Fatal("prompted for a Secret before reporting the problem")
			}
		})
	}
}

// noTerminal stands in for the terminal prompter of a process without one, such as a cron job.
type noTerminal struct{}

func (noTerminal) PromptSecret(context.Context, string) (*secret.Bytes, error) {
	return nil, secretio.ErrNoTerminal
}

func TestExecute_WithoutATerminalNamesTheStdinFlags(t *testing.T) {
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer
	err := cli.Execute(t.Context(), []string{"list"}, h.deps("", &out, &errOut, noTerminal{}, nil))
	want := "standard input is not an interactive terminal; use --password-stdin or --master-password-stdin"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestMasterPasswordPrompts_StopAtTheFirstEmptyAnswer(t *testing.T) {
	h := newCLIVaultHarness(t, "master-pass")
	newVault := filepath.Join(t.TempDir(), "new.nook")
	for name, tc := range map[string]struct {
		args    []string
		answers []string
		want    error
	}{
		"init: empty password":           {[]string{"--vault", newVault, "init"}, []string{""}, vault.ErrEmptyMasterPassword},
		"init: empty confirmation":       {[]string{"--vault", newVault, "init"}, []string{"pw", ""}, vault.ErrPasswordMismatch},
		"change: empty current password": {[]string{"key", "change-password"}, []string{""}, vault.ErrEmptyMasterPassword},
		"change: empty new password":     {[]string{"key", "change-password"}, []string{"master-pass", ""}, vault.ErrEmptyMasterPassword},
		"unlock: empty password":         {[]string{"list"}, []string{""}, vault.ErrEmptyMasterPassword},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			prompter := &queuedPrompter{answers: tc.answers}
			err := cli.Execute(t.Context(), tc.args, h.deps("", &out, &errOut, prompter, nil))
			if !errors.Is(err, tc.want) || len(prompter.prompts) != len(tc.answers) {
				t.Fatalf("err = %v after %d prompts, want %v after %d", err, len(prompter.prompts), tc.want, len(tc.answers))
			}
		})
	}
}
