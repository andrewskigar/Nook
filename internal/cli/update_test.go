package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/cli"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestUpdateAndGetHistoryCommands_PartialUpdatesPasswordRotationAndMaskedHistory(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// Seed an Entry with initial password "pw-initial".
	err := cli.Execute(ctx, []string{
		"add", "GitHub",
		"-u", "old@example.com",
		"--url", "https://github.com",
		"-t", "personal",
		"--notes", "old-notes",
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "pw-initial"},
	}, nil))
	if err != nil {
		t.Fatalf("seed add failed: %v", err)
	}

	// 1. Metadata-only update via --master-password-stdin leaves password untouched and History empty.
	out.Reset()
	err = cli.Execute(ctx, []string{
		"update", "github",
		"-u", "andrew@corp.com",
		"-t", "work",
		"-t", "git",
		"--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("metadata-only update failed: %v", err)
	}

	out.Reset()
	err = cli.Execute(ctx, []string{
		"get", "GitHub", "--history", "--json", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("get --history --json after metadata update failed: %v", err)
	}
	var afterMeta struct {
		Username string   `json:"username"`
		Tags     []string `json:"tags"`
		Password string   `json:"password"`
		History  []struct {
			Password  string `json:"password"`
			RotatedAt string `json:"rotated_at"`
		} `json:"history"`
	}
	if err := json.Unmarshal(out.Bytes(), &afterMeta); err != nil {
		t.Fatalf("unmarshal get json: %v", err)
	}
	if afterMeta.Username != "andrew@corp.com" || afterMeta.Password != "pw-initial" || len(afterMeta.History) != 0 {
		t.Fatalf("unexpected state after metadata update: %+v", afterMeta)
	}

	// 2. Rotate password via interactive --prompt-password ("pw-second"), then via --generate ("pw-third").
	out.Reset()
	err = cli.Execute(ctx, []string{
		"update", "GitHub", "--prompt-password", "--notes", "rotated-notes",
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "pw-second"},
	}, nil))
	if err != nil {
		t.Fatalf("update --prompt-password failed: %v", err)
	}

	out.Reset()
	err = cli.Execute(ctx, []string{
		"update", "GitHub", "--generate", "--length", "20", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("update --generate failed: %v", err)
	}

	// 3. Default `nook get GitHub --history` MUST mask both current and historical passwords!
	out.Reset()
	err = cli.Execute(ctx, []string{
		"get", "GitHub", "--history", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("get --history masked failed: %v", err)
	}
	maskedOut := out.String()
	if !strings.Contains(maskedOut, "Rotation History:") {
		t.Fatalf("expected Rotation History section, got:\n%s", maskedOut)
	}
	if strings.Contains(maskedOut, "pw-initial") || strings.Contains(maskedOut, "pw-second") {
		t.Fatalf("expected historical passwords masked by default, got:\n%s", maskedOut)
	}

	// 4. `nook get GitHub --history --reveal` reveals historical passwords in order (most recent first).
	out.Reset()
	err = cli.Execute(ctx, []string{
		"get", "GitHub", "--history", "--reveal", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("get --history --reveal failed: %v", err)
	}
	revealedOut := out.String()
	idxSecond := strings.Index(revealedOut, "pw-second")
	idxInitial := strings.Index(revealedOut, "pw-initial")
	if idxSecond < 0 || idxInitial < 0 || idxSecond > idxInitial {
		t.Fatalf("expected revealed history showing pw-second before pw-initial, got:\n%s", revealedOut)
	}

	// 5. Reject no-op update, forbidden --password flag, and incompatible flag combinations.
	if err := cli.Execute(ctx, []string{"update", "GitHub"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected error when no update flags are provided")
	}
	if err := cli.Execute(ctx, []string{"update", "GitHub", "--password", "leaked"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected nook update to reject --password flag")
	}
	if err := cli.Execute(ctx, []string{"get", "GitHub", "--history", "--clip"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected error combining --history and --clip")
	}

	// 6. Archived Entry is rejected before prompting interactively for a replacement secret.
	out.Reset()
	if err := cli.Execute(ctx, []string{"archive", "GitHub", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("archive GitHub failed: %v", err)
	}
	prompted := false
	guardPrompter := &callbackPrompter{
		onPrompt: func() { prompted = true },
	}
	err = cli.Execute(ctx, []string{"update", "GitHub", "--prompt-password", "--master-password-stdin"}, h.deps("master-pass\n", &out, &errOut, guardPrompter, nil))
	if !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected ErrEntryNotActive on Archived Entry update, got %v", err)
	}
	if prompted {
		t.Fatal("expected update on Archived Entry to fail before prompting for a new password")
	}
}

type callbackPrompter struct {
	onPrompt func()
}

func (p *callbackPrompter) PromptSecret(context.Context, string) (*secret.Bytes, error) {
	if p.onPrompt != nil {
		p.onPrompt()
	}
	return secret.NewString("unexpected"), nil
}

func TestUpdateCommand_PasswordStdinIsTheMasterPassword(t *testing.T) {
	ctx := t.Context()
	h := newCLIVaultHarness(t, "master-pass")
	run := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out, errOut bytes.Buffer
		prompter := &callbackPrompter{onPrompt: func() { t.Errorf("%v prompted although stdin held the answer", args) }}
		err := cli.Execute(ctx, args, h.deps(stdin, &out, &errOut, prompter, nil))
		return out.String(), err
	}
	expectPassword := func(want string) {
		t.Helper()
		got, err := run("master-pass\n", "get", "GitHub", "--field", "password", "-n", "--password-stdin")
		if err != nil || got != want {
			t.Fatalf("stored password does not match the expected one, err=%v", err)
		}
	}

	if _, err := run("master-pass\nsite-pw\n", "add", "GitHub", "--master-password-stdin", "--secret-stdin"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := run("master-pass\n", "update", "GitHub", "--username", "octocat", "--password-stdin"); err != nil {
		t.Fatalf("metadata-only update: %v", err)
	}
	expectPassword("site-pw")

	if _, err := run("master-pass\nsite-pw-2\n", "update", "GitHub", "--password-stdin", "--secret-stdin"); err != nil {
		t.Fatalf("rotate with --secret-stdin: %v", err)
	}
	expectPassword("site-pw-2")

	// These used to rotate the password. They must fail rather than quietly skip the rotation.
	if _, err := run("site-pw-3\n", "update", "GitHub", "--password-stdin"); !errors.Is(err, app.ErrNoUpdateFields) {
		t.Fatalf("--password-stdin alone: err = %v, want ErrNoUpdateFields", err)
	}
	if _, err := run("master-pass\nsite-pw-3\n", "update", "GitHub", "--notes", "n", "--master-password-stdin", "--password-stdin"); err == nil {
		t.Fatal("expected an error when both flags claim the Master Password")
	}
	expectPassword("site-pw-2")
}
