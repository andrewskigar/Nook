package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/cli"
)

func TestSecureNoteCLI_FromFileSecretStdinInteractiveGetMaskingAndUpdate(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// 1. Reject forbidden flags (--content, --username, --url, --notes, --generate) on secure-note add.
	for _, badArgs := range [][]string{
		{"add", "Note", "--kind", "secure-note", "--content", "leaked"},
		{"add", "Note", "--kind", "secure-note", "-u", "andrew"},
		{"add", "Note", "--kind", "secure-note", "--url", "https://example.com"},
		{"add", "Note", "--kind", "secure-note", "--notes", "extra-notes"},
		{"add", "Note", "--kind", "secure-note", "--generate"},
	} {
		if err := cli.Execute(ctx, badArgs, h.deps("", &out, &errOut, nil, nil)); err == nil {
			t.Fatalf("expected error for invalid secure-note args %v", badArgs)
		}
	}

	// 2. Add Secure Note #1 via --from-file + --master-password-stdin.
	noteFile := filepath.Join(t.TempDir(), "recovery.txt")
	fileContent := "recovery-line-1\nrecovery-line-2\n  indented-line-3\n"
	if err := os.WriteFile(noteFile, []byte(fileContent), 0o600); err != nil {
		t.Fatalf("write note file: %v", err)
	}

	out.Reset()
	err := cli.Execute(ctx, []string{
		"add", "Backup Codes",
		"--kind", "secure-note",
		"-t", "Security",
		"--from-file", noteFile,
		"--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("add secure-note --from-file failed: %v", err)
	}
	if !strings.Contains(out.String(), `Added Secure Note Entry "Backup Codes"`) {
		t.Fatalf("unexpected add output: %q", out.String())
	}

	// 3. Add Secure Note #2 via --master-password-stdin + --secret-stdin (line 1 = master password, rest until EOF = multi-line note).
	out.Reset()
	stdinStream := "master-pass\nssh-host: 10.0.0.5\nport: 2222\n"
	err = cli.Execute(ctx, []string{
		"add", "Bastion Config",
		"--kind", "secure-note",
		"--master-password-stdin",
		"--secret-stdin",
	}, h.deps(stdinStream, &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("add secure-note --secret-stdin failed: %v", err)
	}

	// 4. Add Secure Note #3 interactively via MultiLineSecretPrompter.
	out.Reset()
	err = cli.Execute(ctx, []string{
		"add", "Interactive Memo",
		"--kind", "secure-note",
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "memo-line-A\nmemo-line-B"},
	}, nil))
	if err != nil {
		t.Fatalf("add secure-note interactive failed: %v", err)
	}

	// 5. Default nook get masks Content as ••••••••; --reveal shows full multi-line text; --history is rejected.
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Backup Codes", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get Backup Codes masked failed: %v", err)
	}
	if strings.Contains(out.String(), "recovery-line-1") || !strings.Contains(out.String(), "••••••••") {
		t.Fatalf("expected masked content in default get output, got:\n%s", out.String())
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Backup Codes", "--reveal", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get Backup Codes --reveal failed: %v", err)
	}
	if !strings.Contains(out.String(), "recovery-line-1\nrecovery-line-2\n  indented-line-3") {
		t.Fatalf("expected verbatim multi-line content on --reveal, got:\n%s", out.String())
	}

	if err := cli.Execute(ctx, []string{"get", "Backup Codes", "--history", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected nook get --history to fail on secure-note")
	}

	// 6. --clip, --field content (-n), and --json work cleanly on Secure Notes.
	out.Reset()
	clip := &fakeClipboard{}
	if err := cli.Execute(ctx, []string{"get", "Bastion Config", "--clip", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, clip)); err != nil {
		t.Fatalf("get Bastion Config --clip failed: %v", err)
	}
	if out.Len() != 0 || clip.copied != "ssh-host: 10.0.0.5\nport: 2222" {
		t.Fatalf("unexpected --clip result: out=%q clip=%q", out.String(), clip.copied)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Interactive Memo", "--field", "content", "-n", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get --field content -n failed: %v", err)
	}
	if out.String() != "memo-line-A\nmemo-line-B" {
		t.Fatalf("unexpected --field content -n output: %q", out.String())
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Interactive Memo", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get --json failed: %v", err)
	}
	var gotJSON struct {
		Kind    string `json:"kind"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(out.Bytes(), &gotJSON); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if gotJSON.Kind != "secure-note" || gotJSON.Content != "memo-line-A\nmemo-line-B" {
		t.Fatalf("unexpected secure-note JSON: %+v", gotJSON)
	}

	// 7. nook update overwrites Secure Note content in place (via --secret-stdin) and rejects --username / --url / --notes / --generate.
	for _, badUpd := range [][]string{
		{"update", "Backup Codes", "-u", "andrew", "--master-password-stdin"},
		{"update", "Backup Codes", "--url", "https://x.test", "--master-password-stdin"},
		{"update", "Backup Codes", "--notes", "invalid", "--master-password-stdin"},
		{"update", "Backup Codes", "--generate", "--password-stdin"},
	} {
		if err := cli.Execute(ctx, badUpd, h.deps("master-pass\n", &out, &errOut, nil, nil)); err == nil {
			t.Fatalf("expected error for invalid secure-note update %v", badUpd)
		}
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{
		"update", "Backup Codes",
		"--title", "Rotated Backup Codes",
		"--master-password-stdin",
		"--secret-stdin",
	}, h.deps("master-pass\nnew-code-1\nnew-code-2\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("update secure-note failed: %v", err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Rotated Backup Codes", "--field", "content", "-n", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get updated secure-note failed: %v", err)
	}
	if out.String() != "new-code-1\nnew-code-2" {
		t.Fatalf("expected updated content 'new-code-1\\nnew-code-2', got %q", out.String())
	}

	// 8. nook list --kind secure-note lists all 3 Secure Notes without exposing content.
	out.Reset()
	if err := cli.Execute(ctx, []string{"list", "--kind", "secure-note", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("list --kind secure-note failed: %v", err)
	}
	for _, wantTitle := range []string{"Rotated Backup Codes", "Bastion Config", "Interactive Memo"} {
		if !strings.Contains(out.String(), wantTitle) {
			t.Fatalf("expected %q in list output:\n%s", wantTitle, out.String())
		}
	}
	if strings.Contains(out.String(), "new-code-1") || strings.Contains(out.String(), "memo-line-A") {
		t.Fatalf("list leaked Secure Note content:\n%s", out.String())
	}
}
