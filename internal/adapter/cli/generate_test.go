package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/app"
)

type fakeClipboard struct {
	copied string
}

func (f *fakeClipboard) WriteAll(text string) error {
	f.copied = text
	return nil
}

func newTestDeps(out, errOut *bytes.Buffer, clip cli.Clipboard) cli.Dependencies {
	return cli.Dependencies{
		Actions: app.Actions{
			GeneratePassword: app.NewGeneratePassword(rand.Reader),
		},
		Clipboard: clip,
		In:        strings.NewReader(""),
		Out:       out,
		Err:       errOut,
	}
}

func TestGenerateCommand_DefaultAndCustomCharacterOutput(t *testing.T) {
	var out, errOut bytes.Buffer
	clip := &fakeClipboard{}

	err := cli.Execute(context.Background(), []string{"generate"}, newTestDeps(&out, &errOut, clip))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	raw := out.String()
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("expected single trailing newline, got %q", raw)
	}
	trimmed := strings.TrimSuffix(raw, "\n")
	if len(trimmed) != 24 {
		t.Fatalf("expected 24-char generated secret, got %d (%q)", len(trimmed), trimmed)
	}

	out.Reset()
	err = cli.Execute(context.Background(), []string{
		"generate", "--length", "32", "--no-symbols", "--exclude-ambiguous", "--no-newline",
	}, newTestDeps(&out, &errOut, clip))
	if err != nil {
		t.Fatalf("unexpected error for custom flags: %v", err)
	}

	custom := out.String()
	if len(custom) != 32 {
		t.Fatalf("expected exact 32-char output without trailing newline, got %d (%q)", len(custom), custom)
	}
	if strings.ContainsAny(custom, "!@#$%^&*()-_=+[]{}|;:,.<>?/~0Oo1lI|\n") {
		t.Fatalf("expected no symbols, ambiguous chars, or newline in %q", custom)
	}
}

func TestGenerateCommand_PassphraseClipboardAndJSONModes(t *testing.T) {
	var out, errOut bytes.Buffer
	clip := &fakeClipboard{}

	err := cli.Execute(context.Background(), []string{
		"generate", "--passphrase", "--words", "4", "--separator", ".", "--clip",
	}, newTestDeps(&out, &errOut, clip))
	if err != nil {
		t.Fatalf("unexpected error for passphrase --clip: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected stdout to remain empty on --clip to avoid scrollback leak, got %q", out.String())
	}
	if parts := strings.Split(clip.copied, "."); len(parts) != 4 {
		t.Fatalf("expected 4 dot-separated words copied to clipboard, got %q", clip.copied)
	}

	out.Reset()
	errOut.Reset()
	err = cli.Execute(context.Background(), []string{
		"generate", "--passphrase", "--words", "5", "--json",
	}, newTestDeps(&out, &errOut, clip))
	if err != nil {
		t.Fatalf("unexpected error for --json: %v", err)
	}

	var payload struct {
		Kind   string `json:"kind"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json output %q: %v", out.String(), err)
	}
	if payload.Kind != "passphrase" || len(strings.Split(payload.Secret, "-")) != 5 {
		t.Fatalf("unexpected json payload: %+v", payload)
	}
}

func TestGenerateCommand_RejectsInvalidPolicyAndConflictingFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	clip := &fakeClipboard{}

	if err := cli.Execute(context.Background(), []string{
		"generate", "--length", "4",
	}, newTestDeps(&out, &errOut, clip)); err == nil {
		t.Fatal("expected error for length < 8")
	}

	if err := cli.Execute(context.Background(), []string{
		"generate", "--no-upper", "--no-lower", "--no-digits", "--no-symbols",
	}, newTestDeps(&out, &errOut, clip)); err == nil {
		t.Fatal("expected error when all character classes are disabled")
	}

	if err := cli.Execute(context.Background(), []string{
		"generate", "--clip", "--json",
	}, newTestDeps(&out, &errOut, clip)); err == nil {
		t.Fatal("expected error when combining --clip and --json")
	}
}
