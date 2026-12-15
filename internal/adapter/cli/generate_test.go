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
	copied      string
	sensitive   bool
	seq         int
	clearCalled int
	cleared     bool
}

func (f *fakeClipboard) Write(text string, sensitive bool) (func() (bool, error), error) {
	f.copied = text
	f.sensitive = sensitive
	f.seq++
	writtenSeq := f.seq
	return func() (bool, error) {
		f.clearCalled++
		if f.seq != writtenSeq {
			f.cleared = false
			return false, nil
		}
		f.copied = ""
		f.seq++
		f.cleared = true
		return true, nil
	}, nil
}

func (f *fakeClipboard) externalWrite(text string) {
	f.copied = text
	f.seq++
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
		Kind        string  `json:"kind"`
		Secret      string  `json:"secret"`
		EntropyBits float64 `json:"entropy_bits"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json output %q: %v", out.String(), err)
	}
	if payload.Kind != "passphrase" || len(strings.Split(payload.Secret, "-")) != 5 {
		t.Fatalf("unexpected json payload: %+v", payload)
	}
	if payload.EntropyBits != 64.6 {
		t.Fatalf("expected 5-word passphrase entropy_bits 64.6, got %.2f", payload.EntropyBits)
	}
}

func TestGenerateCommand_PassphraseModifiersAndEntropyOutput(t *testing.T) {
	var out, errOut bytes.Buffer
	clip := &fakeClipboard{}

	// Raw mode stays silent on stderr by default.
	if err := cli.Execute(context.Background(), []string{
		"generate", "--passphrase", "--separator", ".", "--capitalize", "--include-number",
	}, newTestDeps(&out, &errOut, clip)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected silent stderr without --entropy, got %q", errOut.String())
	}
	parts := strings.Split(strings.TrimSuffix(out.String(), "\n"), ".")
	if len(parts) != 5 {
		t.Fatalf("expected 5 words, got %q", out.String())
	}
	digits := 0
	for _, p := range parts {
		if p[0] < 'A' || p[0] > 'Z' {
			t.Fatalf("expected Title-Case word, got %q", p)
		}
		if p[len(p)-1] >= '0' && p[len(p)-1] <= '9' {
			digits++
		}
	}
	if digits != 1 {
		t.Fatalf("expected exactly one word with trailing digit in %q, got %d", out.String(), digits)
	}

	// --entropy prints to stderr while keeping stdout strictly the raw secret.
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), []string{
		"generate", "--passphrase", "--capitalize", "--include-number", "--entropy", "--no-newline",
	}, newTestDeps(&out, &errOut, clip)); err != nil {
		t.Fatalf("unexpected error with --entropy: %v", err)
	}
	if strings.Contains(out.String(), "entropy") || strings.Contains(out.String(), "\n") {
		t.Fatalf("expected pure secret on stdout with --entropy, got %q", out.String())
	}
	if !strings.Contains(errOut.String(), "~70.3 bits") {
		t.Fatalf("expected ~70.3 bits in stderr, got %q", errOut.String())
	}

	// --clip includes entropy on stderr; combining --clip --entropy does not duplicate it.
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), []string{
		"generate", "--passphrase", "--words", "5", "--clip", "--entropy",
	}, newTestDeps(&out, &errOut, clip)); err != nil {
		t.Fatalf("unexpected error with --clip --entropy: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout with --clip, got %q", out.String())
	}
	if strings.Count(errOut.String(), "64.6") != 1 {
		t.Fatalf("expected single entropy mention on stderr with --clip --entropy, got %q", errOut.String())
	}

	// --json includes rounded entropy_bits reflecting --include-number.
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), []string{
		"generate", "--passphrase", "--capitalize", "--include-number", "--json",
	}, newTestDeps(&out, &errOut, clip)); err != nil {
		t.Fatalf("unexpected error with --json: %v", err)
	}
	var payload struct {
		EntropyBits float64 `json:"entropy_bits"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if payload.EntropyBits != 70.3 {
		t.Fatalf("expected entropy_bits 70.3, got %.2f", payload.EntropyBits)
	}

	// --capitalize and --include-number work on add -g and update -g against a real Vault.
	h := newCLIVaultHarness(t, "master-pass-123")
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "add", "SiteLogin", "-g", "--passphrase", "--separator", ".", "--capitalize", "--include-number", "--master-password-stdin",
	}, h.deps("master-pass-123\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("add -g --passphrase --capitalize --include-number failed: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "get", "SiteLogin", "--field", "password", "--no-newline", "--master-password-stdin",
	}, h.deps("master-pass-123\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get SiteLogin failed: %v", err)
	}
	addedParts := strings.Split(out.String(), ".")
	if len(addedParts) != 5 || addedParts[0][0] < 'A' || addedParts[0][0] > 'Z' || !strings.ContainsAny(out.String(), "0123456789") {
		t.Fatalf("expected capitalized numbered passphrase from add -g, got %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "update", "SiteLogin", "-g", "--passphrase", "--words", "4", "--separator", ".", "--capitalize", "--include-number", "--master-password-stdin",
	}, h.deps("master-pass-123\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("update -g --passphrase --capitalize --include-number failed: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "get", "SiteLogin", "--field", "password", "--no-newline", "--master-password-stdin",
	}, h.deps("master-pass-123\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get updated SiteLogin failed: %v", err)
	}
	updatedParts := strings.Split(out.String(), ".")
	if len(updatedParts) != 4 || updatedParts[0][0] < 'A' || updatedParts[0][0] > 'Z' || !strings.ContainsAny(out.String(), "0123456789") {
		t.Fatalf("expected 4-word capitalized numbered passphrase from update -g, got %q", out.String())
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

	if err := cli.Execute(context.Background(), []string{
		"generate", "--entropy", "--json",
	}, newTestDeps(&out, &errOut, clip)); err == nil {
		t.Fatal("expected error when combining --entropy and --json")
	}

	if err := cli.Execute(context.Background(), []string{
		"generate", "--capitalize",
	}, newTestDeps(&out, &errOut, clip)); err == nil {
		t.Fatal("expected error for --capitalize without --passphrase")
	}

	if err := cli.Execute(context.Background(), []string{
		"generate", "--include-number",
	}, newTestDeps(&out, &errOut, clip)); err == nil {
		t.Fatal("expected error for --include-number without --passphrase")
	}
}
