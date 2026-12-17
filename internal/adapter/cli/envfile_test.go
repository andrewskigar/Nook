package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/vaultpath"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestParseDotenvAndEnvFile_QuotesEscapesCommentsAndErrors(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := strings.Join([]string{
		"# full-line comment",
		"",
		"PLAIN=value # inline comment",
		"export EXPORTED='single quoted # not a comment' # trailing comment",
		`DOUBLE="line1\nline2\r\t\"quoted\"\\slash\x"`,
		"EMPTY=",
		"SPACES=  hello world  ",
	}, "\n")
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	pairs, err := loadEnvFile(envPath)
	if err != nil {
		t.Fatalf("loadEnvFile: %v", err)
	}
	got := make(map[string]string, len(pairs))
	for _, p := range pairs {
		got[p.key] = p.value
	}
	want := map[string]string{
		"PLAIN":    "value # inline comment",
		"EXPORTED": "single quoted # not a comment",
		"DOUBLE":   "line1\nline2\r\t\"quoted\"\\slash\\x",
		"EMPTY":    "",
		"SPACES":   "hello world",
	}
	for k, w := range want {
		if got[k] != w {
			t.Fatalf("env[%q] = %q, want %q", k, got[k], w)
		}
	}

	if _, err := loadEnvFile(filepath.Join(dir, "missing.env")); err == nil {
		t.Fatal("expected error loading missing .env file")
	}

	badValues := []string{
		`'unterminated`,
		`'closed' trailing`,
		`"unterminated`,
		`"closed" trailing`,
	}
	for _, raw := range badValues {
		if _, err := parseDotenvValue(raw); err == nil {
			t.Fatalf("parseDotenvValue(%q): expected error", raw)
		}
	}

	for _, badKey := range []string{"", "BAD KEY", "BAD=KEY", "BAD\tKEY", "BAD\x00KEY"} {
		if err := validateEnvKey(badKey); err == nil {
			t.Fatalf("validateEnvKey(%q): expected error", badKey)
		}
	}

	if _, err := parseInlineEnv("TOP_SECRET_NO_EQUALS"); err == nil {
		t.Fatal("expected error for inline env without '='")
	} else if strings.Contains(err.Error(), "TOP_SECRET_NO_EQUALS") {
		t.Fatalf("parseInlineEnv leaked raw input in missing-'=' error: %v", err)
	}
	if _, err := parseInlineEnv("=top-secret-value"); err == nil {
		t.Fatal("expected error for inline env with empty key")
	} else if strings.Contains(err.Error(), "top-secret-value") {
		t.Fatalf("parseInlineEnv leaked secret value in invalid-key error: %v", err)
	}
	if _, err := parseInlineEnv("BAD KEY=top-secret-value"); err == nil {
		t.Fatal("expected error for inline env with whitespace in key")
	} else if strings.Contains(err.Error(), "top-secret-value") {
		t.Fatalf("parseInlineEnv leaked secret value in bad-key error: %v", err)
	}
	pair, err := parseInlineEnv("KEY=val=with=equals")
	if err != nil || pair.key != "KEY" || pair.value != "val=with=equals" {
		t.Fatalf("parseInlineEnv = %+v, %v", pair, err)
	}

	// UTF-8 BOM on line 1 is stripped cleanly.
	bomPairs, err := parseEnvFile(strings.NewReader("\xef\xbb\xbfFIRST=one\nSECOND=two\n"))
	if err != nil || len(bomPairs) != 2 || bomPairs[0].key != "FIRST" || bomPairs[0].value != "one" {
		t.Fatalf("BOM parseEnvFile = %+v, %v", bomPairs, err)
	}

	// Total size cap rejects oversized env files and directories cleanly.
	if _, err := loadEnvFile(dir); err == nil {
		t.Fatal("expected error loading directory as env file")
	}
	hugeEnv := strings.Repeat("K=12345678\n", maxEnvFileBytes/11+2)
	if _, err := parseEnvFile(strings.NewReader(hugeEnv)); !errors.Is(err, errSecretInputTooLarge) {
		t.Fatalf("oversized parseEnvFile err = %v, want errSecretInputTooLarge", err)
	}

	// envMap supports both case-sensitive (Unix) and case-insensitive (Windows) merging deterministically.
	unixEnv := newEnvMapWithCase([]string{"PATH=/usr/bin", "FOO=1"}, false)
	unixEnv.set("path", "/custom")
	unixEnv.set("FOO", "2")
	if want := []app.EnvVar{{Name: "PATH", Value: "/usr/bin"}, {Name: "FOO", Value: "2"}, {Name: "path", Value: "/custom"}}; !slices.Equal(unixEnv.vars(), want) {
		t.Fatalf("case-sensitive envMap = %v, want %v", unixEnv.vars(), want)
	}

	winEnv := newEnvMapWithCase([]string{"PATH=C:\\Windows", "FOO=1"}, true)
	winEnv.set("Path", "C:\\Custom")
	winEnv.set("foo", "2")
	if want := []app.EnvVar{{Name: "Path", Value: `C:\Custom`}, {Name: "foo", Value: "2"}}; !slices.Equal(winEnv.vars(), want) {
		t.Fatalf("case-insensitive envMap = %v, want %v", winEnv.vars(), want)
	}
}

type singleLineOnlyPrompter struct {
	ans string
}

func (p singleLineOnlyPrompter) PromptSecret(context.Context, string) (*secret.Bytes, error) {
	return secret.NewString(p.ans), nil
}

func TestPromptHelpersAndExitCodeError(t *testing.T) {
	if got := (&ExitCodeError{Code: 42}).Error(); got != "exit status 42" {
		t.Fatalf("ExitCodeError.Error() = %q, want %q", got, "exit status 42")
	}

	if _, err := promptMultiLineSecret(t.Context(), nil, "prompt"); err == nil {
		t.Fatal("expected error when prompter is nil")
	}
	sec, err := promptMultiLineSecret(t.Context(), singleLineOnlyPrompter{ans: "fallback-line"}, "prompt")
	if err != nil || sec.UnsafeString() != "fallback-line" {
		t.Fatalf("promptMultiLineSecret fallback = %q, %v", sec.UnsafeString(), err)
	}
	sec.Zero()

	// readSecretUntilEOF strips trailing CRLF cleanly.
	eofSec, err := readSecretUntilEOF(strings.NewReader("line1\r\nline2\r\n"))
	if err != nil {
		t.Fatalf("readSecretUntilEOF: %v", err)
	}
	if got := eofSec.UnsafeString(); got != "line1\r\nline2" {
		t.Fatalf("readSecretUntilEOF = %q, want %q", got, "line1\r\nline2")
	}
	eofSec.Zero()

	// readSecretFile rejects missing file and reads real file cleanly.
	dir := t.TempDir()
	if _, err := readSecretFile(filepath.Join(dir, "absent.key")); err == nil {
		t.Fatal("expected error reading missing secret file")
	}
	fPath := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(fPath, []byte("secret-file-body\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileSec, err := readSecretFile(fPath)
	if err != nil || fileSec.UnsafeString() != "secret-file-body" {
		t.Fatalf("readSecretFile = %q, %v", fileSec.UnsafeString(), err)
	}
	fileSec.Zero()

	// resolveVaultPath delegates to vaultpath.Resolve using deps.Getenv and deps.UserHomeDir.
	p, err := resolveVaultPath(Dependencies{
		Getenv: func(string) string { return "/tmp/env.nook" },
	}, "  /tmp/explicit.nook ")
	if err != nil || p != filepath.Clean("/tmp/explicit.nook") {
		t.Fatalf("resolveVaultPath flag = %q, %v", p, err)
	}
	p, err = resolveVaultPath(Dependencies{
		Getenv: func(k string) string {
			if k == vaultpath.EnvVar {
				return "/tmp/env.nook"
			}
			return ""
		},
	}, "")
	if err != nil || p != filepath.Clean("/tmp/env.nook") {
		t.Fatalf("resolveVaultPath env = %q, %v", p, err)
	}
	if defPath, err := resolveVaultPath(Dependencies{Getenv: func(string) string { return "" }}, ""); err != nil || defPath == "" {
		t.Fatalf("resolveVaultPath default = %q, %v", defPath, err)
	}
}
