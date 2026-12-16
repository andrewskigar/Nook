package cli

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

	for _, badKey := range []string{"", "BAD KEY", "BAD=KEY", "BAD\tKEY"} {
		if err := validateEnvKey(badKey); err == nil {
			t.Fatalf("validateEnvKey(%q): expected error", badKey)
		}
	}

	if _, err := parseInlineEnv("NO_EQUALS"); err == nil {
		t.Fatal("expected error for inline env without '='")
	}
	if _, err := parseInlineEnv("=value"); err == nil {
		t.Fatal("expected error for inline env with empty key")
	}
	pair, err := parseInlineEnv("KEY=val=with=equals")
	if err != nil || pair.key != "KEY" || pair.value != "val=with=equals" {
		t.Fatalf("parseInlineEnv = %+v, %v", pair, err)
	}
}

type singleLineOnlyPrompter struct {
	ans string
}

func (p singleLineOnlyPrompter) PromptSecret(string) (*secret.Bytes, error) {
	return secret.NewString(p.ans), nil
}

func TestPromptHelpersAndExitCodeError(t *testing.T) {
	if got := (&ExitCodeError{Code: 42}).Error(); got != "exit status 42" {
		t.Fatalf("ExitCodeError.Error() = %q, want %q", got, "exit status 42")
	}

	if _, err := promptMultiLineSecret(nil, "prompt"); err == nil {
		t.Fatal("expected error when prompter is nil")
	}
	sec, err := promptMultiLineSecret(singleLineOnlyPrompter{ans: "fallback-line"}, "prompt")
	if err != nil || sec.UnsafeString() != "fallback-line" {
		t.Fatalf("promptMultiLineSecret fallback = %q, %v", sec.UnsafeString(), err)
	}
	sec.Zero()

	// readSecretUntilEOFBuffered strips trailing CRLF cleanly.
	eofSec, err := readSecretUntilEOFBuffered(bufio.NewReader(strings.NewReader("line1\r\nline2\r\n")))
	if err != nil {
		t.Fatalf("readSecretUntilEOFBuffered: %v", err)
	}
	if got := eofSec.UnsafeString(); got != "line1\r\nline2" {
		t.Fatalf("readSecretUntilEOFBuffered = %q, want %q", got, "line1\r\nline2")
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

	// resolveVaultPath precedence: flag > NOOK_VAULT > OS default.
	p, err := resolveVaultPath("  /tmp/explicit.nook ", func(string) string { return "/tmp/env.nook" })
	if err != nil || p != filepath.Clean("/tmp/explicit.nook") {
		t.Fatalf("resolveVaultPath flag = %q, %v", p, err)
	}
	p, err = resolveVaultPath("", func(k string) string {
		if k == vaultEnvVar {
			return "/tmp/env.nook"
		}
		return ""
	})
	if err != nil || p != filepath.Clean("/tmp/env.nook") {
		t.Fatalf("resolveVaultPath env = %q, %v", p, err)
	}
	if defPath, err := resolveVaultPath("", func(string) string { return "" }); err != nil || defPath == "" {
		t.Fatalf("resolveVaultPath default = %q, %v", defPath, err)
	}
}
