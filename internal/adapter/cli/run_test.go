package cli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/cli"
)

const helperSentinelEnv = "NOOK_TEST_HELPER_PROCESS"

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time { return c.now }

// TestRunHelperProcess acts as a cross-platform child command invoked by `nook run` tests.
// Modes are passed as positional args after "--":
//   - print-env <KEY>...  : prints KEY=VAL for each key to stdout (one per line)
//   - echo-both <KEY>     : prints "OUT:" + val to stdout and "ERR:" + val to stderr
//   - chunked-echo <KEY>  : prints val 2 bytes at a time to stdout
//   - exit <CODE>         : exits with the given numeric status code
//   - print-args <ARGS>.. : prints remaining args joined by "|"
func TestRunHelperProcess(t *testing.T) {
	if os.Getenv(helperSentinelEnv) != "1" {
		return
	}
	args := os.Args
	dash := -1
	for i, a := range args {
		if a == "--" {
			dash = i
			break
		}
	}
	if dash < 0 || dash+1 >= len(args) {
		os.Exit(2)
	}
	sub := args[dash+1:]
	switch sub[0] {
	case "print-env":
		for _, k := range sub[1:] {
			fmt.Printf("%s=%s\n", k, os.Getenv(k))
		}
	case "echo-both":
		v := os.Getenv(sub[1])
		_, _ = fmt.Fprintf(os.Stdout, "OUT:%s\n", v)
		_, _ = fmt.Fprintf(os.Stderr, "ERR:%s\n", v)
	case "chunked-echo":
		v := os.Getenv(sub[1])
		for i := 0; i < len(v); i += 2 {
			end := min(i+2, len(v))
			_, _ = os.Stdout.WriteString(v[i:end])
		}
		_, _ = os.Stdout.WriteString("\n")
	case "exit":
		code, _ := strconv.Atoi(sub[1])
		os.Exit(code)
	case "print-args":
		fmt.Println(strings.Join(sub[1:], "|"))
	case "echo-stdin":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			os.Exit(4)
		}
		_, _ = os.Stdout.Write(data)
	default:
		os.Exit(3)
	}
	os.Exit(0)
}

func helperCmd(modeArgs ...string) []string {
	cmd := []string{os.Args[0], "-test.run=^TestRunHelperProcess$", "--"}
	return append(cmd, modeArgs...)
}

func TestRunCommand_InlineEnvFilesPrecedenceMaskingActiveOnlyAndExitCode(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	h := newCLIVaultHarness(t, "master-run-pass")
	h.clock = fixedClock{now: now}

	var out, errOut bytes.Buffer
	mustRun := func(in string, args ...string) {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if err := cli.Execute(context.Background(), args, h.deps(in, &out, &errOut, nil, nil)); err != nil {
			t.Fatalf("command %v failed: %v (stderr=%q)", args, err, errOut.String())
		}
	}

	// Seed Login, active API Token, expired API Token, Secure Note, SSH Key, Archived Login, Trashed Login.
	mustRun("master-run-pass\ngh-login-secret-42\n",
		"--vault", h.vaultPath, "add", "GitHub", "-u", "octocat", "--url", "https://github.com", "--password-stdin", "--master-password-stdin")
	mustRun("master-run-pass\npat-live-999\n",
		"--vault", h.vaultPath, "add", "GitHub CI PAT", "--kind", "api-token", "--expires-at", "2026-12-31", "--secret-stdin", "--master-password-stdin")
	mustRun("master-run-pass\npat-expired-111\n",
		"--vault", h.vaultPath, "add", "Old CI PAT", "--kind", "api-token", "--expires-at", "2026-01-01", "--secret-stdin", "--master-password-stdin")
	mustRun("master-run-pass\nmultiline\nsecret-note-body\n",
		"--vault", h.vaultPath, "add", "Deploy Note", "--kind", "secure-note", "--secret-stdin", "--master-password-stdin")
	mustRun("master-run-pass\nssh-run-pass\n",
		"--vault", h.vaultPath, "add", "Bastion", "--kind", "ssh-key", "-g", "--passphrase-stdin", "--master-password-stdin")

	// Add an Entry with the same Title "GitHub" and archive it, plus a Trashed entry.
	mustRun("master-run-pass\narchived-only-secret\n",
		"--vault", h.vaultPath, "add", "Retired Key", "--password-stdin", "--master-password-stdin")
	mustRun("master-run-pass\n",
		"--vault", h.vaultPath, "archive", "Retired Key", "--master-password-stdin")
	mustRun("master-run-pass\ntrashed-secret\n",
		"--vault", h.vaultPath, "add", "Trashed Key", "--password-stdin", "--master-password-stdin")
	mustRun("master-run-pass\n",
		"--vault", h.vaultPath, "delete", "Trashed Key", "--master-password-stdin")

	// Also create a duplicate title "Shared Title": archive the old one, keep the new one Active.
	mustRun("master-run-pass\nold-shared-secret\n",
		"--vault", h.vaultPath, "add", "Shared Title", "--password-stdin", "--master-password-stdin")
	mustRun("master-run-pass\n",
		"--vault", h.vaultPath, "archive", "Shared Title", "--master-password-stdin")
	mustRun("master-run-pass\nnew-shared-secret\n",
		"--vault", h.vaultPath, "add", "Shared Title", "--password-stdin", "--master-password-stdin")

	// 1. Inline -e resolves Primary Field and named fields, masks sensitive values on stdout & stderr by default,
	//    and leaves non-sensitive fields (username, SSH public_key) unmasked.
	runArgs := append([]string{
		"--vault", h.vaultPath, "run",
		"-e", helperSentinelEnv + "=1",
		"-e", "GH_PASS=nook://GitHub",
		"-e", "GH_USER=nook://GitHub/username",
		"-e", "CI_TOKEN=nook://GitHub CI PAT",
		"-e", "SSH_PUB=nook://Bastion",
		"-e", "PLAIN=hello",
		"--master-password-stdin",
		"--",
	}, helperCmd("print-env", "GH_PASS", "GH_USER", "CI_TOKEN", "SSH_PUB", "PLAIN")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), runArgs, h.deps("master-run-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook run default masking failed: %v (stderr=%q)", err, errOut.String())
	}
	gotOut := out.String()
	if strings.Contains(gotOut, "gh-login-secret-42") || strings.Contains(gotOut, "pat-live-999") {
		t.Fatalf("expected sensitive values redacted on stdout, got %q", gotOut)
	}
	if !strings.Contains(gotOut, "GH_PASS=[REDACTED]") || !strings.Contains(gotOut, "CI_TOKEN=[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers for sensitive fields, got %q", gotOut)
	}
	if !strings.Contains(gotOut, "GH_USER=octocat") || !strings.Contains(gotOut, "SSH_PUB=ssh-ed25519 ") || !strings.Contains(gotOut, "PLAIN=hello") {
		t.Fatalf("expected non-sensitive fields unmasked, got %q", gotOut)
	}

	// 2. Both stdout and stderr are masked by default, including chunked writes; --no-masking reveals raw output.
	bothArgs := append([]string{
		"--vault", h.vaultPath, "run",
		"-e", helperSentinelEnv + "=1",
		"-e", "SECRET_VAL=nook://GitHub/password",
		"--master-password-stdin",
		"--",
	}, helperCmd("echo-both", "SECRET_VAL")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), bothArgs, h.deps("master-run-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("echo-both masked failed: %v", err)
	}
	if out.String() != "OUT:[REDACTED]\n" || errOut.String() != "ERR:[REDACTED]\n" {
		t.Fatalf("expected both streams redacted, got stdout=%q stderr=%q", out.String(), errOut.String())
	}

	chunkArgs := append([]string{
		"--vault", h.vaultPath, "run",
		"-e", helperSentinelEnv + "=1",
		"-e", "SECRET_VAL=nook://GitHub/password",
		"--master-password-stdin",
		"--",
	}, helperCmd("chunked-echo", "SECRET_VAL")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), chunkArgs, h.deps("master-run-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("chunked-echo masked failed: %v", err)
	}
	if out.String() != "[REDACTED]\n" {
		t.Fatalf("expected chunked secret redacted, got %q", out.String())
	}

	noMaskArgs := append([]string{
		"--vault", h.vaultPath, "run", "--no-masking",
		"-e", helperSentinelEnv + "=1",
		"-e", "SECRET_VAL=nook://GitHub/password",
		"--master-password-stdin",
		"--",
	}, helperCmd("echo-both", "SECRET_VAL")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), noMaskArgs, h.deps("master-run-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("echo-both --no-masking failed: %v", err)
	}
	if out.String() != "OUT:gh-login-secret-42\n" || errOut.String() != "ERR:gh-login-secret-42\n" {
		t.Fatalf("expected raw output with --no-masking, got stdout=%q stderr=%q", out.String(), errOut.String())
	}

	// 3. --env-file (repeatable, comments, export, quotes, no shell expansion) + inherited env + precedence (-e > file2 > file1 > inherited).
	tmpDir := t.TempDir()
	envFile1 := filepath.Join(tmpDir, "base.env")
	envFile2 := filepath.Join(tmpDir, "override.env")
	if err := os.WriteFile(envFile1, []byte(strings.Join([]string{
		"# comment line",
		"",
		"export FROM_FILE1=nook://GitHub CI PAT",
		`OVERRIDDEN_BY_FILE2="nook://GitHub"`,
		"OVERRIDDEN_BY_FLAG='nook://GitHub'",
		"NO_SHELL=$(echo pwned)",
		"HASH_VALUE=Team #1 Value",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write envFile1: %v", err)
	}
	if err := os.WriteFile(envFile2, []byte(strings.Join([]string{
		"OVERRIDDEN_BY_FILE2=nook://Shared Title",
		"INHERITED_OVERRIDE=from-file2",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write envFile2: %v", err)
	}

	hInherited := h
	hInherited.extraEnv = map[string]string{
		helperSentinelEnv:    "1",
		"FROM_INHERITED":     "nook://GitHub/username",
		"INHERITED_OVERRIDE": "nook://GitHub",
	}
	precArgs := append([]string{
		"--vault", h.vaultPath, "run", "--no-masking",
		"--env-file", envFile1,
		"--env-file", envFile2,
		"-e", "OVERRIDDEN_BY_FLAG=explicit-flag-val",
		"--master-password-stdin",
		"--",
	}, helperCmd("print-env", "FROM_INHERITED", "INHERITED_OVERRIDE", "FROM_FILE1", "OVERRIDDEN_BY_FILE2", "OVERRIDDEN_BY_FLAG", "NO_SHELL", "HASH_VALUE")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), precArgs, hInherited.deps("master-run-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("precedence run failed: %v (stderr=%q)", err, errOut.String())
	}
	for _, want := range []string{
		"FROM_INHERITED=octocat",
		"INHERITED_OVERRIDE=from-file2",
		"FROM_FILE1=pat-live-999",
		"OVERRIDDEN_BY_FILE2=new-shared-secret",
		"OVERRIDDEN_BY_FLAG=explicit-flag-val",
		"NO_SHELL=$(echo pwned)",
		"HASH_VALUE=Team #1 Value",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("expected %q in stdout, got %q", want, out.String())
		}
	}

	// 4. Zero nook:// references skips Vault unlock entirely (works even with a nonexistent Vault path and no password!).
	hNoVault := h
	hNoVault.extraEnv = map[string]string{
		helperSentinelEnv: "1",
		"OVERRIDDEN_REF":  "nook://GitHub",
	}
	noRefArgs := append([]string{
		"--vault", filepath.Join(tmpDir, "does-not-exist.nook"), "run",
		"-e", "OVERRIDDEN_REF=plain-override",
		"--",
	}, helperCmd("print-env", "OVERRIDDEN_REF")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), noRefArgs, hNoVault.deps("", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("zero-reference run should skip unlock, got error: %v", err)
	}
	if strings.TrimSpace(out.String()) != "OVERRIDDEN_REF=plain-override" {
		t.Fatalf("unexpected zero-ref output: %q", out.String())
	}

	// 5. Expired API Token prints a single warning to stderr (even when referenced twice) and still injects the token.
	expArgs := append([]string{
		"--vault", h.vaultPath, "run", "--no-masking",
		"-e", helperSentinelEnv + "=1",
		"-e", "OLD_PAT=nook://Old CI PAT",
		"-e", "OLD_EXP=nook://Old CI PAT/expires_at",
		"--master-password-stdin",
		"--",
	}, helperCmd("print-env", "OLD_PAT")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), expArgs, h.deps("master-run-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("expired API Token run failed: %v", err)
	}
	if strings.Count(errOut.String(), `Warning: API Token "Old CI PAT" expired`) != 1 {
		t.Fatalf("expected single expired token warning on stderr, got %q", errOut.String())
	}
	if !strings.Contains(out.String(), "OLD_PAT=pat-expired-111") {
		t.Fatalf("expected expired token still injected, got %q", out.String())
	}

	// 5b. Multi-line Secure Note is masked on stdout by default.
	noteArgs := append([]string{
		"--vault", h.vaultPath, "run",
		"-e", helperSentinelEnv + "=1",
		"-e", "DEPLOY_NOTE=nook://Deploy Note",
		"--master-password-stdin",
		"--",
	}, helperCmd("print-env", "DEPLOY_NOTE")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), noteArgs, h.deps("master-run-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("multiline Secure Note run failed: %v", err)
	}
	if strings.Contains(out.String(), "secret-note-body") || !strings.Contains(out.String(), "DEPLOY_NOTE=[REDACTED]") {
		t.Fatalf("expected multiline Secure Note redacted, got %q", out.String())
	}

	// 6. Active-only enforcement: Archived and Trashed Entries are rejected with a clear resolution error.
	for _, selector := range []string{"Retired Key", "Trashed Key"} {
		badArgs := append([]string{
			"--vault", h.vaultPath, "run",
			"-e", helperSentinelEnv + "=1",
			"-e", "BAD=nook://" + selector,
			"--master-password-stdin",
			"--",
		}, helperCmd("print-env", "BAD")...)
		out.Reset()
		errOut.Reset()
		err := cli.Execute(context.Background(), badArgs, h.deps("master-run-pass\n", &out, &errOut, nil, nil))
		if err == nil {
			t.Fatalf("expected error resolving non-active Entry %q", selector)
		}
		if !strings.Contains(err.Error(), "only active entries can be resolved") {
			t.Fatalf("expected clear inactive-reference error for %q, got %v", selector, err)
		}
	}

	// 7. Exact child non-zero exit code propagation via ExitCodeError, plus child flags passed through without --.
	exitArgs := append([]string{
		"run", "-e", helperSentinelEnv + "=1",
	}, helperCmd("exit", "42")...)
	out.Reset()
	errOut.Reset()
	err := cli.Execute(context.Background(), exitArgs, h.deps("", &out, &errOut, nil, nil))
	exitErr, ok := errors.AsType[*cli.ExitCodeError](err)
	if !ok || exitErr.Code != 42 {
		t.Fatalf("expected ExitCodeError{Code: 42}, got %v", err)
	}

	passFlagArgs := append([]string{
		"run", "-e", helperSentinelEnv + "=1",
	}, helperCmd("print-args", "-e", "--unknown-child-flag", "ok")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), passFlagArgs, h.deps("", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("interspersed flag passthrough failed: %v", err)
	}
	if strings.TrimSpace(out.String()) != "-e|--unknown-child-flag|ok" {
		t.Fatalf("expected child flags untouched, got %q", out.String())
	}

	// 8. Malformed reference & bad env file fail cleanly before spawning.
	badEnvFile := filepath.Join(tmpDir, "bad.env")
	_ = os.WriteFile(badEnvFile, []byte("NO_EQUALS_HERE\n"), 0o600)
	for _, args := range [][]string{
		append([]string{"run", "-e", "BAD=nook://"}, helperCmd("exit", "0")...),
		append([]string{"run", "-e", "BAD=nook://GitHub/"}, helperCmd("exit", "0")...),
		append([]string{"run", "--env-file", badEnvFile}, helperCmd("exit", "0")...),
		append([]string{"run", "-e", "MISSING_EQ"}, helperCmd("exit", "0")...),
		append([]string{"--vault", h.vaultPath, "run", "-e", "BAD=nook://GitHub/no_such_field", "--master-password-stdin"}, helperCmd("exit", "0")...),
	} {
		out.Reset()
		errOut.Reset()
		if err := cli.Execute(context.Background(), args, h.deps("master-run-pass\n", &out, &errOut, nil, nil)); err == nil {
			t.Fatalf("expected validation error for args %v", args)
		}
	}

	// 9. --master-password-stdin preserves remaining piped stdin bytes for the child process.
	stdinArgs := append([]string{
		"--vault", h.vaultPath, "run",
		"-e", helperSentinelEnv + "=1",
		"-e", "GH_PASS=nook://GitHub",
		"--master-password-stdin",
		"--",
	}, helperCmd("echo-stdin")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(context.Background(), stdinArgs, h.deps("master-run-pass\npayload-line-1\npayload-line-2\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook run with piped child stdin failed: %v (stderr=%q)", err, errOut.String())
	}
	if out.String() != "payload-line-1\npayload-line-2\n" {
		t.Fatalf("expected child to receive remaining stdin after master password line, got %q", out.String())
	}

	// 10. With zero nook:// bindings, --master-password-stdin still consumes and wipes line 1
	// so the Master Password never leaks into the child's stdin.
	zeroRefStdinArgs := append([]string{
		"--vault", filepath.Join(tmpDir, "does-not-exist.nook"), "run",
		"-e", helperSentinelEnv + "=1",
		"--master-password-stdin",
		"--",
	}, helperCmd("echo-stdin")...)
	out.Reset()
	errOut.Reset()
	if err := cli.Execute(t.Context(), zeroRefStdinArgs, h.deps("secret-master-line\nchild-only-input\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("zero-ref run with --master-password-stdin failed: %v", err)
	}
	if strings.Contains(out.String(), "secret-master-line") || out.String() != "child-only-input\n" {
		t.Fatalf("expected Master Password line consumed and excluded from child stdin, got %q", out.String())
	}

	// Combining --passkey with --master-password-stdin is rejected even with zero nook:// bindings.
	conflictZeroArgs := append([]string{
		"--passkey", "run",
		"-e", helperSentinelEnv + "=1",
		"--master-password-stdin",
		"--",
	}, helperCmd("exit", "0")...)
	if err := cli.Execute(t.Context(), conflictZeroArgs, h.deps("pw\n", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected error combining --passkey and --master-password-stdin even with zero bindings")
	}
}
