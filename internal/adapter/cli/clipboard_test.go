package cli_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/cli"
)

func TestClipboard_SensitivityAndAutoClearOnGenerateAndGet(t *testing.T) {
	// 1. nook generate --clip always marks write sensitive; --clear-after clears if unchanged.
	var out, errOut bytes.Buffer
	clip := &fakeClipboard{}
	var slept time.Duration
	deps := newTestDeps(&out, &errOut, clip)
	deps.Sleep = func(_ context.Context, d time.Duration) error {
		slept = d
		return nil
	}

	if err := cli.Execute(context.Background(), []string{
		"generate", "--clip", "--clear-after", "30s",
	}, deps); err != nil {
		t.Fatalf("generate --clip --clear-after failed: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out.String())
	}
	if !clip.sensitive {
		t.Fatal("expected generated secret clipboard write to be marked sensitive")
	}
	if slept != 30*time.Second {
		t.Fatalf("expected sleep duration 30s, got %s", slept)
	}
	if !clip.cleared || clip.copied != "" {
		t.Fatalf("expected clipboard to be cleared after timer, got cleared=%v copied=%q", clip.cleared, clip.copied)
	}
	if !strings.Contains(errOut.String(), "Clearing clipboard in 30s") || !strings.Contains(errOut.String(), "Cleared clipboard.") {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}

	// 2. If clipboard changes externally mid-countdown, --clear-after leaves the new value untouched.
	out.Reset()
	errOut.Reset()
	clip = &fakeClipboard{}
	deps = newTestDeps(&out, &errOut, clip)
	deps.Sleep = func(_ context.Context, _ time.Duration) error {
		clip.externalWrite("unrelated-user-copy")
		return nil
	}
	if err := cli.Execute(context.Background(), []string{
		"generate", "--clip", "--clear-after", "15s",
	}, deps); err != nil {
		t.Fatalf("generate --clip --clear-after (changed) failed: %v", err)
	}
	if clip.cleared || clip.copied != "unrelated-user-copy" {
		t.Fatalf("expected changed clipboard to be preserved, got cleared=%v copied=%q", clip.cleared, clip.copied)
	}
	if !strings.Contains(errOut.String(), "Clipboard changed; skipped clearing.") {
		t.Fatalf("expected skipped message on stderr, got %q", errOut.String())
	}

	// 3. Ctrl+C (context cancellation) during countdown clears immediately and exits cleanly (nil error).
	out.Reset()
	errOut.Reset()
	clip = &fakeClipboard{}
	deps = newTestDeps(&out, &errOut, clip)
	deps.Sleep = func(_ context.Context, _ time.Duration) error {
		return context.Canceled
	}
	if err := cli.Execute(context.Background(), []string{
		"generate", "--clip", "--clear-after", "45s",
	}, deps); err != nil {
		t.Fatalf("expected clean exit on Ctrl+C during countdown, got %v", err)
	}
	if !clip.cleared || clip.copied != "" {
		t.Fatalf("expected immediate clear on Ctrl+C, got cleared=%v copied=%q", clip.cleared, clip.copied)
	}

	// 4. Flag validation on generate.
	for _, args := range [][]string{
		{"generate", "--clear-after", "30s"},
		{"generate", "--clip", "--clear-after", "0s"},
		{"generate", "--clip", "--clear-after", "-5s"},
	} {
		out.Reset()
		errOut.Reset()
		if err := cli.Execute(context.Background(), args, newTestDeps(&out, &errOut, &fakeClipboard{})); err == nil {
			t.Fatalf("expected error for args %v", args)
		}
	}

	// 5. nook get sensitivity: Login password sensitive, username non-sensitive;
	// SSH Key default (public_key) non-sensitive, private_key and passphrase sensitive.
	h := newCLIVaultHarness(t, "master-pass-clip")
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "add", "GitHub", "-u", "octocat", "--password-stdin", "--master-password-stdin",
	}, h.deps("master-pass-clip\nsecret-gh-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("add Login failed: %v", err)
	}
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "add", "Bastion", "--kind", "ssh-key", "-g", "--passphrase-stdin", "--master-password-stdin",
	}, h.deps("master-pass-clip\nssh-key-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("add SSH Key failed: %v", err)
	}

	// Login default --clip -> sensitive + --clear-after works.
	out.Reset()
	errOut.Reset()
	loginClip := &fakeClipboard{}
	loginDeps := h.deps("master-pass-clip\n", &out, &errOut, nil, loginClip)
	loginDeps.Sleep = func(_ context.Context, _ time.Duration) error { return nil }
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "get", "GitHub", "--clip", "--clear-after", "20s", "--master-password-stdin",
	}, loginDeps); err != nil {
		t.Fatalf("get GitHub --clip --clear-after failed: %v", err)
	}
	if !loginClip.sensitive {
		t.Fatal("expected Login password clipboard write to be marked sensitive")
	}
	if !loginClip.cleared || loginClip.copied != "" {
		t.Fatalf("expected Login clipboard cleared after timer, got cleared=%v copied=%q", loginClip.cleared, loginClip.copied)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out.String())
	}

	// Login --field username -> non-sensitive.
	userClip := &fakeClipboard{}
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "get", "GitHub", "--clip", "--field", "username", "--master-password-stdin",
	}, h.deps("master-pass-clip\n", &out, &errOut, nil, userClip)); err != nil {
		t.Fatalf("get GitHub username --clip failed: %v", err)
	}
	if userClip.sensitive || userClip.copied != "octocat" {
		t.Fatalf("expected non-sensitive username 'octocat', got sensitive=%v copied=%q", userClip.sensitive, userClip.copied)
	}

	// SSH Key default --clip (public_key) -> non-sensitive.
	pubClip := &fakeClipboard{}
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "get", "Bastion", "--clip", "--master-password-stdin",
	}, h.deps("master-pass-clip\n", &out, &errOut, nil, pubClip)); err != nil {
		t.Fatalf("get Bastion public key --clip failed: %v", err)
	}
	if pubClip.sensitive || !strings.HasPrefix(pubClip.copied, "ssh-ed25519 ") {
		t.Fatalf("expected non-sensitive ssh-ed25519 public key, got sensitive=%v copied=%q", pubClip.sensitive, pubClip.copied)
	}

	// SSH Key --field private_key & --field passphrase -> sensitive.
	privClip := &fakeClipboard{}
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "get", "Bastion", "--clip", "--field", "private_key", "--master-password-stdin",
	}, h.deps("master-pass-clip\n", &out, &errOut, nil, privClip)); err != nil {
		t.Fatalf("get Bastion private_key --clip failed: %v", err)
	}
	if !privClip.sensitive || !strings.Contains(privClip.copied, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("expected sensitive private key write, got sensitive=%v", privClip.sensitive)
	}

	passClip := &fakeClipboard{}
	if err := cli.Execute(context.Background(), []string{
		"--vault", h.vaultPath, "get", "Bastion", "--clip", "--field", "passphrase", "--master-password-stdin",
	}, h.deps("master-pass-clip\n", &out, &errOut, nil, passClip)); err != nil {
		t.Fatalf("get Bastion passphrase --clip failed: %v", err)
	}
	if !passClip.sensitive || passClip.copied != "ssh-key-pass" {
		t.Fatalf("expected sensitive passphrase write, got sensitive=%v copied=%q", passClip.sensitive, passClip.copied)
	}

	// Flag validation on get rejects --clear-after without --clip or <= 0 before unlocking Vault.
	for _, args := range [][]string{
		{"--vault", h.vaultPath, "get", "GitHub", "--clear-after", "10s"},
		{"--vault", h.vaultPath, "get", "GitHub", "--clip", "--clear-after", "0s"},
		{"--vault", h.vaultPath, "get", "GitHub", "--clip", "--clear-after", "-1s"},
	} {
		out.Reset()
		errOut.Reset()
		if err := cli.Execute(context.Background(), args, h.deps("", &out, &errOut, nil, nil)); err == nil {
			t.Fatalf("expected error for args %v", args)
		}
	}
}
