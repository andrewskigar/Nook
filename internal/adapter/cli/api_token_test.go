package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/cli"
)

type cliManualClock struct {
	now time.Time
}

func (c *cliManualClock) Now() time.Time { return c.now }

func TestAPITokenCLI_ScopesExpirationFormatsExpiredBadgeRotationAndClipboard(t *testing.T) {
	ctx := context.Background()
	clk := &cliManualClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	h := newCLIVaultHarness(t, "master-pass")
	h.clock = clk
	var out, errOut bytes.Buffer

	// 1. Reject forbidden flags (--token, --generate, --from-file) on api-token, and reject --scope/--expires-at on login.
	for _, badArgs := range [][]string{
		{"add", "Tok", "--kind", "api-token", "--token", "leaked"},
		{"add", "Tok", "--kind", "api-token", "--generate"},
		{"add", "Tok", "--kind", "api-token", "--from-file", "some.txt"},
		{"add", "Tok", "--kind", "api-token", "--expires-at", "not-a-date"},
		{"add", "Tok", "--kind", "api-token", "--expires-at", "0d"},
		{"add", "Tok", "--kind", "api-token", "--expires-at", "-5d"},
		{"add", "LoginWithScope", "--kind", "login", "--scope", "repo"},
		{"add", "LoginWithExp", "--kind", "login", "--expires-at", "30d"},
	} {
		if err := cli.Execute(ctx, badArgs, h.deps("", &out, &errOut, nil, nil)); err == nil {
			t.Fatalf("expected error for invalid args %v", badArgs)
		}
	}

	// 2. Add API Token #1 with relative --expires-at 30d, case-preserving scopes, identifier, URL, and notes.
	out.Reset()
	err := cli.Execute(ctx, []string{
		"add", "GitHub PAT",
		"--kind", "api-token",
		"-u", "ci-bot",
		"--url", "https://api.github.com",
		"-t", "CI",
		"--scope", "  repo ",
		"--scope", "User.Read",
		"--scope", "repo",
		"--expires-at", "30d",
		"--notes", "release workflow token",
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "ghp_live_token_1"},
	}, nil))
	if err != nil {
		t.Fatalf("add api-token 30d failed: %v", err)
	}
	if !strings.Contains(out.String(), `Added API Token Entry "GitHub PAT"`) {
		t.Fatalf("unexpected add output: %q", out.String())
	}

	// 3. Add Historical API Token #2 with past YYYY-MM-DD date via --master-password-stdin + --secret-stdin.
	out.Reset()
	err = cli.Execute(ctx, []string{
		"add", "Legacy Stripe Key",
		"--kind", "api-token",
		"--expires-at", "2026-12-01",
		"--master-password-stdin",
		"--secret-stdin",
	}, h.deps("master-pass\nsk_live_legacy_expired\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("add historical api-token failed: %v", err)
	}

	// 4. Default nook get on GitHub PAT masks token (••••••••), shows Scopes & future Expires without [EXPIRED].
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "GitHub PAT", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get GitHub PAT failed: %v", err)
	}
	summary := out.String()
	if strings.Contains(summary, "ghp_live_token_1") || !strings.Contains(summary, "••••••••") {
		t.Fatalf("expected masked token by default, got:\n%s", summary)
	}
	if !strings.Contains(summary, "repo, User.Read") || !strings.Contains(summary, "2027-01-07T12:00:00Z") || strings.Contains(summary, "[EXPIRED]") {
		t.Fatalf("expected scopes and non-expired 30d timestamp in summary, got:\n%s", summary)
	}

	// 5. Default nook get on expired Legacy Stripe Key flags [EXPIRED] AND still permits --clip!
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Legacy Stripe Key", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get Legacy Stripe Key failed: %v", err)
	}
	if !strings.Contains(out.String(), "2026-12-01T00:00:00Z [EXPIRED]") {
		t.Fatalf("expected [EXPIRED] badge on expired token, got:\n%s", out.String())
	}

	out.Reset()
	clip := &fakeClipboard{}
	if err := cli.Execute(ctx, []string{"get", "Legacy Stripe Key", "--clip", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, clip)); err != nil {
		t.Fatalf("get Legacy Stripe Key --clip failed: %v", err)
	}
	if out.Len() != 0 || clip.copied != "sk_live_legacy_expired" {
		t.Fatalf("expected expired token still copyable via --clip, got out=%q clip=%q", out.String(), clip.copied)
	}

	// 6. Advance clock 31 days: GitHub PAT now transitions to [EXPIRED]; rotating its token WITHOUT --expires-at
	// pushes old token to Rotation History and automatically clears the stale expiration!
	clk.now = clk.now.Add(31 * 24 * time.Hour)
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "GitHub PAT", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get GitHub PAT after 31d failed: %v", err)
	}
	if !strings.Contains(out.String(), "[EXPIRED]") {
		t.Fatalf("expected GitHub PAT to show [EXPIRED] after 31d, got:\n%s", out.String())
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{
		"update", "GitHub PAT",
		"--prompt-secret",
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "ghp_live_token_2"},
	}, nil)); err != nil {
		t.Fatalf("update GitHub PAT token rotation failed: %v", err)
	}

	// Verify JSON with --history shows rotated token, preserved scopes, cleared expires_at, and 1 history item!
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "GitHub PAT", "--history", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get GitHub PAT --history --json failed: %v", err)
	}
	var gotJSON struct {
		Kind      string   `json:"kind"`
		Token     string   `json:"token"`
		Scopes    []string `json:"scopes"`
		ExpiresAt *string  `json:"expires_at"`
		Notes     string   `json:"notes"`
		History   []struct {
			Token     string `json:"token"`
			RotatedAt string `json:"rotated_at"`
		} `json:"history"`
	}
	if err := json.Unmarshal(out.Bytes(), &gotJSON); err != nil {
		t.Fatalf("unmarshal api-token json: %v", err)
	}
	if gotJSON.Token != "ghp_live_token_2" || gotJSON.ExpiresAt != nil || !reflect.DeepEqual(gotJSON.Scopes, []string{"repo", "User.Read"}) {
		t.Fatalf("unexpected rotated api-token JSON: %+v", gotJSON)
	}
	if len(gotJSON.History) != 1 || gotJSON.History[0].Token != "ghp_live_token_1" {
		t.Fatalf("unexpected api-token Rotation History JSON: %+v", gotJSON.History)
	}

	// 7. Update RFC3339 --expires-at and --field extraction (scopes, expires-at, token), then --clear-scopes and --clear-expires.
	out.Reset()
	if err := cli.Execute(ctx, []string{
		"update", "GitHub PAT",
		"--expires-at", "2027-06-15T08:30:00Z",
		"--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("update --expires-at RFC3339 failed: %v", err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "GitHub PAT", "--field", "expires-at", "-n", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get --field expires-at failed: %v", err)
	}
	if out.String() != "2027-06-15T08:30:00Z" {
		t.Fatalf("expected '2027-06-15T08:30:00Z', got %q", out.String())
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "GitHub PAT", "--field", "scopes", "-n", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get --field scopes failed: %v", err)
	}
	if out.String() != "repo,User.Read" {
		t.Fatalf("expected 'repo,User.Read', got %q", out.String())
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{
		"update", "GitHub PAT",
		"--clear-scopes",
		"--clear-expires",
		"--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("update --clear-scopes --clear-expires failed: %v", err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "GitHub PAT", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get after clear failed: %v", err)
	}
	gotJSON.Scopes = nil
	gotJSON.ExpiresAt = nil
	if err := json.Unmarshal(out.Bytes(), &gotJSON); err != nil {
		t.Fatalf("unmarshal cleared json: %v", err)
	}
	if len(gotJSON.Scopes) != 0 || gotJSON.ExpiresAt != nil {
		t.Fatalf("expected cleared scopes and expires_at, got scopes=%v exp=%v", gotJSON.Scopes, gotJSON.ExpiresAt)
	}
}
