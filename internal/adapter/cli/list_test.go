package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestListCommand_EmptyStateTabularOutputFilteringAndMetadataOnlyJSON(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// 1. Empty Vault renders clear empty-state message in human mode and [] in JSON mode.
	err := cli.Execute(ctx, []string{"list", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook list empty failed: %v", err)
	}
	if !strings.Contains(out.String(), "No matching Entries found.") {
		t.Fatalf("expected empty-state message, got %q", out.String())
	}

	out.Reset()
	err = cli.Execute(ctx, []string{"list", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook list --json empty failed: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("expected empty JSON array [], got %q", out.String())
	}

	// 2. Add two duplicate-Title GitHub Entries and one Stripe Entry.
	for _, args := range [][]string{
		{"add", "GitHub", "-u", "personal@example.com", "--url", "https://github.com", "-t", "Personal", "-t", "Dev", "--notes", "top-secret-note-1", "--password-stdin"},
		{"add", "GitHub", "-u", "work@corp.internal", "--url", "https://ghe.corp.internal", "-t", "Work", "-t", "Dev", "--notes", "top-secret-note-2", "--password-stdin"},
		{"add", "Stripe", "-u", "billing@corp.internal", "--url", "https://dashboard.stripe.com", "-t", "Work", "-t", "Finance", "--notes", "top-secret-note-3", "--password-stdin"},
	} {
		out.Reset()
		err := cli.Execute(ctx, args, h.deps("secret-login-pw-xyz\n", &out, &errOut, &queuedPrompter{answers: []string{"master-pass"}}, nil))
		if err != nil {
			t.Fatalf("seed %v failed: %v", args, err)
		}
	}

	// 3. Default tabular listing displays headers and metadata fields without leaking passwords or notes.
	out.Reset()
	err = cli.Execute(ctx, []string{"list", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook list populated failed: %v", err)
	}
	table := out.String()
	for _, col := range []string{"ID", "TITLE", "KIND", "USERNAME", "URL", "TAGS", "STATUS", "UPDATED"} {
		if !strings.Contains(table, col) {
			t.Fatalf("expected column header %q in table:\n%s", col, table)
		}
	}
	for _, expected := range []string{"GitHub", "personal@example.com", "work@corp.internal", "Stripe", "https://dashboard.stripe.com", "dev,personal"} {
		if !strings.Contains(table, expected) {
			t.Fatalf("expected %q in table output:\n%s", expected, table)
		}
	}
	if strings.Contains(table, "secret-login-pw-xyz") || strings.Contains(table, "top-secret-note") {
		t.Fatalf("nook list leaked Secret fields into table:\n%s", table)
	}

	// 4. Filter by --tag and --search in --json mode; verify zero Secret fields exist in JSON objects.
	out.Reset()
	err = cli.Execute(ctx, []string{"list", "--tag", "WORK", "--search", "ghe.corp", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook list filtered --json failed: %v", err)
	}
	if strings.Contains(out.String(), "password") || strings.Contains(out.String(), "notes") || strings.Contains(out.String(), "secret-login-pw-xyz") {
		t.Fatalf("nook list --json must not include Secret fields, got:\n%s", out.String())
	}

	var rows []map[string]any
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
		t.Fatalf("unmarshal list json: %v", err)
	}
	if len(rows) != 1 || rows[0]["username"] != "work@corp.internal" {
		t.Fatalf("expected 1 filtered JSON entry for work@corp.internal, got: %+v", rows)
	}

	// 5. Filter by --kind across valid kinds and fail fast on unknown --kind without prompting.
	out.Reset()
	if err := cli.Execute(ctx, []string{"list", "--kind", "login", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook list --kind login failed: %v", err)
	}
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 3 {
		t.Fatalf("expected 3 login entries, got len=%d err=%v", len(rows), err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"list", "--kind", "ssh-key", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook list --kind ssh-key failed: %v", err)
	}
	if !strings.Contains(out.String(), "No matching Entries found.") {
		t.Fatalf("expected empty state for --kind ssh-key, got %q", out.String())
	}

	if err := cli.Execute(ctx, []string{"list", "--kind", "totp"}, h.deps("", &out, &errOut, nil, nil)); !errors.Is(err, secret.ErrUnsupportedKind) {
		t.Fatalf("expected ErrUnsupportedKind on nook list --kind totp before prompting, got %v", err)
	}
}
