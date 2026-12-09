package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
)

func TestLifecycleCommands_ArchiveDeleteRestorePurgeAndListFilters(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// Seed 3 Active Entries: Alpha, Beta, Gamma.
	for _, title := range []string{"Alpha", "Beta", "Gamma"} {
		out.Reset()
		if err := cli.Execute(ctx, []string{
			"add", title, "-u", strings.ToLower(title) + "@example.com", "--generate", "--password-stdin",
		}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
			t.Fatalf("seed %s failed: %v", title, err)
		}
	}

	// 1. Archive Alpha and Delete Beta.
	out.Reset()
	if err := cli.Execute(ctx, []string{"archive", "Alpha", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook archive Alpha failed: %v", err)
	}
	out.Reset()
	if err := cli.Execute(ctx, []string{"delete", "Beta", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook delete Beta failed: %v", err)
	}

	// 2. Verify default list (only Gamma), --archived (only Alpha), --trashed (only Beta), and --all (all 3 with statuses).
	assertListTitles := func(extraArgs []string, want []string) {
		t.Helper()
		out.Reset()
		args := append([]string{"list", "--json", "--password-stdin"}, extraArgs...)
		if err := cli.Execute(ctx, args, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
			t.Fatalf("list %v failed: %v", extraArgs, err)
		}
		var rows []struct {
			Title  string `json:"title"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(out.Bytes(), &rows); err != nil {
			t.Fatalf("unmarshal list json: %v", err)
		}
		if len(rows) != len(want) {
			t.Fatalf("list %v count=%d, want %d (%+v)", extraArgs, len(rows), len(want), rows)
		}
		for i, w := range want {
			if rows[i].Title != w {
				t.Fatalf("list %v[%d] = %q, want %q", extraArgs, i, rows[i].Title, w)
			}
		}
	}

	assertListTitles(nil, []string{"Gamma"})
	assertListTitles([]string{"--archived"}, []string{"Alpha"})
	assertListTitles([]string{"--trashed"}, []string{"Beta"})
	assertListTitles([]string{"--all"}, []string{"Alpha", "Beta", "Gamma"})

	// Conflicting list status flags must be rejected.
	if err := cli.Execute(ctx, []string{"list", "--archived", "--trashed"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected error combining --archived and --trashed")
	}

	// 3. Archived Alpha remains readable via get, while Trashed Beta rejects get and purge rejects Archived Alpha!
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Alpha", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("expected get Alpha (Archived) to succeed: %v", err)
	}
	if err := cli.Execute(ctx, []string{"get", "Beta", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed on get Beta, got %v", err)
	}
	if err := cli.Execute(ctx, []string{"purge", "Alpha", "--force", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("expected ErrEntryNotTrashed purging Archived Alpha, got %v", err)
	}

	// 4. Interactive purge confirmation: answering "n" aborts without deleting Beta; answering "y" purges Beta!
	err := cli.Execute(ctx, []string{"purge", "Beta"}, h.deps("n\n", &out, &errOut, &queuedPrompter{answers: []string{"master-pass"}}, nil))
	if !errors.Is(err, app.ErrPurgeAborted) {
		t.Fatalf("expected ErrPurgeAborted on 'n' confirmation, got %v", err)
	}
	assertListTitles([]string{"--trashed"}, []string{"Beta"})

	out.Reset()
	err = cli.Execute(ctx, []string{"purge", "Beta"}, h.deps("yes\n", &out, &errOut, &queuedPrompter{answers: []string{"master-pass"}}, nil))
	if err != nil {
		t.Fatalf("expected purge Beta to succeed on 'yes' confirmation: %v", err)
	}
	assertListTitles([]string{"--trashed"}, nil)

	// 5. Restore Archived Alpha -> Active, and test `nook purge --all --force` on Trashed Gamma.
	if err := cli.Execute(ctx, []string{"restore", "Alpha", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook restore Alpha failed: %v", err)
	}
	if err := cli.Execute(ctx, []string{"delete", "Gamma", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook delete Gamma failed: %v", err)
	}
	if err := cli.Execute(ctx, []string{"purge", "--all", "--force", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook purge --all --force failed: %v", err)
	}
	assertListTitles([]string{"--all"}, []string{"Alpha"})
}
