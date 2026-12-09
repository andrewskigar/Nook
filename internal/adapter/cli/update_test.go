package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/cli"
)

func TestUpdateAndGetHistoryCommands_PartialUpdatesPasswordRotationAndMaskedHistory(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// Seed an Entry with initial password "pw-initial".
	err := cli.Execute(ctx, []string{
		"add", "GitHub",
		"-u", "old@example.com",
		"--url", "https://github.com",
		"-t", "personal",
		"--notes", "old-notes",
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "pw-initial"},
	}, nil))
	if err != nil {
		t.Fatalf("seed add failed: %v", err)
	}

	// 1. Metadata-only update via --master-password-stdin leaves password untouched and History empty.
	out.Reset()
	err = cli.Execute(ctx, []string{
		"update", "github",
		"-u", "andrew@corp.com",
		"-t", "work",
		"-t", "git",
		"--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("metadata-only update failed: %v", err)
	}

	out.Reset()
	err = cli.Execute(ctx, []string{
		"get", "GitHub", "--history", "--json", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("get --history --json after metadata update failed: %v", err)
	}
	var afterMeta struct {
		Username string   `json:"username"`
		Tags     []string `json:"tags"`
		Password string   `json:"password"`
		History  []struct {
			Password  string `json:"password"`
			RotatedAt string `json:"rotated_at"`
		} `json:"history"`
	}
	if err := json.Unmarshal(out.Bytes(), &afterMeta); err != nil {
		t.Fatalf("unmarshal get json: %v", err)
	}
	if afterMeta.Username != "andrew@corp.com" || afterMeta.Password != "pw-initial" || len(afterMeta.History) != 0 {
		t.Fatalf("unexpected state after metadata update: %+v", afterMeta)
	}

	// 2. Rotate password via interactive --prompt-password ("pw-second"), then via --generate ("pw-third").
	out.Reset()
	err = cli.Execute(ctx, []string{
		"update", "GitHub", "--prompt-password", "--notes", "rotated-notes",
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "pw-second"},
	}, nil))
	if err != nil {
		t.Fatalf("update --prompt-password failed: %v", err)
	}

	out.Reset()
	err = cli.Execute(ctx, []string{
		"update", "GitHub", "--generate", "--length", "20", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("update --generate failed: %v", err)
	}

	// 3. Default `nook get GitHub --history` MUST mask both current and historical passwords!
	out.Reset()
	err = cli.Execute(ctx, []string{
		"get", "GitHub", "--history", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("get --history masked failed: %v", err)
	}
	maskedOut := out.String()
	if !strings.Contains(maskedOut, "Rotation History:") {
		t.Fatalf("expected Rotation History section, got:\n%s", maskedOut)
	}
	if strings.Contains(maskedOut, "pw-initial") || strings.Contains(maskedOut, "pw-second") {
		t.Fatalf("expected historical passwords masked by default, got:\n%s", maskedOut)
	}

	// 4. `nook get GitHub --history --reveal` reveals historical passwords in order (most recent first).
	out.Reset()
	err = cli.Execute(ctx, []string{
		"get", "GitHub", "--history", "--reveal", "--password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("get --history --reveal failed: %v", err)
	}
	revealedOut := out.String()
	idxSecond := strings.Index(revealedOut, "pw-second")
	idxInitial := strings.Index(revealedOut, "pw-initial")
	if idxSecond < 0 || idxInitial < 0 || idxSecond > idxInitial {
		t.Fatalf("expected revealed history showing pw-second before pw-initial, got:\n%s", revealedOut)
	}

	// 5. Reject no-op update, forbidden --password flag, and incompatible flag combinations.
	if err := cli.Execute(ctx, []string{"update", "GitHub"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected error when no update flags are provided")
	}
	if err := cli.Execute(ctx, []string{"update", "GitHub", "--password", "leaked"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected nook update to reject --password flag")
	}
	if err := cli.Execute(ctx, []string{"get", "GitHub", "--history", "--clip"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected error combining --history and --clip")
	}
}
