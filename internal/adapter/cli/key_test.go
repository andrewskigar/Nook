package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func TestKeyCommands_ListChangePasswordRemoveAndLockoutGuard(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "old-master")
	var out, errOut bytes.Buffer

	// Seed an Entry under "old-master".
	if err := cli.Execute(ctx, []string{
		"add", "GitHub", "-u", "andrew", "--password-stdin",
	}, h.deps("entry-secret-1\n", &out, &errOut, &queuedPrompter{answers: []string{"old-master"}}, nil)); err != nil {
		t.Fatalf("seed Entry failed: %v", err)
	}

	// 1. nook key list (table and --json) shows summary without salts or wrapped_key.
	out.Reset()
	if err := cli.Execute(ctx, []string{"key", "list", "--password-stdin"}, h.deps("old-master\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook key list failed: %v", err)
	}
	for _, col := range []string{"ID", "KIND", "LABEL", "CREATED", "master-password", "Master Password"} {
		if !strings.Contains(out.String(), col) {
			t.Fatalf("expected %q in key list table:\n%s", col, out.String())
		}
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"key", "list", "--json", "--password-stdin"}, h.deps("old-master\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook key list --json failed: %v", err)
	}
	if strings.Contains(out.String(), "salt") || strings.Contains(out.String(), "wrapped_key") {
		t.Fatalf("nook key list --json leaked internal crypto fields:\n%s", out.String())
	}
	var listedSlots []struct {
		ID      string `json:"id"`
		ShortID string `json:"short_id"`
		Kind    string `json:"kind"`
		Label   string `json:"label"`
	}
	if err := json.Unmarshal(out.Bytes(), &listedSlots); err != nil || len(listedSlots) != 1 {
		t.Fatalf("unexpected key list json: %q err=%v", out.String(), err)
	}

	// 2. Attempting to remove the sole Key Slot fails with ErrLastKeySlot.
	err := cli.Execute(ctx, []string{
		"key", "remove", listedSlots[0].ShortID, "--force", "--password-stdin",
	}, h.deps("old-master\n", &out, &errOut, nil, nil))
	if !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("expected ErrLastKeySlot removing sole Key Slot, got %v", err)
	}

	// 3. Mismatched confirmation on interactive change-password fails with ErrPasswordMismatch.
	err = cli.Execute(ctx, []string{"key", "change-password"}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"old-master", "new-master-1", "new-master-2"},
	}, nil))
	if !errors.Is(err, vault.ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch, got %v", err)
	}

	// 4. Interactive change-password rotates Master Password; old password fails and new password unlocks existing Entry!
	out.Reset()
	errOut.Reset()
	err = cli.Execute(ctx, []string{"key", "change-password"}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"old-master", "new-master", "new-master"},
	}, nil))
	if err != nil {
		t.Fatalf("nook key change-password failed: %v", err)
	}
	if !strings.Contains(errOut.String(), "shorter than 12 characters") {
		t.Fatalf("expected short-password warning on stderr for 10-char password, got %q", errOut.String())
	}

	if err := cli.Execute(ctx, []string{"list", "--password-stdin"}, h.deps("old-master\n", &out, &errOut, nil, nil)); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected old Master Password rejected after change-password, got %v", err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "GitHub", "--field", "password", "--password-stdin"}, h.deps("new-master\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook get with new Master Password failed: %v", err)
	}
	if out.String() != "entry-secret-1\n" {
		t.Fatalf("expected 'entry-secret-1\\n', got %q", out.String())
	}

	// 5. Seed a second slot, decline interactive removal ('n'), then confirm removal ('y').
	header, curSlots, _ := h.store.ReadVaultMetadata(ctx, h.vaultPath)
	vk, _ := h.env.UnwrapMasterPasswordSlot(header, curSlots[0], vaulttest.MasterPassword("new-master"))
	secondSlot, _ := h.env.WrapMasterPasswordSlot(header, vk, vaulttest.MasterPassword("backup-pw"), "Backup Key", time.Now().UTC())
	vk.Zero()
	if err := h.store.AddKeySlot(ctx, h.vaultPath, secondSlot); err != nil {
		t.Fatalf("seed second slot: %v", err)
	}

	err = cli.Execute(ctx, []string{"key", "remove", "Backup Key"}, h.deps("n\n", &out, &errOut, &queuedPrompter{
		answers: []string{"new-master"},
	}, nil))
	if !errors.Is(err, app.ErrKeySlotRemovalAborted) {
		t.Fatalf("expected ErrKeySlotRemovalAborted on 'n', got %v", err)
	}

	out.Reset()
	err = cli.Execute(ctx, []string{"key", "remove", secondSlot.Summary().ShortID()}, h.deps("y\n", &out, &errOut, &queuedPrompter{
		answers: []string{"new-master"},
	}, nil))
	if err != nil {
		t.Fatalf("nook key remove confirmed failed: %v", err)
	}

	// Forbidden secret flags must not exist on key change-password.
	if err := cli.Execute(ctx, []string{"key", "change-password", "--password", "leaked"}, h.deps("", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected nook key change-password to reject --password flag")
	}

	// Interactive change-password: mismatched confirmation fails cleanly.
	err = cli.Execute(ctx, []string{"key", "change-password"}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"new-master", "brand-new-pass", "mismatch-pass"},
	}, nil))
	if !errors.Is(err, vault.ErrPasswordMismatch) {
		t.Fatalf("expected ErrPasswordMismatch on interactive mismatch, got %v", err)
	}

	// Interactive change-password with a short new password succeeds and prints the short-password warning on stderr.
	out.Reset()
	errOut.Reset()
	err = cli.Execute(ctx, []string{"key", "change-password"}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"new-master", "short123", "short123"},
	}, nil))
	if err != nil {
		t.Fatalf("interactive change-password failed: %v", err)
	}
	if !strings.Contains(errOut.String(), "shorter than") {
		t.Fatalf("expected short Master Password warning on stderr, got %q", errOut.String())
	}
}
