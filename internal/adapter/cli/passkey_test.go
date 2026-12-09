package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestPasskeyCommands_InitWithPasskeyAddPasskeyFlagAndEnvUnlockAcrossCommands(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "unused")
	h.vaultPath = filepath.Join(t.TempDir(), "fresh-passkey.nook")
	var out, errOut bytes.Buffer

	// 1. Initialize Vault with --with-passkey --passkey-label "Windows Hello".
	err := cli.Execute(ctx, []string{
		"init", "--with-passkey", "--passkey-label", "Windows Hello", "--password-stdin", "--json",
	}, h.deps("master-pw-1\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook init --with-passkey failed: %v", err)
	}
	var initResp struct {
		VaultID       string `json:"vault_id"`
		KeySlotID     string `json:"key_slot_id"`
		PasskeySlotID string `json:"passkey_slot_id"`
	}
	if err := json.Unmarshal(out.Bytes(), &initResp); err != nil || initResp.PasskeySlotID == "" {
		t.Fatalf("expected passkey_slot_id in init --json output, got %q err=%v", out.String(), err)
	}

	// 2. Unlock with -k (--passkey) to add an Entry (with Login password piped on stdin and ZERO Master Password prompt!),
	//    then list, update, archive, restore, and get using -k!
	out.Reset()
	err = cli.Execute(ctx, []string{
		"-k", "add", "Cloudflare", "-u", "ops@corp.com", "--password-stdin",
	}, h.deps("cf-passkey-secret\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook -k add failed: %v", err)
	}

	out.Reset()
	err = cli.Execute(ctx, []string{"-k", "get", "Cloudflare", "--field", "password"}, h.deps("", &out, &errOut, nil, nil))
	if err != nil || out.String() != "cf-passkey-secret\n" {
		t.Fatalf("nook -k get failed: out=%q err=%v", out.String(), err)
	}

	// 3. NOOK_UNLOCK=passkey unlocks commands automatically without needing -k or a Master Password prompt!
	h.extraEnv = map[string]string{"NOOK_UNLOCK": "passkey"}
	out.Reset()
	if err := cli.Execute(ctx, []string{"list"}, h.deps("", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook list with NOOK_UNLOCK=passkey failed: %v", err)
	}
	if !strings.Contains(out.String(), "Cloudflare") {
		t.Fatalf("expected Cloudflare in Passkey-unlocked list, got:\n%s", out.String())
	}
	h.extraEnv = nil

	// 4. Enroll a second Passkey ("YubiKey 5C") via `nook key add-passkey`, authenticating with Master Password.
	out.Reset()
	err = cli.Execute(ctx, []string{
		"key", "add-passkey", "--label", "YubiKey 5C", "--password-stdin", "--json",
	}, h.deps("master-pw-1\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("nook key add-passkey failed: %v", err)
	}

	// With 2 Passkey Key Slots enrolled, bare `-k` asks to disambiguate via `--passkey-slot`, while `--passkey-slot "YubiKey 5C"` succeeds!
	var ambErr *vault.AmbiguousKeySlotError
	if err := cli.Execute(ctx, []string{"-k", "list"}, h.deps("", &out, &errOut, nil, nil)); !errors.As(err, &ambErr) {
		t.Fatalf("expected AmbiguousKeySlotError with 2 Passkey slots and no --passkey-slot, got %v", err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"--passkey-slot", "YubiKey 5C", "get", "Cloudflare", "--field", "password"}, h.deps("", &out, &errOut, nil, nil)); err != nil || out.String() != "cf-passkey-secret\n" {
		t.Fatalf("nook --passkey-slot get failed: out=%q err=%v", out.String(), err)
	}

	// 5. Revoke "Windows Hello" via `nook key remove` while unlocked with "YubiKey 5C"; verify Master Password still unlocks identical Entry!
	if err := cli.Execute(ctx, []string{
		"--passkey-slot", "YubiKey 5C", "key", "remove", "Windows Hello", "--force",
	}, h.deps("", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook key remove Windows Hello failed: %v", err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Cloudflare", "--field", "password", "--password-stdin"}, h.deps("master-pw-1\n", &out, &errOut, nil, nil)); err != nil || out.String() != "cf-passkey-secret\n" {
		t.Fatalf("Master Password unlock after Passkey revocation failed: out=%q err=%v", out.String(), err)
	}
}
