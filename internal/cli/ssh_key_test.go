package cli_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/cli"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSSHKeyCLI_GenerateImportPassphraseCouplingSafePublicClipboardAndUpdate(t *testing.T) {
	ctx := context.Background()
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer

	// 1. Reject forbidden flags (--private-key, --comment without --generate, password policy flags on ssh-key, --comment on login).
	for _, badArgs := range [][]string{
		{"add", "Key", "--kind", "ssh-key", "--private-key", "leaked"},
		{"add", "Key", "--kind", "ssh-key", "--comment", "no-gen"},
		{"add", "Key", "--kind", "ssh-key", "--generate", "--length", "32"},
		{"add", "Login", "--kind", "login", "--generate", "--comment", "bad"},
		{"add", "Login", "--kind", "login", "--prompt-passphrase"},
	} {
		if err := cli.Execute(ctx, badArgs, h.deps("", &out, &errOut, nil, nil)); err == nil {
			t.Fatalf("expected error for invalid ssh-key args %v", badArgs)
		}
	}

	// 2. Generate Ed25519 SSH Key #1 inline with optional --comment and --passphrase-stdin.
	out.Reset()
	err := cli.Execute(ctx, []string{
		"add", "Prod Bastion",
		"--kind", "ssh-key",
		"-u", "ubuntu",
		"--url", "ssh://bastion.prod.internal",
		"--generate",
		"--comment", "ops@bastion",
		"--master-password-stdin",
		"--passphrase-stdin",
		"--notes", "bastion jump key",
	}, h.deps("master-pass\nbastion-pem-pass-1\n", &out, &errOut, nil, nil))
	if err != nil {
		t.Fatalf("add ssh-key --generate failed: %v", err)
	}
	if !strings.Contains(out.String(), `Added SSH Key Entry "Prod Bastion"`) {
		t.Fatalf("unexpected add output: %q", out.String())
	}

	// 3. Default nook get displays PublicKey, Fingerprint, and Notes unmasked while masking PrivateKey and Passphrase!
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Prod Bastion", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get Prod Bastion masked failed: %v", err)
	}
	maskedSummary := out.String()
	if strings.Contains(maskedSummary, "OPENSSH PRIVATE KEY") || strings.Contains(maskedSummary, "bastion-pem-pass-1") {
		t.Fatalf("default get leaked private key or passphrase:\n%s", maskedSummary)
	}
	if !strings.Contains(maskedSummary, "ssh-ed25519 ") || !strings.Contains(maskedSummary, "ops@bastion") || !strings.Contains(maskedSummary, "SHA256:") || !strings.Contains(maskedSummary, "••••••••") {
		t.Fatalf("expected public key, fingerprint, and masked dots in summary:\n%s", maskedSummary)
	}

	// --reveal reveals both PrivateKey PEM and Passphrase; --history is rejected.
	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Prod Bastion", "--reveal", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get Prod Bastion --reveal failed: %v", err)
	}
	if !strings.Contains(out.String(), "BEGIN OPENSSH PRIVATE KEY") || !strings.Contains(out.String(), "bastion-pem-pass-1") {
		t.Fatalf("expected revealed PEM and passphrase, got:\n%s", out.String())
	}
	if err := cli.Execute(ctx, []string{"get", "Prod Bastion", "--history", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected --history rejected on ssh-key")
	}

	// 4. Safe clipboard default: standalone --clip copies PUBLIC KEY (never private key!), while --clip --field private-key / passphrase works explicitly!
	out.Reset()
	pubClip := &fakeClipboard{}
	if err := cli.Execute(ctx, []string{"get", "Prod Bastion", "--clip", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, pubClip)); err != nil {
		t.Fatalf("get --clip failed: %v", err)
	}
	if out.Len() != 0 || !strings.HasPrefix(pubClip.copied, "ssh-ed25519 ") || strings.Contains(pubClip.copied, "PRIVATE KEY") {
		t.Fatalf("expected --clip to copy public-key safely, got %q", pubClip.copied)
	}

	passClip := &fakeClipboard{}
	if err := cli.Execute(ctx, []string{"get", "Prod Bastion", "--clip", "--field", "passphrase", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, passClip)); err != nil {
		t.Fatalf("get --clip --field passphrase failed: %v", err)
	}
	if passClip.copied != "bastion-pem-pass-1" {
		t.Fatalf("expected passphrase on clipboard, got %q", passClip.copied)
	}

	privClip := &fakeClipboard{}
	if err := cli.Execute(ctx, []string{"get", "Prod Bastion", "--clip", "--field", "private-key", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, privClip)); err != nil {
		t.Fatalf("get --clip --field private-key failed: %v", err)
	}
	if !strings.Contains(privClip.copied, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("expected private key PEM on clipboard, got %q", privClip.copied)
	}

	// 5. Import existing encrypted ECDSA private key via --from-file, verifying strict PEM passphrase coupling!
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(ecdsaPriv, "", []byte("ecdsa-file-pass"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	encFile := filepath.Join(t.TempDir(), "id_ecdsa_enc")
	if err := os.WriteFile(encFile, pem.EncodeToMemory(encBlock), 0o600); err != nil {
		t.Fatalf("write encFile: %v", err)
	}

	// Missing passphrase in non-interactive mode fails with ErrSSHPassphraseRequired.
	if err := cli.Execute(ctx, []string{
		"add", "ECDSA Missing Pass",
		"--kind", "ssh-key",
		"--from-file", encFile,
		"--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil)); !errors.Is(err, secret.ErrSSHPassphraseRequired) {
		t.Fatalf("expected ErrSSHPassphraseRequired, got %v", err)
	}

	// Interactive import via --from-file prompts for SSH Key Passphrase and succeeds!
	out.Reset()
	if err := cli.Execute(ctx, []string{
		"add", "Imported ECDSA",
		"--kind", "ssh-key",
		"--from-file", encFile,
	}, h.deps("", &out, &errOut, &queuedPrompter{
		answers: []string{"master-pass", "ecdsa-file-pass"},
	}, nil)); err != nil {
		t.Fatalf("interactive encrypted ECDSA import failed: %v", err)
	}

	// Unencrypted PEM imported with --passphrase-stdin fails with ErrSSHPassphraseForbidden!
	unencBlock, err := ssh.MarshalPrivateKey(ecdsaPriv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey unencrypted: %v", err)
	}
	unencFile := filepath.Join(t.TempDir(), "id_ecdsa_unenc")
	if err := os.WriteFile(unencFile, pem.EncodeToMemory(unencBlock), 0o600); err != nil {
		t.Fatalf("write unencFile: %v", err)
	}
	if err := cli.Execute(ctx, []string{
		"add", "Bad Unencrypted With Pass",
		"--kind", "ssh-key",
		"--from-file", unencFile,
		"--master-password-stdin",
		"--passphrase-stdin",
	}, h.deps("master-pass\nforbidden-pass\n", &out, &errOut, nil, nil)); !errors.Is(err, secret.ErrSSHPassphraseForbidden) {
		t.Fatalf("expected ErrSSHPassphraseForbidden, got %v", err)
	}

	// 6. nook update: reject passphrase-only mutation without a private key; allow Notes update; allow replacing keypair via --from-file!
	if err := cli.Execute(ctx, []string{
		"update", "Prod Bastion",
		"--passphrase-stdin",
		"--master-password-stdin",
	}, h.deps("master-pass\norphan-pass\n", &out, &errOut, nil, nil)); err == nil {
		t.Fatal("expected error for passphrase-only update on ssh-key")
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{
		"update", "Prod Bastion",
		"--from-file", unencFile,
		"--notes", "migrated to unencrypted ECDSA",
		"--master-password-stdin",
	}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("update ssh-key --from-file failed: %v", err)
	}

	out.Reset()
	if err := cli.Execute(ctx, []string{"get", "Prod Bastion", "--json", "--password-stdin"}, h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("get Prod Bastion --json failed: %v", err)
	}
	var gotJSON struct {
		Kind        string `json:"kind"`
		PublicKey   string `json:"public_key"`
		Fingerprint string `json:"fingerprint"`
		PrivateKey  string `json:"private_key"`
		Passphrase  string `json:"passphrase"`
		Notes       string `json:"notes"`
	}
	if err := json.Unmarshal(out.Bytes(), &gotJSON); err != nil {
		t.Fatalf("unmarshal ssh-key json: %v", err)
	}
	if gotJSON.Kind != "ssh-key" || !strings.HasPrefix(gotJSON.PublicKey, "ecdsa-sha2-nistp256 ") || gotJSON.Passphrase != "" || gotJSON.Notes != "migrated to unencrypted ECDSA" {
		t.Fatalf("unexpected updated ssh-key JSON: %+v", gotJSON)
	}
}

func TestSSHKeyGenerate_RejectsAnEmptyRequestedPassphrase(t *testing.T) {
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer
	if err := cli.Execute(t.Context(), []string{"add", "Plain", "--kind", "ssh-key", "--generate", "--master-password-stdin"},
		h.deps("master-pass\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("generating without asking for a passphrase: %v", err)
	}
	for name, args := range map[string][]string{
		"add, stdin":     {"add", "Key", "--kind", "ssh-key", "--generate", "--passphrase-stdin"},
		"add, prompt":    {"add", "Key", "--kind", "ssh-key", "--generate", "--prompt-passphrase"},
		"update, prompt": {"update", "Plain", "--generate", "--prompt-passphrase"},
	} {
		t.Run(name, func(t *testing.T) {
			deps := h.deps("master-pass\n\n", &out, &errOut, &queuedPrompter{answers: []string{""}}, nil)
			err := cli.Execute(t.Context(), append(args, "--master-password-stdin"), deps)
			if err == nil || !strings.Contains(err.Error(), "passphrase cannot be empty") {
				t.Fatalf("err = %v, want the empty passphrase rejected", err)
			}
		})
	}
}
