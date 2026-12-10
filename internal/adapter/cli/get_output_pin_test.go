package cli_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/adapter/cli"
)

var updateGetGoldens = flag.Bool("update-get-goldens", false, "rewrite testdata/get/*.golden from the current `nook get` output")

// getPinVault seeds one Entry of every Secret kind with every optional field populated, at fixed clock times.
type getPinVault struct {
	h          cliVaultHarness
	clk        *cliManualClock
	privatePEM string
}

func newGetPinVault(t *testing.T) *getPinVault {
	t.Helper()
	v := &getPinVault{
		h:   newCLIVaultHarness(t, "master-pass"),
		clk: &cliManualClock{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)},
	}
	v.h.clock = v.clk

	// Login with notes, rotated once so it carries Rotation History.
	v.run(t, "master-pass\nlogin-pw-1\n", "add", "GitHub", "-u", "andrew@example.com", "--url", "https://github.com",
		"-t", "dev", "--notes", "recovery codes in safe", "--master-password-stdin", "--password-stdin")
	v.clk.now = v.clk.now.Add(time.Hour)
	v.run(t, "master-pass\nlogin-pw-2\n", "update", "GitHub", "--master-password-stdin", "--password-stdin")

	// Multi-line Secure Note.
	v.run(t, "master-pass\nline one\nline two\n", "add", "Backup Codes", "--kind", "secure-note",
		"--master-password-stdin", "--secret-stdin")

	// API Token with scopes, an expiry already in the past, notes, rotated once.
	v.run(t, "master-pass\ntok-1\n", "add", "Stripe", "--kind", "api-token", "-u", "billing-bot",
		"--scope", "charges:read", "--scope", "refunds:write", "--expires-at", "2026-12-10T13:30:00Z",
		"--notes", "rotate quarterly", "--master-password-stdin", "--secret-stdin")
	v.clk.now = v.clk.now.Add(time.Hour)
	v.run(t, "master-pass\ntok-2\n", "update", "Stripe", "--expires-at", "2026-12-10T13:30:00Z",
		"--master-password-stdin", "--secret-stdin")
	v.clk.now = v.clk.now.Add(2 * time.Hour) // past the expiry

	// SSH Key imported from a fixed Ed25519 seed, passphrase-protected, with notes.
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "pin@nook", []byte("pin-pass"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	v.privatePEM = string(pem.EncodeToMemory(block))
	keyFile := filepath.Join(t.TempDir(), "id_pin")
	if err := os.WriteFile(keyFile, []byte(v.privatePEM), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	v.run(t, "master-pass\npin-pass\n", "add", "Bastion", "--kind", "ssh-key", "--from-file", keyFile,
		"--notes", "jump host", "--master-password-stdin", "--passphrase-stdin")
	return v
}

func (v *getPinVault) run(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := cli.Execute(t.Context(), args, v.h.deps(stdin, &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("nook %s: %v (stderr %q)", strings.Join(args, " "), err, errOut.String())
	}
	return out.String()
}

// get runs `nook get` and reports stdout, stderr, the clipboard contents and the error text, with run-specific values normalised.
func (v *getPinVault) get(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	clip := &fakeClipboard{}
	full := append([]string{"get"}, append(args, "--master-password-stdin")...)
	err := cli.Execute(t.Context(), full, v.h.deps("master-pass\n", &out, &errOut, nil, clip))
	var b strings.Builder
	b.WriteString("$ nook " + strings.Join(args, " ") + "\n")
	b.WriteString("stdout: " + out.String() + "\n")
	b.WriteString("stderr: " + errOut.String() + "\n")
	b.WriteString("clipboard: " + clip.copied + "\n")
	if err != nil {
		b.WriteString("error: " + err.Error() + "\n")
	}
	return v.normalise(t, b.String(), args[0])
}

func (v *getPinVault) normalise(t *testing.T, s, title string) string {
	t.Helper()
	var meta struct {
		ID      string `json:"id"`
		ShortID string `json:"short_id"`
	}
	if err := json.Unmarshal([]byte(v.run(t, "master-pass\n", "get", title, "--json", "--master-password-stdin")), &meta); err != nil {
		t.Fatalf("decode %s id: %v", title, err)
	}
	pemJSON, _ := json.Marshal(strings.TrimSpace(v.privatePEM))
	return strings.NewReplacer(
		meta.ID, "{{ID}}",
		meta.ShortID, "{{SHORT_ID}}",
		strings.Trim(string(pemJSON), `"`), "{{PRIVATE_KEY}}",
		strings.TrimSpace(v.privatePEM), "{{PRIVATE_KEY}}",
	).Replace(s)
}

func checkGetGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "get", name+".golden")
	if *updateGetGoldens {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update-get-goldens to create it): %v", err)
	}
	if got != string(want) {
		t.Fatalf("`nook get` output drifted from %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

// TestGetCommand_PinsJSONFieldAndClipOutputPerKind pins machine-readable `nook get` output byte-for-byte for every Secret kind.
func TestGetCommand_PinsJSONFieldAndClipOutputPerKind(t *testing.T) {
	v := newGetPinVault(t)

	cases := map[string][][]string{
		"login": {
			{"GitHub", "--json"},
			{"GitHub", "--json", "--history"},
			{"GitHub", "--field", "password"},
			{"GitHub", "--field", "notes"},
			{"GitHub", "--field", "Password", "-n"},
			{"GitHub", "--field", "token"},
			{"GitHub", "--clip"},
			{"GitHub", "--clip", "--field", "notes"},
		},
		"secure_note": {
			{"Backup Codes", "--json"},
			{"Backup Codes", "--field", "content"},
			{"Backup Codes", "--field", "notes"},
			{"Backup Codes", "--clip"},
			{"Backup Codes", "--history"},
		},
		"api_token": {
			{"Stripe", "--json"},
			{"Stripe", "--json", "--history"},
			{"Stripe", "--field", "token"},
			{"Stripe", "--field", "scopes"},
			{"Stripe", "--field", "expires_at"},
			{"Stripe", "--field", "expires-at"},
			{"Stripe", "--field", "notes"},
			{"Stripe", "--clip"},
		},
		"ssh_key": {
			{"Bastion", "--json"},
			{"Bastion", "--field", "public_key"},
			{"Bastion", "--field", "public-key"},
			{"Bastion", "--field", "fingerprint"},
			{"Bastion", "--field", "private-key"},
			{"Bastion", "--field", "passphrase"},
			{"Bastion", "--field", "notes"},
			{"Bastion", "--clip"},
			{"Bastion", "--clip", "--field", "private_key"},
			{"Bastion", "--history"},
		},
	}
	for name, runs := range cases {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			for _, args := range runs {
				b.WriteString(v.get(t, args...))
				b.WriteString("\n")
			}
			checkGetGolden(t, name, b.String())
		})
	}
}
