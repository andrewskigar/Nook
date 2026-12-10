package cli_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
)

const exportMaster = "master-pass"

// runCLI executes the CLI with the Master Password on stdin (plus any extra stdin lines) and returns stdout and stderr.
func runCLI(t *testing.T, h cliVaultHarness, stdinExtra string, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := cli.Execute(t.Context(), append(args, "--master-password-stdin"), h.deps(exportMaster+"\n"+stdinExtra, &out, &errOut, nil, nil))
	return out.String(), errOut.String(), err
}

func mustRunCLI(t *testing.T, h cliVaultHarness, stdinExtra string, args ...string) (string, string) {
	t.Helper()
	stdout, stderr, err := runCLI(t, h, stdinExtra, args...)
	if err != nil {
		t.Fatalf("nook %v failed: %v", args, err)
	}
	return stdout, stderr
}

func storedField(t *testing.T, h cliVaultHarness, selector, field string) string {
	t.Helper()
	stdout, _ := mustRunCLI(t, h, "", "get", selector, "--field", field, "--no-newline")
	return stdout
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func assertNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to not exist, got err=%v", path, err)
	}
}

func assertNoKeyMaterial(t *testing.T, privatePEM string, streams ...string) {
	t.Helper()
	body := strings.Split(strings.TrimSpace(privatePEM), "\n")
	for _, s := range streams {
		if strings.Contains(s, "PRIVATE KEY") {
			t.Fatalf("output leaked private key armor: %q", s)
		}
		for _, line := range body[1 : len(body)-1] {
			if strings.Contains(s, strings.TrimSpace(line)) {
				t.Fatalf("output leaked private key body line %q", line)
			}
		}
	}
}

func TestSSHExportCLI_WritesOpenSSHIdentityFilesExactlyAsStored(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "", "add", "Prod Bastion", "--kind", "ssh-key", "--generate", "--comment", "ops@bastion")
	beforeJSON, _ := mustRunCLI(t, h, "", "get", "Prod Bastion", "--json")

	storedPEM := storedField(t, h, "Prod Bastion", "private-key")
	storedPub := storedField(t, h, "Prod Bastion", "public-key")
	storedFP := storedField(t, h, "Prod Bastion", "fingerprint")

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_prod")
	stdout, stderr := mustRunCLI(t, h, "", "ssh", "export", "Prod Bastion", keyPath)

	gotPEM := readFile(t, keyPath)
	if gotPEM != storedPEM+"\n" {
		t.Fatalf("private key file is not stored PEM plus LF:\n got %q\nwant %q", gotPEM, storedPEM+"\n")
	}
	if strings.Contains(gotPEM, "\r") {
		t.Fatal("private key file contains CR line endings")
	}
	if gotPub := readFile(t, keyPath+".pub"); gotPub != storedPub+"\n" {
		t.Fatalf("public key file = %q, want %q", gotPub, storedPub+"\n")
	}
	if !strings.HasSuffix(storedPub, " ops@bastion") {
		t.Fatalf("expected stored public key to carry its comment, got %q", storedPub)
	}

	signer, err := ssh.ParsePrivateKey([]byte(gotPEM))
	if err != nil {
		t.Fatalf("exported private key does not parse: %v", err)
	}
	if fp := ssh.FingerprintSHA256(signer.PublicKey()); fp != storedFP {
		t.Fatalf("exported key fingerprint = %s, want %s", fp, storedFP)
	}

	if stdout != "" {
		t.Fatalf("expected nothing on stdout, got %q", stdout)
	}
	for _, want := range []string{`"Prod Bastion"`, keyPath, keyPath + ".pub"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("confirmation %q does not mention %q", stderr, want)
		}
	}
	assertNoKeyMaterial(t, storedPEM, stdout, stderr)

	afterJSON, _ := mustRunCLI(t, h, "", "get", "Prod Bastion", "--json")
	if afterJSON != beforeJSON {
		t.Fatalf("export modified the Entry:\nbefore %s\nafter  %s", beforeJSON, afterJSON)
	}
}

func TestSSHExportCLI_NoPublicWritesOnlyPrivateKey(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "", "add", "Deploy", "--kind", "ssh-key", "--generate")

	keyPath := filepath.Join(t.TempDir(), "id_deploy")
	_, stderr := mustRunCLI(t, h, "", "ssh", "export", "Deploy", keyPath, "--no-public")

	if readFile(t, keyPath) != storedField(t, h, "Deploy", "private-key")+"\n" {
		t.Fatal("private key file content mismatch")
	}
	assertNotExist(t, keyPath+".pub")
	if strings.Contains(stderr, ".pub") {
		t.Fatalf("confirmation mentions a public key that was not written: %q", stderr)
	}
}

func TestSSHExportCLI_RefusesWhenEitherTargetExistsWithoutTouchingFiles(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "", "add", "Deploy", "--kind", "ssh-key", "--generate")

	t.Run("private key exists", func(t *testing.T) {
		keyPath := filepath.Join(t.TempDir(), "id_ed25519")
		if err := os.WriteFile(keyPath, []byte("existing identity"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := runCLI(t, h, "", "ssh", "export", "Deploy", keyPath)
		if !errors.Is(err, app.ErrIdentityFileExists) {
			t.Fatalf("expected ErrIdentityFileExists, got %v", err)
		}
		if readFile(t, keyPath) != "existing identity" {
			t.Fatal("existing private key file was modified")
		}
		assertNotExist(t, keyPath+".pub")
	})

	t.Run("public key exists", func(t *testing.T) {
		keyPath := filepath.Join(t.TempDir(), "id_ed25519")
		if err := os.WriteFile(keyPath+".pub", []byte("existing public"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := runCLI(t, h, "", "ssh", "export", "Deploy", keyPath)
		if !errors.Is(err, app.ErrIdentityFileExists) {
			t.Fatalf("expected ErrIdentityFileExists, got %v", err)
		}
		assertNotExist(t, keyPath)
		if readFile(t, keyPath+".pub") != "existing public" {
			t.Fatal("existing public key file was modified")
		}
	})

	t.Run("existing public key is ignored with --no-public", func(t *testing.T) {
		keyPath := filepath.Join(t.TempDir(), "id_ed25519")
		if err := os.WriteFile(keyPath+".pub", []byte("existing public"), 0o644); err != nil {
			t.Fatal(err)
		}
		mustRunCLI(t, h, "", "ssh", "export", "Deploy", keyPath, "--no-public")
		if readFile(t, keyPath+".pub") != "existing public" {
			t.Fatal("existing public key file was modified")
		}
	})
}

func TestSSHExportCLI_PassphraseProtectedKeyStaysEncrypted(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "key-pass-1\n", "add", "Encrypted", "--kind", "ssh-key", "--generate", "--passphrase-stdin")

	keyPath := filepath.Join(t.TempDir(), "id_enc")
	mustRunCLI(t, h, "", "ssh", "export", "Encrypted", keyPath)
	gotPEM := readFile(t, keyPath)

	var missing *ssh.PassphraseMissingError
	if _, err := ssh.ParsePrivateKey([]byte(gotPEM)); !errors.As(err, &missing) {
		t.Fatalf("expected exported key to still be passphrase-encrypted, got %v", err)
	}
	passphrase := storedField(t, h, "Encrypted", "passphrase")
	signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(gotPEM), []byte(passphrase))
	if err != nil {
		t.Fatalf("exported key does not decrypt with stored passphrase: %v", err)
	}
	if fp := ssh.FingerprintSHA256(signer.PublicKey()); fp != storedField(t, h, "Encrypted", "fingerprint") {
		t.Fatalf("decrypted key fingerprint mismatch: %s", fp)
	}
}

func TestSSHExportCLI_ImportedCRLFRSAKeyExportsWithLFEndings(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(rsaKey, "")
	if err != nil {
		t.Fatal(err)
	}
	lfPEM := string(pem.EncodeToMemory(block))
	importFile := filepath.Join(t.TempDir(), "id_rsa_crlf")
	if err := os.WriteFile(importFile, []byte(strings.ReplaceAll(lfPEM, "\n", "\r\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunCLI(t, h, "", "add", "Legacy RSA", "--kind", "ssh-key", "--from-file", importFile)
	if !strings.Contains(storedField(t, h, "Legacy RSA", "private-key"), "\r\n") {
		t.Fatal("precondition: expected the imported PEM to be stored with CRLF line endings")
	}

	keyPath := filepath.Join(t.TempDir(), "id_legacy")
	mustRunCLI(t, h, "", "ssh", "export", "Legacy RSA", keyPath)

	gotPEM := readFile(t, keyPath)
	if gotPEM != lfPEM {
		t.Fatalf("expected LF-normalized PEM with one trailing newline:\n got %q\nwant %q", gotPEM, lfPEM)
	}
	signer, err := ssh.ParsePrivateKey([]byte(gotPEM))
	if err != nil {
		t.Fatalf("exported RSA key does not parse: %v", err)
	}
	if fp := ssh.FingerprintSHA256(signer.PublicKey()); fp != storedField(t, h, "Legacy RSA", "fingerprint") {
		t.Fatalf("exported RSA fingerprint mismatch: %s", fp)
	}
	if gotPub := readFile(t, keyPath+".pub"); !strings.HasPrefix(gotPub, "ssh-rsa ") || !strings.HasSuffix(gotPub, "\n") {
		t.Fatalf("unexpected RSA public key file %q", gotPub)
	}
}

func TestSSHExportCLI_LifecycleAndKindRules(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "", "add", "Retired", "--kind", "ssh-key", "--generate")
	mustRunCLI(t, h, "", "archive", "Retired")
	mustRunCLI(t, h, "", "add", "Binned", "--kind", "ssh-key", "--generate")
	mustRunCLI(t, h, "", "delete", "Binned")
	mustRunCLI(t, h, "", "add", "Login", "--kind", "login", "--generate")
	mustRunCLI(t, h, "note body\n", "add", "Note", "--kind", "secure-note", "--secret-stdin")
	mustRunCLI(t, h, "tok_123\n", "add", "Token", "--kind", "api-token", "--secret-stdin")

	dir := t.TempDir()

	t.Run("archived entry exports", func(t *testing.T) {
		keyPath := filepath.Join(dir, "id_retired")
		mustRunCLI(t, h, "", "ssh", "export", "Retired", keyPath)
		if readFile(t, keyPath) != storedField(t, h, "Retired", "private-key")+"\n" {
			t.Fatal("archived key export content mismatch")
		}
	})

	t.Run("trashed entry refused like get", func(t *testing.T) {
		_, _, getErr := runCLI(t, h, "", "get", "Binned")
		keyPath := filepath.Join(dir, "id_binned")
		_, _, err := runCLI(t, h, "", "ssh", "export", "Binned", keyPath)
		if !errors.Is(err, entry.ErrEntryTrashed) || !errors.Is(getErr, entry.ErrEntryTrashed) {
			t.Fatalf("expected ErrEntryTrashed from export and get, got export=%v get=%v", err, getErr)
		}
		assertNotExist(t, keyPath)
		assertNotExist(t, keyPath+".pub")
	})

	for _, title := range []string{"Login", "Note", "Token"} {
		t.Run(title+" refused with kind mismatch", func(t *testing.T) {
			keyPath := filepath.Join(dir, "id_"+strings.ToLower(title))
			_, _, err := runCLI(t, h, "", "ssh", "export", title, keyPath)
			if !errors.Is(err, entry.ErrKindMismatch) {
				t.Fatalf("expected ErrKindMismatch, got %v", err)
			}
			assertNotExist(t, keyPath)
			assertNotExist(t, keyPath+".pub")
		})
	}
}

func TestSSHExportCLI_MissingParentDirectoryIsAnErrorAndCreatesNothing(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "", "add", "Deploy", "--kind", "ssh-key", "--generate")

	parent := filepath.Join(t.TempDir(), "typo-dir")
	keyPath := filepath.Join(parent, "id_deploy")
	if _, _, err := runCLI(t, h, "", "ssh", "export", "Deploy", keyPath); err == nil {
		t.Fatal("expected an error for a missing parent directory")
	}
	assertNotExist(t, parent)
}

func writeImportPEM(t *testing.T, key any) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "import.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSSHExportCLI_DefaultPathFollowsKeyTypeUnderInjectedHome(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	h.home = t.TempDir()
	sshDir := filepath.Join(h.home, ".ssh")

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mustRunCLI(t, h, "", "add", "Ed", "--kind", "ssh-key", "--generate")
	mustRunCLI(t, h, "", "add", "RSA", "--kind", "ssh-key", "--from-file", writeImportPEM(t, rsaKey))
	mustRunCLI(t, h, "", "add", "ECDSA", "--kind", "ssh-key", "--from-file", writeImportPEM(t, ecdsaKey))

	// First default export creates the missing ~/.ssh and writes id_ed25519 + .pub.
	_, stderr := mustRunCLI(t, h, "", "ssh", "export", "Ed")
	edPath := filepath.Join(sshDir, "id_ed25519")
	if info, err := os.Stat(sshDir); err != nil || !info.IsDir() {
		t.Fatalf("expected %s to be created as a directory (err=%v)", sshDir, err)
	}
	if readFile(t, edPath) != storedField(t, h, "Ed", "private-key")+"\n" {
		t.Fatal("default Ed25519 private key content mismatch")
	}
	if readFile(t, edPath+".pub") != storedField(t, h, "Ed", "public-key")+"\n" {
		t.Fatal("default Ed25519 public key content mismatch")
	}
	for _, want := range []string{"Created directory " + sshDir, edPath, edPath + ".pub"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("confirmation %q does not mention %q", stderr, want)
		}
	}

	// Imported RSA and ECDSA keys get id_rsa and id_ecdsa inside the now-existing ~/.ssh.
	_, stderr = mustRunCLI(t, h, "", "ssh", "export", "RSA")
	if strings.Contains(stderr, "Created directory") {
		t.Fatalf("existing ~/.ssh reported as created: %q", stderr)
	}
	if readFile(t, filepath.Join(sshDir, "id_rsa")) != storedField(t, h, "RSA", "private-key")+"\n" {
		t.Fatal("default RSA private key content mismatch")
	}
	if !strings.HasPrefix(readFile(t, filepath.Join(sshDir, "id_rsa.pub")), "ssh-rsa ") {
		t.Fatal("default RSA public key file mismatch")
	}

	mustRunCLI(t, h, "", "ssh", "export", "ECDSA", "--no-public")
	if readFile(t, filepath.Join(sshDir, "id_ecdsa")) != storedField(t, h, "ECDSA", "private-key")+"\n" {
		t.Fatal("default ECDSA private key content mismatch")
	}
	assertNotExist(t, filepath.Join(sshDir, "id_ecdsa.pub"))

	// An existing default identity is refused exactly like an explicit path, leaving both files untouched.
	mustRunCLI(t, h, "", "add", "Ed Two", "--kind", "ssh-key", "--generate")
	beforePriv, beforePub := readFile(t, edPath), readFile(t, edPath+".pub")
	if _, _, err := runCLI(t, h, "", "ssh", "export", "Ed Two"); !errors.Is(err, app.ErrIdentityFileExists) {
		t.Fatalf("expected ErrIdentityFileExists for an existing default identity, got %v", err)
	}
	if readFile(t, edPath) != beforePriv || readFile(t, edPath+".pub") != beforePub {
		t.Fatal("existing default identity files were modified")
	}
}

func TestSSHExportCLI_DefaultPathFailures(t *testing.T) {
	t.Run("unknown home directory", func(t *testing.T) {
		h := newCLIVaultHarness(t, exportMaster)
		mustRunCLI(t, h, "", "add", "Ed", "--kind", "ssh-key", "--generate")
		_, _, err := runCLI(t, h, "", "ssh", "export", "Ed")
		if err == nil || !strings.Contains(err.Error(), "home directory") {
			t.Fatalf("expected a home directory error, got %v", err)
		}
	})

	t.Run("~/.ssh is a file", func(t *testing.T) {
		h := newCLIVaultHarness(t, exportMaster)
		h.home = t.TempDir()
		mustRunCLI(t, h, "", "add", "Ed", "--kind", "ssh-key", "--generate")
		sshPath := filepath.Join(h.home, ".ssh")
		if err := os.WriteFile(sshPath, []byte("not a dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCLI(t, h, "", "ssh", "export", "Ed"); err == nil {
			t.Fatal("expected an error when ~/.ssh is a regular file")
		}
		if readFile(t, sshPath) != "not a dir" {
			t.Fatal("~/.ssh file was modified")
		}
	})

	t.Run("explicit path never creates directories even with a home", func(t *testing.T) {
		h := newCLIVaultHarness(t, exportMaster)
		h.home = t.TempDir()
		mustRunCLI(t, h, "", "add", "Ed", "--kind", "ssh-key", "--generate")
		keyPath := filepath.Join(h.home, ".ssh", "id_custom")
		if _, _, err := runCLI(t, h, "", "ssh", "export", "Ed", keyPath); err == nil {
			t.Fatal("expected an error for an explicit path whose parent is missing")
		}
		assertNotExist(t, filepath.Join(h.home, ".ssh"))
	})
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".nook-tmp-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestSSHExportCLI_ForceOverwrite(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "", "add", "Deploy", "--kind", "ssh-key", "--generate")
	wantPriv := storedField(t, h, "Deploy", "private-key") + "\n"
	wantPub := storedField(t, h, "Deploy", "public-key") + "\n"

	t.Run("refusal without --force points at --force", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "id_deploy")
		if err := os.WriteFile(keyPath, []byte("old private"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := runCLI(t, h, "", "ssh", "export", "Deploy", keyPath)
		if !errors.Is(err, app.ErrIdentityFileExists) || !strings.Contains(err.Error(), "--force") {
			t.Fatalf("expected ErrIdentityFileExists mentioning --force, got %v", err)
		}
		if readFile(t, keyPath) != "old private" {
			t.Fatal("existing private key was modified without --force")
		}
	})

	t.Run("--force replaces both existing files", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "id_deploy")
		if err := os.WriteFile(keyPath, []byte("old private"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath+".pub", []byte("old public"), 0o644); err != nil {
			t.Fatal(err)
		}
		mustRunCLI(t, h, "", "ssh", "export", "Deploy", keyPath, "--force")
		if readFile(t, keyPath) != wantPriv || readFile(t, keyPath+".pub") != wantPub {
			t.Fatal("--force did not write the exported contents")
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("--force onto missing targets behaves like a normal export", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "id_deploy")
		mustRunCLI(t, h, "", "ssh", "export", "Deploy", keyPath, "-f")
		if readFile(t, keyPath) != wantPriv || readFile(t, keyPath+".pub") != wantPub {
			t.Fatal("--force onto missing targets wrote unexpected contents")
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("--force with default path and --no-public", func(t *testing.T) {
		hh := h
		hh.home = t.TempDir()
		sshDir := filepath.Join(hh.home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		keyPath := filepath.Join(sshDir, "id_ed25519")
		if err := os.WriteFile(keyPath, []byte("old private"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath+".pub", []byte("old public"), 0o644); err != nil {
			t.Fatal(err)
		}
		mustRunCLI(t, hh, "", "ssh", "export", "Deploy", "--force", "--no-public")
		if readFile(t, keyPath) != wantPriv {
			t.Fatal("default-path --force did not replace the private key")
		}
		if readFile(t, keyPath+".pub") != "old public" {
			t.Fatal("--no-public must leave the existing public key untouched")
		}
		assertNoTempFiles(t, sshDir)
	})

	t.Run("failure before rename leaves originals intact", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "id_deploy")
		if err := os.WriteFile(keyPath, []byte("old private"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A directory where the public key should go cannot be replaced, so staging fails before any rename.
		if err := os.Mkdir(keyPath+".pub", 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCLI(t, h, "", "ssh", "export", "Deploy", keyPath, "--force"); err == nil {
			t.Fatal("expected --force to fail when the public key path is a directory")
		}
		if readFile(t, keyPath) != "old private" {
			t.Fatal("original private key was modified by a failed --force export")
		}
		assertNoTempFiles(t, dir)
	})
}
