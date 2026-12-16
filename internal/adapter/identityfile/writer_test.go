package identityfile_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/identityfile"
	"github.com/andrewskigar/nook/internal/app"
)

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

func TestWriter_WriteKeypairNormalizesLineEndingsAndRefusesExistingTargets(t *testing.T) {
	w := identityfile.NewWriter()
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "id_ed25519")
	publicPath := privatePath + ".pub"

	createdDir, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: privatePath,
		PrivateKey:  []byte("-----BEGIN OPENSSH PRIVATE KEY-----\r\nabc\r\n-----END OPENSSH PRIVATE KEY-----\r\n\r\n"),
		PublicPath:  publicPath,
		PublicKey:   []byte("ssh-ed25519 AAAA test@host\r\n"),
	})
	if err != nil {
		t.Fatalf("WriteKeypair: %v", err)
	}
	if createdDir != "" {
		t.Fatalf("expected empty createdDir when EnsureDir is empty, got %q", createdDir)
	}

	wantPrivate := "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
	wantPublic := "ssh-ed25519 AAAA test@host\n"
	for path, want := range map[string]string{privatePath: wantPrivate, publicPath: wantPublic} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("%s = %q, want %q", filepath.Base(path), got, want)
		}
	}

	// Re-exporting without Force fails with ErrIdentityFileExists and leaves both files untouched.
	_, err = w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: privatePath,
		PrivateKey:  []byte("other-private"),
		PublicPath:  publicPath,
		PublicKey:   []byte("other-public"),
	})
	if !errors.Is(err, app.ErrIdentityFileExists) {
		t.Fatalf("expected ErrIdentityFileExists, got %v", err)
	}
	if got, _ := os.ReadFile(privatePath); string(got) != wantPrivate {
		t.Fatalf("existing private key was modified: %q", got)
	}
	if got, _ := os.ReadFile(publicPath); string(got) != wantPublic {
		t.Fatalf("existing public key was modified: %q", got)
	}
}

func TestWriter_WriteKeypairRefusesExistingPublicKeyBeforeWritingPrivateKey(t *testing.T) {
	w := identityfile.NewWriter()
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "id_ed25519")
	publicPath := privatePath + ".pub"
	if err := os.WriteFile(publicPath, []byte("preexisting-pub\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: privatePath,
		PrivateKey:  []byte("new-private"),
		PublicPath:  publicPath,
		PublicKey:   []byte("new-public"),
	})
	if !errors.Is(err, app.ErrIdentityFileExists) {
		t.Fatalf("expected ErrIdentityFileExists, got %v", err)
	}
	if _, statErr := os.Lstat(privatePath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("private key should not have been created when public key already exists (err=%v)", statErr)
	}
}

func TestWriter_WriteKeypairMissingParentDirectoryIsNotCreated(t *testing.T) {
	w := identityfile.NewWriter()
	parent := filepath.Join(t.TempDir(), "missing")
	_, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: filepath.Join(parent, "id_ed25519"),
		PrivateKey:  []byte("key"),
	})
	if err == nil {
		t.Fatal("expected an error writing into a missing directory")
	}
	if _, statErr := os.Lstat(parent); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("missing parent directory was created (err=%v)", statErr)
	}
}

func TestWriter_WriteKeypairEnsureDirLifecycleAndGuards(t *testing.T) {
	w := identityfile.NewWriter()
	base := t.TempDir()
	sshDir := filepath.Join(base, ".ssh")

	created, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: filepath.Join(sshDir, "id_ed25519"),
		PrivateKey:  []byte("key-1"),
		EnsureDir:   sshDir,
	})
	if err != nil || created != sshDir {
		t.Fatalf("first WriteKeypair createdDir = %q, err = %v; want %q, nil", created, err, sshDir)
	}

	// Second export into the same existing directory reports createdDir == "".
	created, err = w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: filepath.Join(sshDir, "id_rsa"),
		PrivateKey:  []byte("key-2"),
		EnsureDir:   sshDir,
	})
	if err != nil || created != "" {
		t.Fatalf("second WriteKeypair createdDir = %q, err = %v; want empty, nil", created, err)
	}

	// Regular file occupying EnsureDir fails cleanly.
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: filepath.Join(file, "id_ed25519"),
		PrivateKey:  []byte("key"),
		EnsureDir:   file,
	}); err == nil {
		t.Fatal("expected an error when a regular file occupies EnsureDir")
	}

	// EnsureDir never creates a missing parent directory.
	missingParent := filepath.Join(base, "missing")
	if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: filepath.Join(missingParent, ".ssh", "id_ed25519"),
		PrivateKey:  []byte("key"),
		EnsureDir:   filepath.Join(missingParent, ".ssh"),
	}); err == nil {
		t.Fatal("expected an error when EnsureDir's parent directory is missing")
	}
	if _, statErr := os.Lstat(missingParent); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("missing parent directory was created (err=%v)", statErr)
	}
}

func TestWriter_WriteKeypairForceAtomicallyReplacesAndRefusesDirectories(t *testing.T) {
	w := identityfile.NewWriter()

	t.Run("replaces existing private and public files cleanly", func(t *testing.T) {
		dir := t.TempDir()
		privatePath := filepath.Join(dir, "id_ed25519")
		publicPath := privatePath + ".pub"
		if err := os.WriteFile(privatePath, []byte("old-priv\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(publicPath, []byte("old-pub\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
			PrivatePath: privatePath,
			PrivateKey:  []byte("new-priv"),
			PublicPath:  publicPath,
			PublicKey:   []byte("new-pub"),
			Force:       true,
		}); err != nil {
			t.Fatalf("Force WriteKeypair: %v", err)
		}
		if got, _ := os.ReadFile(privatePath); string(got) != "new-priv\n" {
			t.Fatalf("private = %q, want %q", got, "new-priv\n")
		}
		if got, _ := os.ReadFile(publicPath); string(got) != "new-pub\n" {
			t.Fatalf("public = %q, want %q", got, "new-pub\n")
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("force creates missing targets cleanly", func(t *testing.T) {
		dir := t.TempDir()
		privatePath := filepath.Join(dir, "id_ed25519")
		publicPath := privatePath + ".pub"

		if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
			PrivatePath: privatePath,
			PrivateKey:  []byte("fresh-priv"),
			PublicPath:  publicPath,
			PublicKey:   []byte("fresh-pub"),
			Force:       true,
		}); err != nil {
			t.Fatalf("Force WriteKeypair onto missing targets: %v", err)
		}
		if got, _ := os.ReadFile(privatePath); string(got) != "fresh-priv\n" {
			t.Fatalf("private = %q, want %q", got, "fresh-priv\n")
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("refuses directory target without leaving staged files or modifying originals", func(t *testing.T) {
		dir := t.TempDir()
		privatePath := filepath.Join(dir, "id_ed25519")
		publicPath := privatePath + ".pub"
		if err := os.WriteFile(privatePath, []byte("old-priv\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(publicPath, 0o700); err != nil {
			t.Fatal(err)
		}

		// Without Force: directory counts as existing.
		if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
			PrivatePath: privatePath,
			PrivateKey:  []byte("new-priv"),
			PublicPath:  publicPath,
			PublicKey:   []byte("new-pub"),
		}); !errors.Is(err, app.ErrIdentityFileExists) {
			t.Fatalf("expected ErrIdentityFileExists on directory target, got %v", err)
		}

		// With Force: staging public over directory fails and discards staged private file, leaving old-priv intact.
		if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
			PrivatePath: privatePath,
			PrivateKey:  []byte("new-priv"),
			PublicPath:  publicPath,
			PublicKey:   []byte("new-pub"),
			Force:       true,
		}); err == nil {
			t.Fatal("expected Force WriteKeypair over a directory target to fail")
		}
		if got, _ := os.ReadFile(privatePath); string(got) != "old-priv\n" {
			t.Fatalf("original private key changed when public staging failed: %q", got)
		}
		assertNoTempFiles(t, dir)
	})
}
