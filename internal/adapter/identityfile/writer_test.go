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

func TestWriter_WritesExactContentAndReportsExistence(t *testing.T) {
	w := identityfile.NewWriter()
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "id_ed25519")
	publicPath := privatePath + ".pub"

	for _, p := range []string{privatePath, publicPath} {
		exists, err := w.Exists(p)
		if err != nil || exists {
			t.Fatalf("Exists(%s) before write = %v, %v; want false, nil", p, exists, err)
		}
	}

	privateContent := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")
	publicContent := []byte("ssh-ed25519 AAAA test@host\n")
	if err := w.WritePrivate(privatePath, privateContent); err != nil {
		t.Fatalf("WritePrivate: %v", err)
	}
	if err := w.WritePublic(publicPath, publicContent); err != nil {
		t.Fatalf("WritePublic: %v", err)
	}

	for p, want := range map[string][]byte{privatePath: privateContent, publicPath: publicContent} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s = %q, want %q", p, got, want)
		}
		exists, err := w.Exists(p)
		if err != nil || !exists {
			t.Fatalf("Exists(%s) after write = %v, %v; want true, nil", p, exists, err)
		}
	}
}

func TestWriter_ExclusiveCreateFailsWhenFileAppearsAfterCheck(t *testing.T) {
	w := identityfile.NewWriter()
	writes := map[string]func(string, []byte) error{
		"private": w.WritePrivate,
		"public":  w.WritePublic,
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "id_ed25519")
			exists, err := w.Exists(path)
			if err != nil || exists {
				t.Fatalf("pre-check = %v, %v; want false, nil", exists, err)
			}

			// A racing process creates the target between the existence check and the write.
			if err := os.WriteFile(path, []byte("racer"), 0o600); err != nil {
				t.Fatal(err)
			}

			err = write(path, []byte("exported"))
			if !errors.Is(err, fs.ErrExist) {
				t.Fatalf("expected fs.ErrExist, got %v", err)
			}
			got, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(got) != "racer" {
				t.Fatalf("racing file was overwritten: %q", got)
			}
		})
	}
}

func TestWriter_MissingParentDirectoryIsNotCreated(t *testing.T) {
	w := identityfile.NewWriter()
	parent := filepath.Join(t.TempDir(), "missing")
	if err := w.WritePrivate(filepath.Join(parent, "id_ed25519"), []byte("key\n")); err == nil {
		t.Fatal("expected an error writing into a missing directory")
	}
	if _, err := os.Lstat(parent); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing parent directory was created (err=%v)", err)
	}
}

func TestWriter_ExistsCountsDirectories(t *testing.T) {
	w := identityfile.NewWriter()
	dir := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exists, err := w.Exists(dir)
	if err != nil || !exists {
		t.Fatalf("Exists(dir) = %v, %v; want true, nil", exists, err)
	}
}

func TestWriter_CreatePrivateDirIsExclusiveAndNeverCreatesParents(t *testing.T) {
	w := identityfile.NewWriter()
	base := t.TempDir()

	dir := filepath.Join(base, ".ssh")
	if err := w.CreatePrivateDir(dir); err != nil {
		t.Fatalf("CreatePrivateDir: %v", err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("expected a directory at %s (err=%v)", dir, err)
	}
	if err := w.CreatePrivateDir(dir); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("expected fs.ErrExist for an existing directory, got %v", err)
	}

	missingParent := filepath.Join(base, "missing")
	if err := w.CreatePrivateDir(filepath.Join(missingParent, ".ssh")); err == nil {
		t.Fatal("expected an error when the parent directory is missing")
	}
	if _, err := os.Lstat(missingParent); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing parent directory was created (err=%v)", err)
	}
}

func TestWriter_EnsurePrivateDir(t *testing.T) {
	w := identityfile.NewWriter()
	base := t.TempDir()
	dir := filepath.Join(base, ".ssh")

	created, err := w.EnsurePrivateDir(dir)
	if err != nil || !created {
		t.Fatalf("first EnsurePrivateDir = %v, %v; want true, nil", created, err)
	}
	created, err = w.EnsurePrivateDir(dir)
	if err != nil || created {
		t.Fatalf("second EnsurePrivateDir = %v, %v; want false, nil", created, err)
	}

	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.EnsurePrivateDir(file); err == nil {
		t.Fatal("expected an error when a regular file occupies the directory path")
	}

	missingParent := filepath.Join(base, "missing")
	if _, err := w.EnsurePrivateDir(filepath.Join(missingParent, ".ssh")); err == nil {
		t.Fatal("expected an error when the parent directory is missing")
	}
	if _, err := os.Lstat(missingParent); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing parent directory was created (err=%v)", err)
	}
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

func TestWriter_StageAndCommitReplacesTargetsAtomically(t *testing.T) {
	w := identityfile.NewWriter()
	stagers := map[string]func(string, []byte) (app.StagedIdentityFile, error){
		"private": w.StagePrivate,
		"public":  w.StagePublic,
	}
	for name, stageFn := range stagers {
		t.Run(name+" over existing file", func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "id_ed25519")
			if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}

			staged, err := stageFn(target, []byte("new\n"))
			if err != nil {
				t.Fatalf("stage: %v", err)
			}
			if got, _ := os.ReadFile(target); string(got) != "old" {
				t.Fatalf("target changed before commit: %q", got)
			}
			if err := staged.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}
			if got, _ := os.ReadFile(target); string(got) != "new\n" {
				t.Fatalf("target after commit = %q, want %q", got, "new\n")
			}
			assertNoTempFiles(t, dir)
		})

		t.Run(name+" onto missing target", func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "id_ed25519")
			staged, err := stageFn(target, []byte("new\n"))
			if err != nil {
				t.Fatalf("stage: %v", err)
			}
			if err := staged.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}
			if got, _ := os.ReadFile(target); string(got) != "new\n" {
				t.Fatalf("target after commit = %q", got)
			}
			assertNoTempFiles(t, dir)
		})

		t.Run(name+" discard leaves target intact", func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "id_ed25519")
			if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			staged, err := stageFn(target, []byte("new\n"))
			if err != nil {
				t.Fatalf("stage: %v", err)
			}
			if err := staged.Discard(); err != nil {
				t.Fatalf("discard: %v", err)
			}
			if got, _ := os.ReadFile(target); string(got) != "old" {
				t.Fatalf("target changed by discard: %q", got)
			}
			assertNoTempFiles(t, dir)
		})

		t.Run(name+" refuses a directory target", func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "id_ed25519")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := stageFn(target, []byte("new\n")); err == nil {
				t.Fatal("expected staging over a directory to fail")
			}
			assertNoTempFiles(t, dir)
		})
	}
}
