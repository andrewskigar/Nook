package ownerfs_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs"
)

func TestCreateFile_ExclusiveAndRefusesExistingOrMissingParent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.dat")

	f, err := ownerfs.CreateFile(path)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	if _, err := f.WriteString("hello"); err != nil {
		_ = f.Close()
		t.Fatalf("WriteString: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := ownerfs.CreateFile(path); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("expected fs.ErrExist on second CreateFile, got %v", err)
	}

	missingParent := filepath.Join(dir, "missing")
	if _, err := ownerfs.CreateFile(filepath.Join(missingParent, "file")); err == nil {
		t.Fatal("expected error creating file inside missing directory")
	}
	if _, statErr := os.Lstat(missingParent); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("missing parent should not have been created (err=%v)", statErr)
	}
}

func TestEnsureDir_CreatesSingleOwnerOnlyDirAndNeverParents(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, ".ssh")

	created, err := ownerfs.EnsureDir(dir)
	if err != nil || !created {
		t.Fatalf("first EnsureDir = %v, %v; want true, nil", created, err)
	}
	created, err = ownerfs.EnsureDir(dir)
	if err != nil || created {
		t.Fatalf("second EnsureDir = %v, %v; want false, nil", created, err)
	}

	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerfs.EnsureDir(file); err == nil {
		t.Fatal("expected error when regular file occupies target directory path")
	}

	missingParent := filepath.Join(base, "missing")
	if _, err := ownerfs.EnsureDir(filepath.Join(missingParent, "leaf")); err == nil {
		t.Fatal("expected error when parent directory is missing")
	}
	if _, statErr := os.Lstat(missingParent); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("EnsureDir created missing parent directory (err=%v)", statErr)
	}
}

func TestEnsureDirAll_CreatesMissingParentsAndLeaf(t *testing.T) {
	base := t.TempDir()
	nested := filepath.Join(base, "a", "b", "vaults")

	created, err := ownerfs.EnsureDirAll(nested)
	if err != nil || !created {
		t.Fatalf("first EnsureDirAll = %v, %v; want true, nil", created, err)
	}
	created, err = ownerfs.EnsureDirAll(nested)
	if err != nil || created {
		t.Fatalf("second EnsureDirAll = %v, %v; want false, nil", created, err)
	}

	if err := ownerfs.SyncDir(nested); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}
}
