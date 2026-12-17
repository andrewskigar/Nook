//go:build windows

package ownerfs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs"
	"github.com/andrewskigar/nook/internal/adapter/ownerfs/ownerfstest"
)

func TestWindows_CreateFileAndDirsGetProtectedOwnerOnlyDACLs(t *testing.T) {
	loose := ownerfstest.LooseDir(t)

	// 1. CreateFile directly inside a loose (Everyone-readable) directory blocks inheritance.
	filePath := filepath.Join(loose, "private.dat")
	f, err := ownerfs.CreateFile(filePath)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	_ = f.Close()
	ownerfstest.AssertOwnerOnly(t, filePath, 0)

	// 2. EnsureDir creates an inheritable protected owner-only directory; files created inside inherit only owner-only entries.
	singleDir := filepath.Join(loose, ".ssh")
	created, err := ownerfs.EnsureDir(singleDir)
	if err != nil || !created {
		t.Fatalf("EnsureDir = %v, %v; want true, nil", created, err)
	}
	ownerfstest.AssertOwnerOnly(t, singleDir, ownerfstest.ObjectAndContainerInherit)

	inner := filepath.Join(singleDir, "config")
	if err := os.WriteFile(inner, []byte("Host *\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ownerfstest.AssertInheritedOwnerOnly(t, inner)

	// 3. EnsureDirAll creates missing parents and gives the leaf directory an inheritable protected owner-only DACL,
	// including when path carries a trailing separator.
	nestedLeaf := filepath.Join(loose, "parent", "vaults")
	created, err = ownerfs.EnsureDirAll(nestedLeaf)
	if err != nil || !created {
		t.Fatalf("EnsureDirAll = %v, %v; want true, nil", created, err)
	}
	ownerfstest.AssertOwnerOnly(t, nestedLeaf, ownerfstest.ObjectAndContainerInherit)

	trailingLeaf := filepath.Join(loose, "parent2", "trailing-leaf")
	created, err = ownerfs.EnsureDirAll(trailingLeaf + string(filepath.Separator))
	if err != nil || !created {
		t.Fatalf("EnsureDirAll (trailing separator) = %v, %v; want true, nil", created, err)
	}
	ownerfstest.AssertOwnerOnly(t, trailingLeaf, ownerfstest.ObjectAndContainerInherit)

	// 4. CreateFileInRoot pins creation to root and rejects path traversal.
	root, err := os.OpenRoot(loose)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()
	if _, err := ownerfs.CreateFileInRoot(root, `..\escape.dat`); err == nil {
		t.Fatal("expected CreateFileInRoot to reject path traversal")
	}
	rf, err := ownerfs.CreateFileInRoot(root, "rooted.dat")
	if err != nil {
		t.Fatalf("CreateFileInRoot: %v", err)
	}
	_ = rf.Close()
	ownerfstest.AssertOwnerOnly(t, filepath.Join(loose, "rooted.dat"), 0)
}
