//go:build !windows

package ownerfs_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs"
)

func TestUnix_OwnerOnlyModesArePinnedRegardlessOfUmask(t *testing.T) {
	for _, umask := range []int{0o022, 0o077, 0o000} {
		old := syscall.Umask(umask)
		func() {
			defer syscall.Umask(old)

			base := t.TempDir()
			filePath := filepath.Join(base, "secret")
			f, err := ownerfs.CreateFile(filePath)
			if err != nil {
				t.Fatalf("CreateFile: %v", err)
			}
			_ = f.Close()
			if info, err := os.Stat(filePath); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("umask %#o: file mode = %#o (err=%v), want 0600", umask, info.Mode().Perm(), err)
			}

			singleDir := filepath.Join(base, ".ssh")
			if created, err := ownerfs.EnsureDir(singleDir); err != nil || !created {
				t.Fatalf("EnsureDir = %v, %v; want true, nil", created, err)
			}
			if info, err := os.Stat(singleDir); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("umask %#o: EnsureDir mode = %#o (err=%v), want 0700", umask, info.Mode().Perm(), err)
			}

			nestedDir := filepath.Join(base, "nested", "vaults")
			if created, err := ownerfs.EnsureDirAll(nestedDir); err != nil || !created {
				t.Fatalf("EnsureDirAll = %v, %v; want true, nil", created, err)
			}
			if info, err := os.Stat(nestedDir); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("umask %#o: EnsureDirAll leaf mode = %#o (err=%v), want 0700", umask, info.Mode().Perm(), err)
			}

			trailingDir := filepath.Join(base, "nested2", "trailing-leaf")
			if created, err := ownerfs.EnsureDirAll(trailingDir + "/"); err != nil || !created {
				t.Fatalf("EnsureDirAll (trailing slash) = %v, %v; want true, nil", created, err)
			}
			if info, err := os.Stat(trailingDir); err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("umask %#o: EnsureDirAll trailing leaf mode = %#o (err=%v), want 0700", umask, info.Mode().Perm(), err)
			}
		}()
	}
}

func TestUnix_EnsureDirLeavesSymlinkedDirectoryUntouched(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "dotfiles-ssh")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, ".ssh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	created, err := ownerfs.EnsureDir(link)
	if err != nil || created {
		t.Fatalf("EnsureDir(symlink) = %v, %v; want false, nil", created, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("existing symlink target mode changed to %#o", got)
	}
}
