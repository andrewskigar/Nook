//go:build !windows

package identityfile_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/identityfile"
)

func TestWriter_UnixModesAreExactRegardlessOfUmask(t *testing.T) {
	for _, umask := range []int{0o022, 0o077, 0o000} {
		old := syscall.Umask(umask)
		func() {
			defer syscall.Umask(old)

			w := identityfile.NewWriter()
			dir := t.TempDir()
			privatePath := filepath.Join(dir, "id_ed25519")
			if err := w.WritePrivate(privatePath, []byte("key\n")); err != nil {
				t.Fatalf("WritePrivate: %v", err)
			}
			if err := w.WritePublic(privatePath+".pub", []byte("pub\n")); err != nil {
				t.Fatalf("WritePublic: %v", err)
			}

			for path, want := range map[string]fs.FileMode{privatePath: 0o600, privatePath + ".pub": 0o644} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != want {
					t.Fatalf("umask %#o: %s mode = %#o, want %#o", umask, filepath.Base(path), got, want)
				}
			}
		}()
	}
}

func TestWriter_UnixPrivateDirModeIsExactRegardlessOfUmask(t *testing.T) {
	for _, umask := range []int{0o022, 0o077, 0o000} {
		old := syscall.Umask(umask)
		func() {
			defer syscall.Umask(old)

			dir := filepath.Join(t.TempDir(), ".ssh")
			if err := identityfile.NewWriter().CreatePrivateDir(dir); err != nil {
				t.Fatalf("CreatePrivateDir: %v", err)
			}
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o700 {
				t.Fatalf("umask %#o: .ssh mode = %#o, want 0700", umask, got)
			}
		}()
	}
}

func TestWriter_EnsurePrivateDirAcceptsSymlinkedDirectoryUntouched(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "dotfiles-ssh")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, ".ssh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	created, err := identityfile.NewWriter().EnsurePrivateDir(link)
	if err != nil || created {
		t.Fatalf("EnsurePrivateDir(symlink) = %v, %v; want false, nil", created, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("existing directory mode changed to %#o", got)
	}
}
