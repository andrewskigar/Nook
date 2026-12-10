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
