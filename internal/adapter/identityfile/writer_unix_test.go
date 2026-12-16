//go:build !windows

package identityfile_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/identityfile"
	"github.com/andrewskigar/nook/internal/app"
)

func TestWriter_UnixModesAreExactRegardlessOfUmask(t *testing.T) {
	for _, umask := range []int{0o022, 0o077, 0o000} {
		old := syscall.Umask(umask)
		func() {
			defer syscall.Umask(old)

			w := identityfile.NewWriter()
			dir := t.TempDir()
			privatePath := filepath.Join(dir, "id_ed25519")
			if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
				PrivatePath: privatePath,
				PrivateKey:  []byte("key\n"),
				PublicPath:  privatePath + ".pub",
				PublicKey:   []byte("pub\n"),
			}); err != nil {
				t.Fatalf("WriteKeypair: %v", err)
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
			created, err := identityfile.NewWriter().WriteKeypair(app.IdentityKeypairWrite{
				PrivatePath: filepath.Join(dir, "id_ed25519"),
				PrivateKey:  []byte("key\n"),
				EnsureDir:   dir,
			})
			if err != nil || created != dir {
				t.Fatalf("WriteKeypair EnsureDir = %q, %v; want %q, nil", created, err, dir)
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
	created, err := identityfile.NewWriter().WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: filepath.Join(link, "id_ed25519"),
		PrivateKey:  []byte("key\n"),
		EnsureDir:   link,
	})
	if err != nil || created != "" {
		t.Fatalf("WriteKeypair(symlink EnsureDir) = %q, %v; want empty, nil", created, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("existing directory mode changed to %#o", got)
	}
}

func TestWriter_UnixReplacementTakesFinalModeNotTheOriginals(t *testing.T) {
	w := identityfile.NewWriter()
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "id_ed25519")
	// Originals with the "wrong" modes: a world-readable private key and an owner-only public key.
	if err := os.WriteFile(privatePath, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privatePath+".pub", []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privatePath, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: privatePath,
		PrivateKey:  []byte("new\n"),
		PublicPath:  privatePath + ".pub",
		PublicKey:   []byte("new-pub\n"),
		Force:       true,
	}); err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]fs.FileMode{privatePath: 0o600, privatePath + ".pub": 0o644} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s mode after replacement = %#o, want %#o", filepath.Base(path), got, want)
		}
	}
}
