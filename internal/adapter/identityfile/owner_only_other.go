//go:build !windows

package identityfile

import (
	"io/fs"
	"os"
)

const (
	// privateFileMode is the owner-only mode OpenSSH requires for private identity files.
	privateFileMode fs.FileMode = 0o600
	// privateDirMode is the owner-only mode ssh expects for ~/.ssh.
	privateDirMode fs.FileMode = 0o700
)

// createOwnerOnlyFile exclusively creates path with mode 0600, applied at creation and pinned against the umask.
func createOwnerOnlyFile(path string) (*os.File, error) {
	return openExclusive(path, privateFileMode)
}

// createOwnerOnlyDir creates path with mode 0700, applied at creation and pinned against the umask.
func createOwnerOnlyDir(path string) error {
	if err := os.Mkdir(path, privateDirMode); err != nil {
		return err
	}
	if err := os.Chmod(path, privateDirMode); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// syncDir fsyncs a directory so a rename inside it is durable across a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
