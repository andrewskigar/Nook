//go:build !windows && !unix

package ownerfs

import (
	"errors"
	"io/fs"
	"os"
)

const (
	privateFileMode fs.FileMode = 0o600
	privateDirMode  fs.FileMode = 0o700
)

// CreateFile exclusively creates path with mode 0600, applied at creation and pinned via Chmod against the umask.
func CreateFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, privateFileMode)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(privateFileMode); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

// CreateFileInRoot exclusively creates name inside root with mode 0600, pinned via f.Chmod.
func CreateFileInRoot(root *os.Root, name string) (*os.File, error) {
	if root == nil {
		return nil, errors.New("root directory is required")
	}
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, privateFileMode)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(privateFileMode); err != nil {
		_ = f.Close()
		_ = root.Remove(name)
		return nil, err
	}
	return f, nil
}

// createOwnerOnlyDir creates path with mode 0700, applied at creation and pinned via Chmod against the umask.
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

// SyncDir fsyncs a directory so a rename inside it is durable across a crash.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
