//go:build unix

package ownerfs

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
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

// CreateFileInRoot exclusively creates name directly inside root with mode 0600, pinned via f.Chmod so neither
// the process umask nor ancestor-directory symlink swaps can weaken permissions or escape root.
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

// createOwnerOnlyDir creates path with mode 0700 and pins the mode through an O_NOFOLLOW directory file
// descriptor so a racing symlink replacement cannot redirect chmod to an unrelated target.
func createOwnerOnlyDir(path string) error {
	if err := os.Mkdir(path, privateDirMode); err != nil {
		return err
	}
	d, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	chmodErr := d.Chmod(privateDirMode)
	closeErr := d.Close()
	if chmodErr != nil {
		_ = os.Remove(path)
		return chmodErr
	}
	return closeErr
}

// SyncDir fsyncs a directory so creations and renames inside it are durable across a crash.
// Filesystems that do not support directory fsync (EINVAL, ENOTSUP, EOPNOTSUPP, EROFS) are treated as no-ops.
func SyncDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		if errors.Is(syncErr, unix.EINVAL) ||
			errors.Is(syncErr, unix.ENOTSUP) ||
			errors.Is(syncErr, unix.EOPNOTSUPP) ||
			errors.Is(syncErr, unix.EROFS) {
			return closeErr
		}
		return syncErr
	}
	return closeErr
}
