// Package identityfile is the filesystem driven adapter that writes OpenSSH identity files for SSH Key Export.
package identityfile

import (
	"errors"
	"io/fs"
	"os"

	"github.com/andrewskigar/nook/internal/app"
)

const (
	// privateFileMode is the owner-only mode OpenSSH requires for private identity files.
	privateFileMode fs.FileMode = 0o600
	// publicFileMode matches the mode ssh-keygen gives public key files.
	publicFileMode fs.FileMode = 0o644
)

// Writer implements app.IdentityFileWriter on the local filesystem.
type Writer struct{}

var _ app.IdentityFileWriter = (*Writer)(nil)

// NewWriter constructs a filesystem identity file Writer.
func NewWriter() *Writer {
	return &Writer{}
}

// Exists reports whether anything is present at path, without following a final symlink.
func (w *Writer) Exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// WritePrivate exclusively creates path with owner-only permissions and writes content.
func (w *Writer) WritePrivate(path string, content []byte) error {
	return writeExclusive(path, content, privateFileMode)
}

// WritePublic exclusively creates path with world-readable permissions and writes content.
func (w *Writer) WritePublic(path string, content []byte) error {
	return writeExclusive(path, content, publicFileMode)
}

// Remove deletes path.
func (w *Writer) Remove(path string) error {
	return os.Remove(path)
}

// writeExclusive creates path with O_EXCL, so an existing file (or one created by a racing process after the
// caller's existence check) is never overwritten. The mode is passed to the create call so the file never exists
// with looser permissions, then pinned with Chmod on the open handle so the process umask cannot alter it.
// A failure after creation removes the partially written file.
func writeExclusive(path string, content []byte, mode fs.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()

	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}
