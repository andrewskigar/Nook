// Package identityfile is the filesystem driven adapter that writes OpenSSH identity files for SSH Key Export.
//
// Private identity files and private directories are created owner-only from their first byte: Unix mode
// 0600/0700, or on Windows a protected DACL (inheritance disabled) granting only the current user, SYSTEM, and
// Administrators, supplied in the create call itself. The platform-specific creation lives in owner_only_*.go.
package identityfile

import (
	"errors"
	"io/fs"
	"os"

	"github.com/andrewskigar/nook/internal/app"
)

// publicFileMode matches the mode ssh-keygen gives public key files.
const publicFileMode fs.FileMode = 0o644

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
	return writeExclusive(path, content, createOwnerOnlyFile)
}

// WritePublic exclusively creates path with world-readable permissions and writes content.
func (w *Writer) WritePublic(path string, content []byte) error {
	return writeExclusive(path, content, createPublicFile)
}

// Remove deletes path.
func (w *Writer) Remove(path string) error {
	return os.Remove(path)
}

// CreatePrivateDir creates the directory path, which must not already exist, with owner-only permissions applied
// at creation. Its parent is never created.
func (w *Writer) CreatePrivateDir(path string) error {
	return createOwnerOnlyDir(path)
}

// EnsurePrivateDir leaves an existing directory (or symlink to one) untouched and reports created=false; when path
// is missing it creates it owner-only via CreatePrivateDir. Anything else at path is an error.
func (w *Writer) EnsurePrivateDir(path string) (bool, error) {
	if info, err := os.Stat(path); err == nil {
		if !info.IsDir() {
			return false, &fs.PathError{Op: "mkdir", Path: path, Err: errNotDirectory}
		}
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}

	if err := createOwnerOnlyDir(path); err != nil {
		// A racing process may have created it in the meantime; accept it only if it is a directory.
		if errors.Is(err, fs.ErrExist) {
			if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
				return false, nil
			}
		}
		return false, err
	}
	return true, nil
}

var errNotDirectory = errors.New("exists and is not a directory")

// writeExclusive creates path through create, which must fail with an error matching fs.ErrExist when path
// already exists, so an existing file (or one created by a racing process after the caller's existence check) is
// never overwritten. A failure after creation removes the partially written file.
func writeExclusive(path string, content []byte, create func(string) (*os.File, error)) (err error) {
	f, err := create(path)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()

	if _, err := f.Write(content); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// createPublicFile exclusively creates a public key file with mode 0644, pinned with Chmod on the open handle so
// the process umask cannot alter it. On Windows the mode only controls the read-only attribute, and the file keeps
// the ACL it inherits from its directory, which is what ssh-keygen produces there too.
func createPublicFile(path string) (*os.File, error) {
	return openExclusive(path, publicFileMode)
}

// openExclusive creates path with O_EXCL, passing mode to the create call and then pinning it with Chmod on the
// open handle. The pinned mode is never looser than the creation mode, so there is no window of wider access.
func openExclusive(path string, mode fs.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}
