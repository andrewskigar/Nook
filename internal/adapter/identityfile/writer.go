// Package identityfile is the filesystem driven adapter that writes OpenSSH identity files for SSH Key Export.
//
// Private identity files and private directories are created owner-only from their first byte: Unix mode
// 0600/0700, or on Windows a protected DACL (inheritance disabled) granting only the current user, SYSTEM, and
// Administrators, supplied in the create call itself. The platform-specific creation lives in owner_only_*.go.
package identityfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/andrewskigar/nook/internal/app"
)

// publicFileMode matches the mode ssh-keygen gives public key files.
const publicFileMode fs.FileMode = 0o644

var errNotDirectory = errors.New("exists and is not a directory")

// Writer implements app.IdentityFileWriter on the local filesystem.
type Writer struct {
	// beforeWritePublic is an internal test seam invoked after creating the private key and before creating
	// the public key during exclusive keypair writes. Nil in production.
	beforeWritePublic func(publicPath string) error
}

var _ app.IdentityFileWriter = (*Writer)(nil)

// NewWriter constructs a filesystem identity file Writer.
func NewWriter() *Writer {
	return &Writer{}
}

// WriteKeypair writes an OpenSSH private key (and optional public key) transactionally to disk.
//
// Unless req.Force is set, any existing target fails before touching the filesystem with app.ErrIdentityFileExists,
// and a public-key write failure rolls back the just-created private key. When req.Force is set, both files are
// staged in temporary files beside their targets and atomically renamed into place.
func (w *Writer) WriteKeypair(req app.IdentityKeypairWrite) (string, error) {
	if !req.Force {
		for _, target := range []string{req.PrivatePath, req.PublicPath} {
			if target == "" {
				continue
			}
			present, err := pathExists(target)
			if err != nil {
				return "", fmt.Errorf("check identity file %s: %w", target, err)
			}
			if present {
				return "", fmt.Errorf("%w: %s", app.ErrIdentityFileExists, target)
			}
		}
	}

	var createdDir string
	if req.EnsureDir != "" {
		created, err := ensurePrivateDir(req.EnsureDir)
		if err != nil {
			return "", fmt.Errorf("prepare SSH directory %s: %w", req.EnsureDir, err)
		}
		if created {
			createdDir = req.EnsureDir
		}
	}

	privateContent := normalizeOpenSSHBytes(req.PrivateKey)
	defer clear(privateContent)

	var publicContent []byte
	if req.PublicPath != "" {
		publicContent = normalizeOpenSSHBytes(req.PublicKey)
	}

	var err error
	if req.Force {
		err = replaceKeypair(req.PrivatePath, privateContent, req.PublicPath, publicContent)
	} else {
		err = w.createKeypair(req.PrivatePath, privateContent, req.PublicPath, publicContent)
	}
	if err != nil {
		return "", err
	}
	return createdDir, nil
}

// createKeypair exclusively creates the private key file, then the public key file (when publicPath is set),
// removing the just-created private key file again if the public write fails.
func (w *Writer) createKeypair(privatePath string, privateContent []byte, publicPath string, publicContent []byte) error {
	if err := writeExclusive(privatePath, privateContent, createOwnerOnlyFile); err != nil {
		return identityWriteError("private key", privatePath, err)
	}
	if publicPath == "" {
		return nil
	}
	if w.beforeWritePublic != nil {
		if err := w.beforeWritePublic(publicPath); err != nil {
			_ = os.Remove(privatePath)
			return err
		}
	}
	if err := writeExclusive(publicPath, publicContent, createPublicFile); err != nil {
		writeErr := identityWriteError("public key", publicPath, err)
		if rmErr := os.Remove(privatePath); rmErr != nil {
			return errors.Join(writeErr, fmt.Errorf("roll back private key file %s: %w", privatePath, rmErr))
		}
		return writeErr
	}
	return nil
}

// replaceKeypair stages every replacement beside its target before renaming any of them into place, so a failure
// while staging (or while committing the private key) leaves all original files intact and no temporary files
// behind. Only a failure of the final public key rename can leave the new private key next to the old public key,
// and that case is reported explicitly via app.ErrIdentityKeypairMismatch.
func replaceKeypair(privatePath string, privateContent []byte, publicPath string, publicContent []byte) error {
	stagedPrivate, err := stage(privatePath, privateContent, createOwnerOnlyFile)
	if err != nil {
		return fmt.Errorf("stage private key replacement for %s: %w", privatePath, err)
	}
	var stagedPublic *stagedFile
	if publicPath != "" {
		stagedPublic, err = stage(publicPath, publicContent, createPublicFile)
		if err != nil {
			return errors.Join(fmt.Errorf("stage public key replacement for %s: %w", publicPath, err), discardStaged(stagedPrivate))
		}
	}

	if err := stagedPrivate.commit(); err != nil {
		commitErr := fmt.Errorf("replace private key file %s: %w", privatePath, err)
		if stagedPublic != nil {
			return errors.Join(commitErr, discardStaged(stagedPublic))
		}
		return commitErr
	}
	if stagedPublic != nil {
		if err := stagedPublic.commit(); err != nil {
			return fmt.Errorf("%w: private key %s was replaced but public key %s could not be (%w); re-run the export with --force",
				app.ErrIdentityKeypairMismatch, privatePath, publicPath, err)
		}
	}
	return nil
}

func discardStaged(s *stagedFile) error {
	if err := s.discard(); err != nil {
		return fmt.Errorf("remove staged temporary file: %w", err)
	}
	return nil
}

// pathExists reports whether anything is present at path, without following a final symlink.
func pathExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// ensurePrivateDir leaves an existing directory (or symlink to one) untouched and reports created=false; when path
// is missing it creates it owner-only (never creating its parent). Anything else at path is an error.
func ensurePrivateDir(path string) (bool, error) {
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

// writeExclusive creates path through create, which must fail with an error matching fs.ErrExist when path
// already exists, so an existing file (or one created by a racing process after the pre-check) is never overwritten.
// A failure after creation removes the partially written file.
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

// normalizeOpenSSHBytes returns a fresh buffer formatted as OpenSSH expects identity files on every platform:
// CRLF line endings become LF, trailing line breaks are stripped, and exactly one trailing LF is appended.
func normalizeOpenSSHBytes(raw []byte) []byte {
	out := make([]byte, 0, len(raw)+1)
	for i := range len(raw) {
		if raw[i] == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
			continue
		}
		out = append(out, raw[i])
	}
	for len(out) > 0 && (out[len(out)-1] == '\n' || out[len(out)-1] == '\r') {
		out = out[:len(out)-1]
	}
	return append(out, '\n')
}

func identityWriteError(label, path string, err error) error {
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", app.ErrIdentityFileExists, path)
	}
	return fmt.Errorf("write %s file %s: %w", label, path, err)
}
