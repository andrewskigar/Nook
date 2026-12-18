// Package identityfile is the filesystem driven adapter that writes OpenSSH identity files for SSH Key Export.
//
// Private identity files and private directories are created owner-only from their first byte via ownerfs:
// Unix mode 0600/0700, or on Windows a protected DACL granting only the current user, SYSTEM, and Administrators.
// Target directories are pinned with os.OpenRoot so ancestor-directory symlink swaps cannot redirect writes,
// renames, or rollbacks outside the intended directory. The exception is creating the private key file on Windows:
// ownerfs needs a full path there, because the DACL has to be part of the create call.
package identityfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/ownerfs"
)

// publicFileMode matches the mode ssh-keygen gives public key files.
const publicFileMode fs.FileMode = 0o644

type rootTarget struct {
	path string
	dir  string
	base string
	root *os.Root
}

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
		created, err := ownerfs.EnsureDir(req.EnsureDir)
		if err != nil {
			return "", fmt.Errorf("prepare SSH directory %s: %w", req.EnsureDir, err)
		}
		if created {
			createdDir = req.EnsureDir
		}
	}

	privTarget, pubTarget, closeRoots, err := openTargetRoots(req.PrivatePath, req.PublicPath)
	if err != nil {
		return "", err
	}
	defer closeRoots()

	privateContent := normalizeOpenSSHBytes(req.PrivateKey)
	defer clear(privateContent)

	var publicContent []byte
	if req.PublicPath != "" {
		publicContent = normalizeOpenSSHBytes(req.PublicKey)
	}

	if req.Force {
		err = replaceKeypair(privTarget, privateContent, pubTarget, publicContent)
	} else {
		err = w.createKeypair(privTarget, privateContent, pubTarget, publicContent)
	}
	if err != nil {
		return "", err
	}
	return createdDir, nil
}

func openTargetRoots(privatePath, publicPath string) (priv rootTarget, pub *rootTarget, cleanup func(), err error) {
	privDir := filepath.Dir(privatePath)
	privRoot, err := os.OpenRoot(privDir)
	if err != nil {
		return rootTarget{}, nil, nil, fmt.Errorf("open identity directory %s: %w", privDir, err)
	}
	priv = rootTarget{
		path: privatePath,
		dir:  privDir,
		base: filepath.Base(privatePath),
		root: privRoot,
	}

	var pubRoot *os.Root
	if publicPath != "" {
		pubDir := filepath.Dir(publicPath)
		if pubDir == privDir {
			pubRoot = privRoot
		} else {
			pubRoot, err = os.OpenRoot(pubDir)
			if err != nil {
				_ = privRoot.Close()
				return rootTarget{}, nil, nil, fmt.Errorf("open public key directory %s: %w", pubDir, err)
			}
		}
		pub = &rootTarget{
			path: publicPath,
			dir:  pubDir,
			base: filepath.Base(publicPath),
			root: pubRoot,
		}
	}

	cleanup = func() {
		if pubRoot != nil && pubRoot != privRoot {
			_ = pubRoot.Close()
		}
		_ = privRoot.Close()
	}
	return priv, pub, cleanup, nil
}

// createKeypair exclusively creates the private key file, then the public key file (when pub is set),
// removing the just-created private key file again if the public write fails, and fsyncs the directory.
func (w *Writer) createKeypair(priv rootTarget, privateContent []byte, pub *rootTarget, publicContent []byte) error {
	if err := writeExclusiveInRoot(priv.root, priv.base, privateContent, ownerfs.CreateFileInRoot); err != nil {
		return identityWriteError("private key", priv.path, err)
	}
	if pub == nil {
		if err := ownerfs.SyncDir(priv.dir); err != nil {
			return fmt.Errorf("sync identity directory %s: %w", priv.dir, err)
		}
		return nil
	}
	if w.beforeWritePublic != nil {
		if err := w.beforeWritePublic(pub.path); err != nil {
			_ = priv.root.Remove(priv.base)
			return err
		}
	}
	if err := writeExclusiveInRoot(pub.root, pub.base, publicContent, createPublicFileInRoot); err != nil {
		writeErr := identityWriteError("public key", pub.path, err)
		if rmErr := priv.root.Remove(priv.base); rmErr != nil {
			return errors.Join(writeErr, fmt.Errorf("roll back private key file %s: %w", priv.path, rmErr))
		}
		return writeErr
	}
	if err := ownerfs.SyncDir(priv.dir); err != nil {
		return fmt.Errorf("sync identity directory %s: %w", priv.dir, err)
	}
	if pub.dir != priv.dir {
		if err := ownerfs.SyncDir(pub.dir); err != nil {
			return fmt.Errorf("sync public key directory %s: %w", pub.dir, err)
		}
	}
	return nil
}

// replaceKeypair stages every replacement beside its target before renaming any of them into place, so a failure
// while staging (or while renaming the private key) leaves all original files intact and no temporary files
// behind. Once the private key rename succeeds, any subsequent failure (including SyncDir or public key commit)
// while a public key replacement is pending is reported explicitly via app.ErrIdentityKeypairMismatch.
func replaceKeypair(priv rootTarget, privateContent []byte, pub *rootTarget, publicContent []byte) error {
	stagedPrivate, err := stageInRoot(priv, privateContent, ownerfs.CreateFileInRoot)
	if err != nil {
		return fmt.Errorf("stage private key replacement for %s: %w", priv.path, err)
	}
	var stagedPublic *stagedFile
	if pub != nil {
		stagedPublic, err = stageInRoot(*pub, publicContent, createPublicFileInRoot)
		if err != nil {
			return errors.Join(fmt.Errorf("stage public key replacement for %s: %w", pub.path, err), discardStaged(stagedPrivate))
		}
	}

	renamed, err := stagedPrivate.commit()
	if err != nil {
		if renamed && stagedPublic != nil {
			mismatchErr := fmt.Errorf("%w: private key %s was replaced but directory sync failed before public key %s could be replaced (%w); re-run the export with --force",
				app.ErrIdentityKeypairMismatch, priv.path, pub.path, err)
			return errors.Join(mismatchErr, discardStaged(stagedPublic))
		}
		commitErr := fmt.Errorf("replace private key file %s: %w", priv.path, err)
		if stagedPublic != nil {
			return errors.Join(commitErr, discardStaged(stagedPublic))
		}
		return commitErr
	}
	if stagedPublic != nil {
		if _, err := stagedPublic.commit(); err != nil {
			return fmt.Errorf("%w: private key %s was replaced but public key %s could not be (%w); re-run the export with --force",
				app.ErrIdentityKeypairMismatch, priv.path, pub.path, err)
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

// writeExclusiveInRoot creates base inside root through create, which must fail with an error matching
// fs.ErrExist when base already exists, so an existing file (or one created by a racing process after the
// pre-check) is never overwritten. Any failure after creation closes (if still open) and removes the partial file.
func writeExclusiveInRoot(root *os.Root, base string, content []byte, create func(*os.Root, string) (*os.File, error)) (err error) {
	f, err := create(root, base)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if err != nil {
			if !closed {
				_ = f.Close()
			}
			_ = root.Remove(base)
		}
	}()

	if _, err := f.Write(content); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	closed = true
	return f.Close()
}

// createPublicFileInRoot exclusively creates a public key file inside root with mode 0644, pinned with Chmod on
// the open handle so the process umask cannot alter it.
func createPublicFileInRoot(root *os.Root, base string) (*os.File, error) {
	f, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, publicFileMode)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(publicFileMode); err != nil {
		_ = f.Close()
		_ = root.Remove(base)
		return nil, err
	}
	return f, nil
}

// normalizeOpenSSHBytes returns a fresh buffer formatted as OpenSSH expects identity files on every platform:
// CRLF line endings become LF, trailing line breaks are stripped, and exactly one trailing LF is appended.
func normalizeOpenSSHBytes(raw []byte) []byte {
	out := make([]byte, 0, len(raw)+1)
	for i := range raw {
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
