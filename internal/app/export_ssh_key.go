package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// publicKeyFileSuffix is appended to the private identity file path to name its matching public key file.
const publicKeyFileSuffix = ".pub"

// defaultSSHDirName is the per-user OpenSSH directory under the home directory.
const defaultSSHDirName = ".ssh"

// ErrIdentityFileExists reports an SSH Key Export target that is already present on disk.
var ErrIdentityFileExists = errors.New("identity file already exists")

// ErrIdentityKeypairMismatch reports a forced replacement that replaced the private key file but failed to replace
// its public key file, leaving a mismatched pair on disk.
var ErrIdentityKeypairMismatch = errors.New("identity files left mismatched")

// ExportSSHKey is the Usecase Action performing SSH Key Export: it writes an SSH Key's private key (exactly as
// stored, including any key passphrase encryption) and its public key to disk as OpenSSH identity files,
// leaving the Entry unchanged.
type ExportSSHKey struct {
	files IdentityFileWriter
}

// ExportSSHKeyInput carries the Entry selector, the private identity file path, and whether to write <path>.pub.
// Force replaces existing targets via temporary files renamed into place instead of refusing.
// When Path is empty, the ssh-keygen default for the key's type under HomeDir/.ssh is used, and HomeDir/.ssh is
// created owner-only if it does not exist.
type ExportSSHKeyInput struct {
	Selector      string
	Path          string
	HomeDir       string
	Force         bool
	IncludePublic bool
}

// ExportSSHKeyOutput reports the exported Entry and the identity files actually written.
// PublicKeyPath is empty when the public key was not exported; CreatedDir is set only when this export created
// the default SSH directory.
type ExportSSHKeyOutput struct {
	EntryID        id.UUID
	Title          string
	PrivateKeyPath string
	PublicKeyPath  string
	CreatedDir     string
}

// NewExportSSHKey constructs an ExportSSHKey Action writing through files.
func NewExportSSHKey(files IdentityFileWriter) *ExportSSHKey {
	return &ExportSSHKey{files: files}
}

// Execute resolves the SSH Key Entry and its target paths, refuses before writing anything if any target exists
// (unless Force, which replaces targets through staged temporary files),
// then writes the private key followed by the public key, removing the private key file again if the public
// write fails.
func (a *ExportSSHKey) Execute(ctx context.Context, session VaultSession, in ExportSSHKeyInput) (ExportSSHKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return ExportSSHKeyOutput{}, err
	}
	if session == nil {
		return ExportSSHKeyOutput{}, errors.New("unlocked vault session is required")
	}
	if a.files == nil {
		return ExportSSHKeyOutput{}, errors.New("identity file writer is not configured")
	}
	useDefaultPath := strings.TrimSpace(in.Path) == ""
	if useDefaultPath && strings.TrimSpace(in.HomeDir) == "" {
		return ExportSSHKeyOutput{}, errors.New("home directory is unknown: pass an explicit identity file path")
	}

	meta, err := resolveReadableMetadata(ctx, session, in.Selector)
	if err != nil {
		return ExportSSHKeyOutput{}, err
	}
	if meta.Kind != secret.KindSSHKey {
		return ExportSSHKeyOutput{}, fmt.Errorf("%w: only %q entries can be exported as identity files, entry kind is %q",
			entry.ErrKindMismatch, secret.KindSSHKey, meta.Kind)
	}

	e, err := loadEntry(ctx, session, meta)
	if err != nil {
		return ExportSSHKeyOutput{}, err
	}
	defer e.Zero()
	key, ok := e.Secret.(*secret.SSHKey)
	if !ok {
		return ExportSSHKeyOutput{}, fmt.Errorf("%w: entry kind is %q", entry.ErrKindMismatch, e.Secret.Kind())
	}

	var sshDir, privatePath string
	if useDefaultPath {
		name, err := defaultIdentityFileName(key.PublicKey)
		if err != nil {
			return ExportSSHKeyOutput{}, err
		}
		sshDir = filepath.Join(in.HomeDir, defaultSSHDirName)
		privatePath = filepath.Join(sshDir, name)
	} else {
		privatePath = filepath.Clean(in.Path)
	}
	var publicPath string
	if in.IncludePublic {
		publicPath = privatePath + publicKeyFileSuffix
	}
	for _, target := range []string{privatePath, publicPath} {
		if target == "" {
			continue
		}
		exists, err := a.files.Exists(target)
		if err != nil {
			return ExportSSHKeyOutput{}, fmt.Errorf("check identity file %s: %w", target, err)
		}
		if exists && !in.Force {
			return ExportSSHKeyOutput{}, fmt.Errorf("%w: %s", ErrIdentityFileExists, target)
		}
	}

	// Only the default SSH directory may be created; a missing parent of an explicit path fails the write below.
	var createdDir string
	if useDefaultPath {
		created, err := a.files.EnsurePrivateDir(sshDir)
		if err != nil {
			return ExportSSHKeyOutput{}, fmt.Errorf("prepare SSH directory %s: %w", sshDir, err)
		}
		if created {
			createdDir = sshDir
		}
	}

	privateContent := identityFileBytes(key.PrivateKey.CloneBytes())
	defer clear(privateContent)
	var publicContent []byte
	if publicPath != "" {
		publicContent = identityFileBytes([]byte(key.PublicKey))
	}
	if in.Force {
		err = a.replaceKeypair(privatePath, privateContent, publicPath, publicContent)
	} else {
		err = a.createKeypair(privatePath, privateContent, publicPath, publicContent)
	}
	if err != nil {
		return ExportSSHKeyOutput{}, err
	}

	return ExportSSHKeyOutput{
		EntryID:        meta.ID,
		Title:          meta.Title,
		PrivateKeyPath: privatePath,
		PublicKeyPath:  publicPath,
		CreatedDir:     createdDir,
	}, nil
}

// createKeypair exclusively creates the private key file, then the public key file (when publicPath is set),
// removing the just-created private key file again if the public write fails.
func (a *ExportSSHKey) createKeypair(privatePath string, privateContent []byte, publicPath string, publicContent []byte) error {
	if err := a.files.WritePrivate(privatePath, privateContent); err != nil {
		return identityWriteError("private key", privatePath, err)
	}
	if publicPath == "" {
		return nil
	}
	if err := a.files.WritePublic(publicPath, publicContent); err != nil {
		writeErr := identityWriteError("public key", publicPath, err)
		if rmErr := a.files.Remove(privatePath); rmErr != nil {
			return errors.Join(writeErr, fmt.Errorf("roll back private key file %s: %w", privatePath, rmErr))
		}
		return writeErr
	}
	return nil
}

// replaceKeypair stages every replacement beside its target before renaming any of them into place, so a failure
// while staging (or while committing the private key) leaves all original files intact and no temporary files
// behind. Only a failure of the final public key rename can leave the new private key next to the old public key,
// and that case is reported explicitly.
func (a *ExportSSHKey) replaceKeypair(privatePath string, privateContent []byte, publicPath string, publicContent []byte) error {
	stagedPrivate, err := a.files.StagePrivate(privatePath, privateContent)
	if err != nil {
		return fmt.Errorf("stage private key replacement for %s: %w", privatePath, err)
	}
	var stagedPublic StagedIdentityFile
	if publicPath != "" {
		stagedPublic, err = a.files.StagePublic(publicPath, publicContent)
		if err != nil {
			return errors.Join(fmt.Errorf("stage public key replacement for %s: %w", publicPath, err), discardStaged(stagedPrivate))
		}
	}

	if err := stagedPrivate.Commit(); err != nil {
		commitErr := fmt.Errorf("replace private key file %s: %w", privatePath, err)
		if stagedPublic != nil {
			return errors.Join(commitErr, discardStaged(stagedPublic))
		}
		return commitErr
	}
	if stagedPublic != nil {
		if err := stagedPublic.Commit(); err != nil {
			return fmt.Errorf("%w: private key %s was replaced but public key %s could not be (%w); re-run the export with --force",
				ErrIdentityKeypairMismatch, privatePath, publicPath, err)
		}
	}
	return nil
}

func discardStaged(s StagedIdentityFile) error {
	if err := s.Discard(); err != nil {
		return fmt.Errorf("remove staged temporary file: %w", err)
	}
	return nil
}

// defaultIdentityFileName returns the ssh-keygen default identity file name for the algorithm named by an
// authorized_keys public key line.
func defaultIdentityFileName(publicKey string) (string, error) {
	algo, _, _ := strings.Cut(strings.TrimSpace(publicKey), " ")
	switch {
	case algo == "ssh-ed25519":
		return "id_ed25519", nil
	case algo == "ssh-rsa":
		return "id_rsa", nil
	case strings.HasPrefix(algo, "ecdsa-sha2-"):
		return "id_ecdsa", nil
	default:
		return "", fmt.Errorf("no default identity file name for key type %q: pass an explicit path", algo)
	}
}

// identityFileBytes rewrites raw in place as OpenSSH expects identity files on every platform: CRLF line endings
// become LF, trailing line breaks are dropped, and exactly one trailing LF is appended. Ownership of raw passes
// to the result; when raw has no spare capacity it is zeroed after being copied.
func identityFileBytes(raw []byte) []byte {
	n := 0
	for i := range len(raw) {
		if raw[i] == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
			continue
		}
		raw[n] = raw[i]
		n++
	}
	for n > 0 && (raw[n-1] == '\n' || raw[n-1] == '\r') {
		n--
	}
	clear(raw[n:])
	if n < cap(raw) {
		out := append(raw[:n], '\n')
		return out
	}
	out := make([]byte, n+1)
	copy(out, raw[:n])
	out[n] = '\n'
	clear(raw)
	return out
}

func identityWriteError(label, path string, err error) error {
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", ErrIdentityFileExists, path)
	}
	return fmt.Errorf("write %s file %s: %w", label, path, err)
}
