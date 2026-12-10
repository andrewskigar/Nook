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

// ErrIdentityFileExists reports an SSH Key Export target that is already present on disk.
var ErrIdentityFileExists = errors.New("identity file already exists")

// ExportSSHKey is the Usecase Action performing SSH Key Export: it writes an SSH Key's private key (exactly as
// stored, including any key passphrase encryption) and its public key to disk as OpenSSH identity files,
// leaving the Entry unchanged.
type ExportSSHKey struct {
	files IdentityFileWriter
}

// ExportSSHKeyInput carries the Entry selector, the private identity file path, and whether to write <path>.pub.
type ExportSSHKeyInput struct {
	Selector      string
	Path          string
	IncludePublic bool
}

// ExportSSHKeyOutput reports the exported Entry and the identity files actually written.
// PublicKeyPath is empty when the public key was not exported.
type ExportSSHKeyOutput struct {
	EntryID        id.UUID
	Title          string
	PrivateKeyPath string
	PublicKeyPath  string
}

// NewExportSSHKey constructs an ExportSSHKey Action writing through files.
func NewExportSSHKey(files IdentityFileWriter) *ExportSSHKey {
	return &ExportSSHKey{files: files}
}

// Execute resolves the SSH Key Entry, refuses before writing anything if any target exists, then writes the
// private key followed by the public key, removing the private key file again if the public write fails.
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
	if strings.TrimSpace(in.Path) == "" {
		return ExportSSHKeyOutput{}, errors.New("identity file path is required")
	}

	meta, err := resolveReadableMetadata(ctx, session, in.Selector)
	if err != nil {
		return ExportSSHKeyOutput{}, err
	}
	if meta.Kind != secret.KindSSHKey {
		return ExportSSHKeyOutput{}, fmt.Errorf("%w: only %q entries can be exported as identity files, entry kind is %q",
			entry.ErrKindMismatch, secret.KindSSHKey, meta.Kind)
	}

	privatePath := filepath.Clean(in.Path)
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
		if exists {
			return ExportSSHKeyOutput{}, fmt.Errorf("%w: %s", ErrIdentityFileExists, target)
		}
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

	privateContent := identityFileBytes(key.PrivateKey.CloneBytes())
	defer clear(privateContent)
	if err := a.files.WritePrivate(privatePath, privateContent); err != nil {
		return ExportSSHKeyOutput{}, identityWriteError("private key", privatePath, err)
	}

	if publicPath != "" {
		publicContent := identityFileBytes([]byte(key.PublicKey))
		if err := a.files.WritePublic(publicPath, publicContent); err != nil {
			writeErr := identityWriteError("public key", publicPath, err)
			if rmErr := a.files.Remove(privatePath); rmErr != nil {
				return ExportSSHKeyOutput{}, errors.Join(writeErr, fmt.Errorf("roll back private key file %s: %w", privatePath, rmErr))
			}
			return ExportSSHKeyOutput{}, writeErr
		}
	}

	return ExportSSHKeyOutput{
		EntryID:        meta.ID,
		Title:          meta.Title,
		PrivateKeyPath: privatePath,
		PublicKeyPath:  publicPath,
	}, nil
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
