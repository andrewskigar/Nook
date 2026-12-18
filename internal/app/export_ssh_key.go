package app

import (
	"context"
	"errors"
	"fmt"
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

// Validate reports whether the request says where to write, before any Vault access.
func (in ExportSSHKeyInput) Validate() error {
	if !in.hasPath() && strings.TrimSpace(in.HomeDir) == "" {
		return errors.New("home directory is unknown: pass an explicit identity file path")
	}
	return nil
}

func (in ExportSSHKeyInput) hasPath() bool { return strings.TrimSpace(in.Path) != "" }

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

// ExportSSHKey resolves the SSH Key Entry and its target paths and delegates transactional writing of the OpenSSH
// identity files to the configured IdentityFileWriter.
func (s *VaultSession) ExportSSHKey(ctx context.Context, in ExportSSHKeyInput) (ExportSSHKeyOutput, error) {
	if err := in.Validate(); err != nil {
		return ExportSSHKeyOutput{}, err
	}

	e, err := s.read(ctx, func(r VaultReader) (*entry.Entry, error) {
		if s.identityFiles == nil {
			return nil, errors.New("identity file writer is not configured")
		}
		meta, err := resolveReadable(ctx, r, in.Selector)
		if err != nil {
			return nil, err
		}
		if meta.Kind != secret.KindSSHKey {
			return nil, fmt.Errorf("%w: only %q entries can be exported as identity files, entry kind is %q",
				entry.ErrKindMismatch, secret.KindSSHKey, meta.Kind)
		}
		return r.OpenEntry(ctx, meta)
	})
	if err != nil {
		return ExportSSHKeyOutput{}, err
	}
	defer e.Zero()
	key, ok := e.Secret.(*secret.SSHKey)
	if !ok {
		return ExportSSHKeyOutput{}, fmt.Errorf("%w: entry kind is %q", entry.ErrKindMismatch, e.Secret.Kind())
	}

	var sshDir, privatePath string
	if !in.hasPath() {
		name, err := key.DefaultIdentityFileName()
		if err != nil {
			return ExportSSHKeyOutput{}, err
		}
		sshDir = filepath.Join(in.HomeDir, defaultSSHDirName)
		privatePath = filepath.Join(sshDir, name)
	} else {
		privatePath = filepath.Clean(in.Path)
	}

	var publicPath string
	var publicKey []byte
	if in.IncludePublic {
		publicPath = privatePath + publicKeyFileSuffix
		publicKey = []byte(key.PublicKey)
	}

	privateKey := key.PrivateKey.CloneBytes()
	defer clear(privateKey)

	createdDir, err := s.identityFiles.WriteKeypair(IdentityKeypairWrite{
		PrivatePath: privatePath,
		PrivateKey:  privateKey,
		PublicPath:  publicPath,
		PublicKey:   publicKey,
		EnsureDir:   sshDir,
		Force:       in.Force,
	})
	if err != nil {
		return ExportSSHKeyOutput{}, err
	}

	return ExportSSHKeyOutput{
		EntryID:        e.Metadata.ID,
		Title:          e.Metadata.Title,
		PrivateKeyPath: privatePath,
		PublicKeyPath:  publicPath,
		CreatedDir:     createdDir,
	}, nil
}

// IdentityKeypairWrite describes one transactional OpenSSH identity file export.
// PublicPath is empty when the caller opted out of writing <path>.pub; EnsureDir is non-empty when the
// default SSH directory should be created owner-only if absent; Force replaces existing targets atomically.
type IdentityKeypairWrite struct {
	PrivatePath string
	PrivateKey  []byte
	PublicPath  string
	PublicKey   []byte
	EnsureDir   string
	Force       bool
}

// IdentityFileWriter is the narrow consumer-defined port that persists OpenSSH identity files for SSH Key Export.
// WriteKeypair enforces owner-only permissions on PrivatePath (and EnsureDir if created), refuses existing
// targets unless Force is set, rolls back partial creates, and reports the created directory (if any).
type IdentityFileWriter interface {
	WriteKeypair(req IdentityKeypairWrite) (createdDir string, err error)
}
