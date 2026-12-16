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
	if err := ctx.Err(); err != nil {
		return ExportSSHKeyOutput{}, err
	}
	if s == nil || s.store == nil {
		return ExportSSHKeyOutput{}, errNilSession
	}
	if s.identityFiles == nil {
		return ExportSSHKeyOutput{}, errors.New("identity file writer is not configured")
	}
	useDefaultPath := strings.TrimSpace(in.Path) == ""
	if useDefaultPath && strings.TrimSpace(in.HomeDir) == "" {
		return ExportSSHKeyOutput{}, errors.New("home directory is unknown: pass an explicit identity file path")
	}

	meta, err := s.resolveReadableMetadata(ctx, in.Selector)
	if err != nil {
		return ExportSSHKeyOutput{}, err
	}
	if meta.Kind != secret.KindSSHKey {
		return ExportSSHKeyOutput{}, fmt.Errorf("%w: only %q entries can be exported as identity files, entry kind is %q",
			entry.ErrKindMismatch, secret.KindSSHKey, meta.Kind)
	}

	e, err := s.loadEntry(ctx, meta)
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
		EntryID:        meta.ID,
		Title:          meta.Title,
		PrivateKeyPath: privatePath,
		PublicKeyPath:  publicPath,
		CreatedDir:     createdDir,
	}, nil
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
