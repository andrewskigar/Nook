package secret

import (
	"errors"
	"strings"
)

const sshFingerprintPrefix = "SHA256:"

var (
	// ErrEmptySSHPrivateKey reports an empty or whitespace-only SSH private key PEM.
	ErrEmptySSHPrivateKey = errors.New("ssh private key cannot be empty")

	// ErrEmptySSHPublicKey reports a missing derived OpenSSH authorized_keys public key string.
	ErrEmptySSHPublicKey = errors.New("ssh public key cannot be empty")

	// ErrInvalidSSHFingerprint reports a missing or non-SHA256 OpenSSH key fingerprint.
	ErrInvalidSSHFingerprint = errors.New("ssh key fingerprint must have SHA256 prefix")

	// ErrInvalidSSHPrivateKey reports a corrupt or unsupported OpenSSH/PEM private key block.
	ErrInvalidSSHPrivateKey = errors.New("invalid or unsupported ssh private key")

	// ErrSSHPassphraseRequired reports an encrypted SSH private key PEM imported without its passphrase.
	ErrSSHPassphraseRequired = errors.New("encrypted ssh private key requires a passphrase")

	// ErrSSHPassphraseForbidden reports an unencrypted SSH private key PEM imported alongside a non-empty passphrase.
	ErrSSHPassphraseForbidden = errors.New("unencrypted ssh private key cannot have a passphrase")

	// ErrInvalidSSHPassphrase reports a passphrase that failed to decrypt an encrypted SSH private key PEM.
	ErrInvalidSSHPassphrase = errors.New("incorrect ssh private key passphrase")
)

// SSHKey is the Secret variant representing an SSH keypair credential.
type SSHKey struct {
	PrivateKey  *Bytes
	Passphrase  *Bytes
	PublicKey   string
	Fingerprint string
	Notes       string
}

// NewSSHKey validates and constructs a new SSHKey Secret transferring ownership of privateKey and passphrase.
func NewSSHKey(privateKey, passphrase *Bytes, publicKey, fingerprint, notes string) (*SSHKey, error) {
	if passphrase != nil && passphrase.Len() == 0 {
		passphrase.Zero()
		passphrase = nil
	}
	k := &SSHKey{
		PrivateKey:  privateKey,
		Passphrase:  passphrase,
		PublicKey:   strings.TrimSpace(publicKey),
		Fingerprint: strings.TrimSpace(fingerprint),
		Notes:       notes,
	}
	if err := k.Validate(); err != nil {
		privateKey.Zero()
		passphrase.Zero()
		return nil, err
	}
	return k, nil
}

// Kind returns KindSSHKey.
func (k *SSHKey) Kind() Kind {
	return KindSSHKey
}

// Validate enforces structural domain invariants on an SSHKey Secret.
func (k *SSHKey) Validate() error {
	if k == nil || hasBlankBytes(k.PrivateKey) {
		return ErrEmptySSHPrivateKey
	}
	if strings.TrimSpace(k.PublicKey) == "" {
		return ErrEmptySSHPublicKey
	}
	fp := strings.TrimSpace(k.Fingerprint)
	if !strings.HasPrefix(fp, sshFingerprintPrefix) || len(fp) <= len(sshFingerprintPrefix) {
		return ErrInvalidSSHFingerprint
	}
	return nil
}

// ReplaceKeyMaterial overwrites the SSH Key's private key, optional passphrase, derived public key, and fingerprint in place,
// immediately zeroing the outgoing key buffers without retaining Rotation History.
func (k *SSHKey) ReplaceKeyMaterial(privateKey, passphrase *Bytes, publicKey, fingerprint string) error {
	if k == nil {
		privateKey.Zero()
		passphrase.Zero()
		return errors.New("ssh key secret is nil")
	}
	cand, err := NewSSHKey(privateKey, passphrase, publicKey, fingerprint, k.Notes)
	if err != nil {
		return err
	}
	k.PrivateKey.Zero()
	k.Passphrase.Zero()
	k.PrivateKey = cand.PrivateKey
	k.Passphrase = cand.Passphrase
	k.PublicKey = cand.PublicKey
	k.Fingerprint = cand.Fingerprint
	return nil
}

// Zero overwrites the private key and optional key passphrase buffers in memory.
func (k *SSHKey) Zero() {
	if k == nil {
		return
	}
	k.PrivateKey.Zero()
	k.Passphrase.Zero()
}
