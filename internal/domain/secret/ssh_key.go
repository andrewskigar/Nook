package secret

import (
	"errors"
	"fmt"
	"strings"
	"time"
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

// SSHKeyMaterial is the validated private key, optional key passphrase, derived public key, and fingerprint that
// together form an SSH Key's credential. It owns its buffers: whoever holds it must Zero it or hand it on.
type SSHKeyMaterial struct {
	PrivateKey  *Bytes
	Passphrase  *Bytes
	PublicKey   string
	Fingerprint string
}

// NewSSHKeyMaterial validates and normalizes SSH Key Material, taking ownership of privateKey and passphrase.
// An empty passphrase means none. On failure both buffers are wiped.
func NewSSHKeyMaterial(privateKey, passphrase *Bytes, publicKey, fingerprint string) (SSHKeyMaterial, error) {
	if passphrase != nil && passphrase.Len() == 0 {
		passphrase.Zero()
		passphrase = nil
	}
	m := SSHKeyMaterial{
		PrivateKey:  privateKey,
		Passphrase:  passphrase,
		PublicKey:   strings.TrimSpace(publicKey),
		Fingerprint: strings.TrimSpace(fingerprint),
	}
	if err := m.Validate(); err != nil {
		m.Zero()
		return SSHKeyMaterial{}, err
	}
	return m, nil
}

// Validate enforces structural domain invariants on SSH Key Material.
func (m SSHKeyMaterial) Validate() error {
	if hasBlankBytes(m.PrivateKey) {
		return ErrEmptySSHPrivateKey
	}
	pub := strings.TrimSpace(m.PublicKey)
	if pub == "" || strings.ContainsAny(pub, "\r\n") {
		return ErrEmptySSHPublicKey
	}
	fp := strings.TrimSpace(m.Fingerprint)
	if !strings.HasPrefix(fp, sshFingerprintPrefix) || len(fp) <= len(sshFingerprintPrefix) || strings.ContainsAny(fp, "\r\n") {
		return ErrInvalidSSHFingerprint
	}
	return nil
}

// CheckSize reports whether the private key fits TextLimit and its passphrase fits LineLimit.
func (m SSHKeyMaterial) CheckSize() error {
	if err := TextLimit.Check(m.PrivateKey); err != nil {
		return err
	}
	return LineLimit.Check(m.Passphrase)
}

// Zero overwrites the private key and optional key passphrase buffers in memory.
func (m SSHKeyMaterial) Zero() {
	m.PrivateKey.Zero()
	m.Passphrase.Zero()
}

// DefaultIdentityFileName returns the ssh-keygen default identity filename for the algorithm named by the
// authorized_keys PublicKey line (e.g., "id_ed25519", "id_rsa", "id_ecdsa").
func (m SSHKeyMaterial) DefaultIdentityFileName() (string, error) {
	algo, _, _ := strings.Cut(strings.TrimSpace(m.PublicKey), " ")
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

// SSHKey is the Secret variant representing an SSH keypair credential: its SSH Key Material plus notes.
type SSHKey struct {
	SSHKeyMaterial
	Notes string
}

// NewSSHKey constructs an SSHKey Secret taking ownership of material, which is re-validated (and wiped on failure).
func NewSSHKey(material SSHKeyMaterial, notes string) (*SSHKey, error) {
	if err := material.Validate(); err != nil {
		material.Zero()
		return nil, err
	}
	return &SSHKey{SSHKeyMaterial: material, Notes: notes}, nil
}

// Kind returns KindSSHKey.
func (k *SSHKey) Kind() Kind {
	return KindSSHKey
}

// Validate enforces structural domain invariants on an SSHKey Secret.
func (k *SSHKey) Validate() error {
	if k == nil {
		return ErrEmptySSHPrivateKey
	}
	return k.SSHKeyMaterial.Validate()
}

// ReplaceKeyMaterial swaps in new SSH Key Material, taking ownership of it and immediately zeroing the outgoing
// buffers without retaining Rotation History. Material that fails validation is wiped and the key is left unchanged.
func (k *SSHKey) ReplaceKeyMaterial(material SSHKeyMaterial) error {
	if k == nil {
		material.Zero()
		return errors.New("ssh key secret is nil")
	}
	if err := material.Validate(); err != nil {
		material.Zero()
		return err
	}
	k.SSHKeyMaterial.Zero()
	k.SSHKeyMaterial = material
	return nil
}

// Zero overwrites the private key and optional key passphrase buffers in memory.
func (k *SSHKey) Zero() {
	if k == nil {
		return
	}
	k.SSHKeyMaterial.Zero()
}

// SSHKeyChange modifies an SSH Key: optional replacement SSH Key Material (without Rotation History) and notes.
type SSHKeyChange struct {
	NewMaterial *SSHKeyMaterial
	Notes       *string
}

// Kind returns KindSSHKey.
func (SSHKeyChange) Kind() Kind { return KindSSHKey }

// IsEmpty reports whether the change sets neither new material nor notes.
func (c SSHKeyChange) IsEmpty() bool { return c.NewMaterial == nil && c.Notes == nil }

// Zero wipes the replacement material's buffers.
func (c SSHKeyChange) Zero() {
	if c.NewMaterial != nil {
		c.NewMaterial.Zero()
	}
}

func (c SSHKeyChange) checkSize() error {
	if c.NewMaterial == nil {
		return nil
	}
	return c.NewMaterial.CheckSize()
}

func (c SSHKeyChange) applyTo(v Value, _ time.Time) error {
	k, ok := v.(*SSHKey)
	if !ok {
		return rejectMismatch(c, v)
	}
	if k == nil {
		c.Zero()
		return errors.New("ssh key secret is nil")
	}
	if c.NewMaterial != nil {
		if err := k.ReplaceKeyMaterial(*c.NewMaterial); err != nil {
			return err
		}
	}
	if c.Notes != nil {
		k.Notes = *c.Notes
	}
	return nil
}

// Fields lists the SSH Key's Secret Fields. Its public key is the Primary Field, so a single wanted value
// never defaults to the private key; only the private key and its passphrase are sensitive.
func (k *SSHKey) Fields(time.Time) FieldSet {
	return FieldSet{
		Fields: []Field{
			textField("public_key", "Public Key", k.PublicKey),
			textField("fingerprint", "Fingerprint", k.Fingerprint),
			sensitiveField("private_key", "Private Key", k.PrivateKey),
			sensitiveField("passphrase", "Passphrase", k.Passphrase),
			textField("notes", "Notes", k.Notes),
		},
		Primary: "public_key",
	}
}
