package app

import (
	"errors"
	"io"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// LoginPasswordSource says where a Login password comes from: exactly one of ExplicitPassword or GeneratedPassword.
type LoginPasswordSource interface {
	acquirePassword(entropy io.Reader) (*secret.Bytes, error)
	zero()
}

// ExplicitPassword supplies a Login password typed or piped in by the user.
type ExplicitPassword struct {
	Value *secret.Bytes
}

func (p ExplicitPassword) acquirePassword(io.Reader) (*secret.Bytes, error) {
	if p.Value == nil || p.Value.Len() == 0 {
		return nil, secret.ErrEmptyLoginPassword
	}
	return p.Value.Take(), nil
}

func (p ExplicitPassword) zero() {
	p.Value.Zero()
}

// GeneratedPassword supplies a Login password freshly generated from a Password Policy.
type GeneratedPassword struct {
	Policy secret.PasswordPolicy
}

func (p GeneratedPassword) acquirePassword(entropy io.Reader) (*secret.Bytes, error) {
	return p.Policy.Generate(entropy)
}

func (GeneratedPassword) zero() {}

// acquireLoginPassword turns a source into a caller-owned Login password; a missing source is an empty password.
func acquireLoginPassword(entropy io.Reader, src LoginPasswordSource) (*secret.Bytes, error) {
	if src == nil {
		return nil, secret.ErrEmptyLoginPassword
	}
	return src.acquirePassword(entropy)
}

// SSHKeySource says where SSH Key Material comes from: exactly one of GenerateSSHKey or ImportSSHKey.
type SSHKeySource interface {
	acquireSSHKeyMaterial(codec SSHKeyCodec) (secret.SSHKeyMaterial, error)
	zero()
}

// GenerateSSHKey asks for a new Ed25519 key, optionally commented and encrypted with a key passphrase.
type GenerateSSHKey struct {
	Comment    string
	Passphrase *secret.Bytes
}

func (g GenerateSSHKey) acquireSSHKeyMaterial(codec SSHKeyCodec) (secret.SSHKeyMaterial, error) {
	privateKey, publicKey, fingerprint, err := codec.GenerateEd25519(g.Comment, g.Passphrase)
	if err != nil {
		return secret.SSHKeyMaterial{}, err
	}
	return secret.NewSSHKeyMaterial(privateKey, g.Passphrase.Take(), publicKey, fingerprint)
}

func (g GenerateSSHKey) zero() {
	g.Passphrase.Zero()
}

// ImportSSHKey supplies an existing OpenSSH or PEM private key, with its key passphrase when it is encrypted.
// When Passphrase is empty and the key requires a passphrase, RequestPassphrase (if set) is invoked once to supply
// it without retrying the enclosing operation; ImportSSHKey zeroes the returned buffer before returning.
type ImportSSHKey struct {
	PrivateKey        *secret.Bytes
	Passphrase        *secret.Bytes
	RequestPassphrase func() (*secret.Bytes, error)
}

func (i ImportSSHKey) acquireSSHKeyMaterial(codec SSHKeyCodec) (secret.SSHKeyMaterial, error) {
	if i.PrivateKey == nil || i.PrivateKey.Len() == 0 {
		return secret.SSHKeyMaterial{}, secret.ErrEmptySSHPrivateKey
	}
	pass := i.Passphrase
	publicKey, fingerprint, err := codec.ParsePrivateKey(i.PrivateKey, pass)
	if errors.Is(err, secret.ErrSSHPassphraseRequired) && (pass == nil || pass.Len() == 0) && i.RequestPassphrase != nil {
		prompted, pErr := i.RequestPassphrase()
		if pErr != nil {
			return secret.SSHKeyMaterial{}, pErr
		}
		defer prompted.Zero()
		pass = prompted
		publicKey, fingerprint, err = codec.ParsePrivateKey(i.PrivateKey, pass)
	}
	if err != nil {
		return secret.SSHKeyMaterial{}, err
	}
	return secret.NewSSHKeyMaterial(i.PrivateKey.Take(), pass.Take(), publicKey, fingerprint)
}

func (i ImportSSHKey) zero() {
	i.PrivateKey.Zero()
	i.Passphrase.Zero()
}

// acquireSSHKeyMaterial turns a source into caller-owned SSH Key Material, leaving the source's buffers to the caller.
func acquireSSHKeyMaterial(codec SSHKeyCodec, src SSHKeySource) (secret.SSHKeyMaterial, error) {
	if src == nil {
		return secret.SSHKeyMaterial{}, secret.ErrEmptySSHPrivateKey
	}
	if codec == nil {
		return secret.SSHKeyMaterial{}, errors.New("ssh key codec is not configured")
	}
	return src.acquireSSHKeyMaterial(codec)
}

// acquirers carries the ports a Secret input may need to obtain its credential: entropy for generated passwords
// and the SSHKeyCodec for SSH Key Material.
type acquirers struct {
	entropy  io.Reader
	sshCodec SSHKeyCodec
}

// SSHKeyCodec is the narrow consumer-defined port isolating OpenSSH private key parsing and generation (ADR-0003).
type SSHKeyCodec interface {
	GenerateEd25519(comment string, passphrase *secret.Bytes) (privateKey *secret.Bytes, publicKey, fingerprint string, err error)
	ParsePrivateKey(privateKey, passphrase *secret.Bytes) (publicKey, fingerprint string, err error)
}
