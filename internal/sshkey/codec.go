// Package sshkey generates and parses OpenSSH private keys behind app.SSHKeyCodec, keeping golang.org/x/crypto/ssh
// out of the domain (ADR-0003).
package sshkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const minRSAKeyBits = 2048

// Codec implements app.SSHKeyCodec using golang.org/x/crypto/ssh.
type Codec struct {
	entropy io.Reader
}

var _ app.SSHKeyCodec = (*Codec)(nil)

// NewCodec constructs an OpenSSH key codec backed by entropy for Ed25519 key generation.
func NewCodec(entropy io.Reader) *Codec {
	return &Codec{entropy: entropy}
}

// GenerateEd25519 creates a fresh Ed25519 OpenSSH private key PEM (unencrypted when passphrase is nil/empty,
// or encrypted when passphrase is provided) and derives its authorized_keys public key line and SHA-256 fingerprint.
func (c *Codec) GenerateEd25519(comment string, passphrase *secret.Bytes) (*secret.Bytes, string, string, error) {
	if c == nil || c.entropy == nil {
		return nil, "", "", errors.New("entropy source is required")
	}

	cleanComment := strings.TrimSpace(comment)
	if strings.ContainsAny(cleanComment, "\r\n") {
		return nil, "", "", errors.New("ssh key comment cannot contain newlines")
	}

	pub, priv, err := ed25519.GenerateKey(c.entropy)
	if err != nil {
		return nil, "", "", fmt.Errorf("generate ed25519 ssh keypair: %w", err)
	}
	defer clear(priv)

	var block *pem.Block
	if passphrase != nil && passphrase.Len() > 0 {
		passBuf := passphrase.CloneBytes()
		defer clear(passBuf)
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, cleanComment, passBuf)
	} else {
		block, err = ssh.MarshalPrivateKey(priv, cleanComment)
	}
	if err != nil {
		return nil, "", "", fmt.Errorf("marshal openssh private key: %w", err)
	}

	pemBytes := pem.EncodeToMemory(block)
	clear(block.Bytes)

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		clear(pemBytes)
		return nil, "", "", fmt.Errorf("derive openssh public key: %w", err)
	}

	pubLine := formatAuthorizedKey(sshPub, cleanComment)
	fp := ssh.FingerprintSHA256(sshPub)
	return takeTrimmedPEM(pemBytes), pubLine, fp, nil
}

// ParsePrivateKey validates a single-block OpenSSH/PEM private key (Ed25519, RSA >= 2048-bit, or ECDSA),
// rejects trailing PEM garbage, enforces strict PEM passphrase coupling, wipes all parsed private key material,
// and derives its canonical authorized_keys public key line and SHA-256 fingerprint.
func (*Codec) ParsePrivateKey(privateKey, passphrase *secret.Bytes) (string, string, error) {
	if privateKey == nil || privateKey.Len() == 0 {
		return "", "", secret.ErrEmptySSHPrivateKey
	}

	pemBuf := privateKey.CloneBytes()
	defer clear(pemBuf)

	block, rest := pem.Decode(pemBuf)
	if block == nil {
		return "", "", fmt.Errorf("%w: no PEM block found", secret.ErrInvalidSSHPrivateKey)
	}
	clear(block.Bytes)
	if len(bytes.TrimSpace(rest)) != 0 {
		return "", "", fmt.Errorf("%w: unexpected trailing data after PEM block", secret.ErrInvalidSSHPrivateKey)
	}

	hasPassphrase := passphrase != nil && passphrase.Len() > 0

	rawKey, err := ssh.ParseRawPrivateKey(pemBuf)
	if err == nil {
		defer wipeParsedPrivateKey(rawKey)
		if hasPassphrase {
			return "", "", secret.ErrSSHPassphraseForbidden
		}
		if err := validateParsedSSHKey(rawKey); err != nil {
			return "", "", err
		}
		return derivePublicAndFingerprint(rawKey)
	}

	if _, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		if !hasPassphrase {
			return "", "", secret.ErrSSHPassphraseRequired
		}
		passBuf := passphrase.CloneBytes()
		defer clear(passBuf)

		decryptedKey, decErr := ssh.ParseRawPrivateKeyWithPassphrase(pemBuf, passBuf)
		if decErr != nil {
			if errors.Is(decErr, x509.IncorrectPasswordError) {
				return "", "", fmt.Errorf("%w: %w", secret.ErrInvalidSSHPassphrase, decErr)
			}
			return "", "", fmt.Errorf("%w: %w", secret.ErrInvalidSSHPrivateKey, decErr)
		}
		defer wipeParsedPrivateKey(decryptedKey)
		if err := validateParsedSSHKey(decryptedKey); err != nil {
			return "", "", err
		}
		return derivePublicAndFingerprint(decryptedKey)
	}

	return "", "", fmt.Errorf("%w: %w", secret.ErrInvalidSSHPrivateKey, err)
}

func validateParsedSSHKey(rawKey any) error {
	switch k := rawKey.(type) {
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return fmt.Errorf("%w: invalid ed25519 private key size", secret.ErrInvalidSSHPrivateKey)
		}
		return nil
	case *ed25519.PrivateKey:
		if k == nil || len(*k) != ed25519.PrivateKeySize {
			return fmt.Errorf("%w: invalid ed25519 private key size", secret.ErrInvalidSSHPrivateKey)
		}
		return nil
	case *rsa.PrivateKey:
		if k == nil || k.N == nil || k.N.BitLen() < minRSAKeyBits {
			return fmt.Errorf("%w: RSA key must be at least %d bits", secret.ErrInvalidSSHPrivateKey, minRSAKeyBits)
		}
		return nil
	case *ecdsa.PrivateKey:
		if k == nil {
			return fmt.Errorf("%w: nil ECDSA key", secret.ErrInvalidSSHPrivateKey)
		}
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		default:
			return fmt.Errorf("%w: unsupported ECDSA curve", secret.ErrInvalidSSHPrivateKey)
		}
	default:
		return fmt.Errorf("%w: unsupported key algorithm %T (supported: Ed25519, RSA >= 2048-bit, ECDSA)", secret.ErrInvalidSSHPrivateKey, rawKey)
	}
}

func derivePublicAndFingerprint(rawKey any) (string, string, error) {
	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", secret.ErrInvalidSSHPrivateKey, err)
	}
	pub := signer.PublicKey()
	return formatAuthorizedKey(pub, ""), ssh.FingerprintSHA256(pub), nil
}

func formatAuthorizedKey(pub ssh.PublicKey, comment string) string {
	base := strings.TrimRight(string(ssh.MarshalAuthorizedKey(pub)), "\r\n")
	if comment != "" {
		return base + " " + comment
	}
	return base
}

func takeTrimmedPEM(raw []byte) *secret.Bytes {
	n := len(raw)
	if n > 0 && raw[n-1] == '\n' {
		n--
	}
	if n > 0 && raw[n-1] == '\r' {
		n--
	}
	clear(raw[n:])
	return secret.TakeBytes(raw[:n])
}

func wipeParsedPrivateKey(raw any) {
	switch k := raw.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		if k != nil {
			clear(*k)
		}
	case *rsa.PrivateKey:
		if k == nil {
			return
		}
		wipeBigInt(k.D)
		for _, p := range k.Primes {
			wipeBigInt(p)
		}
		wipeBigInt(k.Precomputed.Dp)
		wipeBigInt(k.Precomputed.Dq)
		wipeBigInt(k.Precomputed.Qinv)
		//nolint:staticcheck // Wipe multi-prime RSA CRT values if populated by x/crypto/ssh before discarding k.
		for i := range k.Precomputed.CRTValues {
			wipeBigInt(k.Precomputed.CRTValues[i].Exp)
			wipeBigInt(k.Precomputed.CRTValues[i].Coeff)
			wipeBigInt(k.Precomputed.CRTValues[i].R)
		}
	case *ecdsa.PrivateKey:
		if k != nil {
			//nolint:staticcheck // Wipe the raw private scalar populated by x/crypto/ssh before discarding k.
			wipeBigInt(k.D)
		}
	}
}

func wipeBigInt(n *big.Int) {
	if n == nil {
		return
	}
	clear(n.Bits())
}
