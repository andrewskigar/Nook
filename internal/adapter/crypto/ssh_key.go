package crypto

import (
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// GenerateEd25519 creates a fresh Ed25519 OpenSSH private key PEM (unencrypted when passphrase is nil/empty,
// or encrypted when passphrase is provided) and derives its authorized_keys public key line and SHA-256 fingerprint.
func (e *Envelope) GenerateEd25519(comment string, passphrase *secret.Bytes) (*secret.Bytes, string, string, error) {
	if e == nil || e.entropy == nil {
		return nil, "", "", errors.New("entropy source is required")
	}

	cleanComment := strings.TrimSpace(comment)
	if strings.ContainsAny(cleanComment, "\r\n") {
		return nil, "", "", errors.New("ssh key comment cannot contain newlines")
	}

	pub, priv, err := ed25519.GenerateKey(e.entropy)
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

// ParsePrivateKey validates an OpenSSH/PEM private key (Ed25519, RSA, or ECDSA), enforces strict PEM passphrase coupling,
// and derives its canonical authorized_keys public key line and SHA-256 fingerprint.
func (e *Envelope) ParsePrivateKey(privateKey, passphrase *secret.Bytes) (string, string, error) {
	if privateKey == nil || privateKey.Len() == 0 {
		return "", "", secret.ErrEmptySSHPrivateKey
	}

	pemBuf := privateKey.CloneBytes()
	defer clear(pemBuf)

	hasPassphrase := passphrase != nil && passphrase.Len() > 0

	rawKey, err := ssh.ParseRawPrivateKey(pemBuf)
	if err == nil {
		defer wipeParsedPrivateKey(rawKey)
		if hasPassphrase {
			return "", "", secret.ErrSSHPassphraseForbidden
		}
		return derivePublicAndFingerprint(rawKey)
	}

	var missingPassErr *ssh.PassphraseMissingError
	if errors.As(err, &missingPassErr) {
		if !hasPassphrase {
			return "", "", secret.ErrSSHPassphraseRequired
		}
		passBuf := passphrase.CloneBytes()
		defer clear(passBuf)

		decryptedKey, decErr := ssh.ParseRawPrivateKeyWithPassphrase(pemBuf, passBuf)
		if decErr != nil {
			return "", "", fmt.Errorf("%w: %w", secret.ErrInvalidSSHPassphrase, decErr)
		}
		defer wipeParsedPrivateKey(decryptedKey)
		return derivePublicAndFingerprint(decryptedKey)
	}

	return "", "", fmt.Errorf("%w: %w", secret.ErrInvalidSSHPrivateKey, err)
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
	}
}
