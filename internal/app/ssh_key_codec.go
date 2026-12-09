package app

import "github.com/andrewskigar/nook/internal/domain/secret"

// SSHKeyCodec is the narrow consumer-defined port isolating OpenSSH private key generation, PEM validation,
// passphrase verification, and public-key/fingerprint derivation from the pure-Go Domain core (ADR-0003).
type SSHKeyCodec interface {
	GenerateEd25519(comment string, passphrase *secret.Bytes) (privateKey *secret.Bytes, publicKey, fingerprint string, err error)
	ParsePrivateKey(privateKey, passphrase *secret.Bytes) (publicKey, fingerprint string, err error)
}
