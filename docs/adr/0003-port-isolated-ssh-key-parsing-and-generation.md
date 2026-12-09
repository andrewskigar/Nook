# Isolate OpenSSH key parsing and generation behind an application port

Nook keeps `internal/domain` strictly free of external dependencies while delegating OpenSSH private key generation, PEM validation, `bcrypt_pbkdf` passphrase encryption/decryption, public key formatting, and SHA-256 fingerprint derivation to `internal/adapter/crypto` via a narrow consumer-defined port in `internal/app`. `secret.SSHKey` enforces structural domain invariants and zeroing semantics on validated key material without importing `golang.org/x/crypto/ssh` into the domain core.

## Considered Options

- **Importing `golang.org/x/crypto/ssh` directly in `internal/domain/secret`**: rejected because it breaks the zero-external-dependency invariant of `internal/domain` and couples pure domain types to third-party cryptographic wire codecs.
- **Re-implementing `openssh-key-v1` wire encoding and `bcrypt_pbkdf` in `internal/domain` using Go stdlib**: rejected because hand-rolling non-trivial cryptographic key parsers and KDFs increases security risk when `golang.org/x/crypto/ssh` is already vetted and present in `go.mod`.

## Consequences

- Constructing or rotating a `secret.SSHKey` flows through the `internal/app` port to parse or generate the OpenSSH PEM, verify any key passphrase coupling, and derive the `authorized_keys` public key and `SHA256:...` fingerprint before constructing the domain value.
- Rehydrating an already-persisted `SSHKey` from an authenticated Vault Secret ciphertext constructs `secret.SSHKey` directly from its stored fields without re-running `bcrypt_pbkdf` decryption on every read.
