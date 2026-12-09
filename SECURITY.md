# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch and the most recent tagged release.

| Version | Supported |
| :--- | :--- |
| `main` / latest | Yes |
| Older snapshots | No |

## Threat Model & Cryptographic Design

Nook is an offline, local-first password and secret manager:

- **Envelope Cryptography**: Each Vault generates a random 256-bit **Vault Key** wrapped per credential inside independent **Key Slots** (`Argon2id` + `HKDF-SHA256` + `XChaCha20-Poly1305` for Master Passwords; FIDO2 `hmac-secret` / WebAuthn PRF + `HKDF-SHA256` + `XChaCha20-Poly1305` for Passkeys).
- **Split Metadata & Secret Ciphertexts**: Entry Metadata and Entry Secrets are encrypted under separate HKDF-SHA256 subkeys with Associated Data binding `VaultID || EntryID || BlobKind || FormatVersion` so browsing (`nook list`) and selector disambiguation never decrypt Secret payloads into memory and cross-entry ciphertext swaps fail AEAD authentication.
- **CLI & Memory Hygiene**: Plaintext secrets are never accepted via command-line flags (`os.Args`), interactive `nook get` masks sensitive fields by default, `nook get <ssh-key> --clip` defaults to copying the public key rather than the private key, and sensitive byte containers (`*secret.Bytes`, unwrapped Vault Keys, and HKDF subkeys) overwrite backing memory via `clear()` on cleanup.

### Out of Scope

- Active compromise of the local operating system kernel or user session (for example, a root/administrator attacker or local malware inspecting process memory, keystrokes, or clipboard contents while a command is unlocked).
- Weak user-chosen Master Passwords susceptible to offline brute-force when an attacker obtains a copy of the `.nook` Vault file.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for suspected security vulnerabilities.**

Instead, report security issues privately using [GitHub Private Vulnerability Reporting](https://github.com/andrewskigar/nook/security/advisories/new).

When reporting, please include:

1. Affected commit hash, tag, Go version, and operating system.
2. A clear description of the vulnerability and its security impact (for example, AEAD bypass, plaintext disk leakage, or secret exposure via CLI arguments/logs).
3. Minimal reproduction steps or a proof-of-concept test case.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
