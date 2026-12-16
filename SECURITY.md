# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch and the most recent tagged release.

| Version | Supported |
| :--- | :--- |
| `main` / latest | Yes |
| Older snapshots | No |

## Threat Model & Cryptographic Design

Nook is an offline, local-first password and secret manager:

- **Envelope Cryptography**: Each Vault generates a random 256-bit **Vault Key** wrapped per credential inside independent **Key Slots** (`Argon2id` + `HKDF-SHA256` + `XChaCha20-Poly1305` for Master Passwords; FIDO2 `hmac-secret` / WebAuthn PRF + `HKDF-SHA256` + `XChaCha20-Poly1305` for Passkeys). Key Slot validation enforces both minimum and maximum bounds on Argon2id cost/salt parameters and Passkey AAD fields before KDF or AEAD execution, preventing resource-exhaustion or length-truncation issues from crafted Vault files. Note that `nook key change-password` re-wraps the existing 256-bit Vault Key in O(1) without re-encrypting Entries (so enrolled Passkeys remain valid); if an attacker obtained both a copy of your `.nook` file and your old Master Password, migrate your secrets into a freshly initialized Vault instead of only rotating the password.
- **Vault File Permissions & Deletion Hygiene**: New Vault files and newly created Vault directories are created exclusively with owner-only permissions from creation via `internal/adapter/ownerfs` (Unix mode `0600`/`0700` pinned against umask; Windows protected DACL granting only the current user, SYSTEM, and Administrators, with object/container inheritance on newly created Vault directories). SQLite sessions enable `PRAGMA secure_delete = ON` so deleted/overwritten rows are zeroed on disk, and destructive key-slot or purge operations trigger a best-effort `PRAGMA wal_checkpoint(TRUNCATE)` so removed slots and purged ciphertexts do not linger in `-wal` files.
- **Split Metadata & Secret Ciphertexts**: Entry Metadata and Entry Secrets are encrypted under separate HKDF-SHA256 subkeys with Associated Data binding `VaultID || EntryID || BlobKind || FormatVersion` so browsing (`nook list`), selector disambiguation, lifecycle transitions, and metadata-only updates never decrypt Secret payloads into memory and cross-entry ciphertext swaps fail AEAD authentication. Unlocked `VaultSession` and `EntryCipher` handles synchronize concurrent operations against `Close()`/`Zero()`.
- **CLI & Memory Hygiene**: Plaintext passwords, tokens, Secure Note bodies, and SSH keys are never accepted via command-line flags (`os.Args`), and both single-line and multi-line interactive terminal prompts disable terminal echo so pasted secrets stay out of terminal scrollback (note that the optional `--notes` flag is a standard CLI flag recorded by shell history—store sensitive freeform text in a Secure Note instead). `nook init` and `nook key change-password` warn on stderr when a new Master Password is shorter than 12 characters. Interactive `nook get` masks sensitive fields by default (masked output never materialises the secret as a string), `nook get <ssh-key> --clip` defaults to copying the public key rather than the private key, and sensitive byte containers (`*secret.Bytes`, unwrapped Vault Keys, and HKDF subkeys) overwrite backing memory via `clear()` on cleanup. Secret values are encoded to and decoded from the plaintext Entry format directly from and into `*secret.Bytes`, never through immutable Go strings, and the decrypted plaintext is wiped once decoded. Transient copies inside the Go standard library's JSON encoder buffers remain possible; inspecting process memory is out of scope (below).
- **SSH Key Export**: `nook ssh export` is the one command that deliberately writes a Secret to disk. The private key is written exactly as stored, so a key protected by a key passphrase stays encrypted (no decrypt option exists). The file is created owner-only in the create call itself: Unix mode `0600`, or on Windows a protected DACL (inheritance disabled) granting only the current user, SYSTEM, and Administrators. It is never briefly readable by other local users. Targets are created exclusively (`O_EXCL` / `CREATE_NEW`), so existing identities are never silently overwritten, even by a file created between the existence check and the write. `--force` replaces files only by renaming fully written, already-protected temporary files into place. Key material is never printed to stdout or stderr, and the in-memory copy is zeroed after writing.
- **Hardened Clipboard**: Sensitive clipboard writes (`nook generate --clip` and sensitive Secret Fields via `nook get --clip`) attach Windows Win32 concealment formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, and `CanUploadToCloudClipboard = 0`) without `cgo` so copied secrets stay out of `Win+V` Clipboard History and Cloud Clipboard, while non-sensitive fields (`username`, `url`, SSH `public_key`) retain standard clipboard behavior. Opt-in `--clear-after <duration>` closes the Vault Session and zeros decrypted Entry buffers before waiting in the foreground, clearing the clipboard only if unchanged (checked via `GetClipboardSequenceNumber()` on Windows without reading plaintext back, or SHA-256 digest comparison on Unix). macOS/Linux OS-level pasteboard concealment is not enabled because it requires `cgo`/platform bindings outside Nook's pure-Go invariant.
- **Isolated `nook run` Execution**: `nook run` resolves whole-value `nook://<selector>[/<field>]` Secret References against Active Entries only (rejecting Archived and Trashed Entries), closes the Vault Session and wipes the Vault Key before spawning the child process, and masks resolved sensitive Secret Fields as `[REDACTED]` across child stdout and stderr by default (`--no-masking` opts into direct TTY passthrough). See ADR-0004.

### Out of Scope

- Active compromise of the local operating system kernel or user session (for example, a root/administrator attacker or local malware inspecting process memory, keystrokes, or clipboard contents while a command is unlocked).
- Weak user-chosen Master Passwords susceptible to offline brute-force when an attacker obtains a copy of the `.nook` Vault file.
- Identity files after SSH Key Export. Once written, a private key file is protected only by file permissions and, if set, its own key passphrase, no longer by the Vault. Backups, sync tools, or later permission changes that copy or expose it are outside Nook's control. Use a key passphrase for keys you export to shared or synced machines.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for suspected security vulnerabilities.**

Instead, report security issues privately using [GitHub Private Vulnerability Reporting](https://github.com/andrewskigar/nook/security/advisories/new).

When reporting, please include:

1. Affected commit hash, tag, Go version, and operating system.
2. A clear description of the vulnerability and its security impact (for example, AEAD bypass, plaintext disk leakage, or secret exposure via CLI arguments/logs).
3. Minimal reproduction steps or a proof-of-concept test case.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
