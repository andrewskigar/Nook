# Nook Secret Kinds: Secure Note, API Token, and SSH Key

Status: ready-for-agent

## Problem Statement

Developers and security-conscious CLI users rely on Nook to protect external service passwords inside an offline encrypted Vault, but everyday terminal workflows involve more than username/password Logins. Users also manage sensitive freeform recovery data (such as backup codes, license keys, and private configuration notes), external service access tokens with scoped permissions and expiration dates, and SSH keypairs with passphrases and public fingerprints. Storing those non-Login secrets inside Login Entries forces awkward workarounds—inventing dummy passwords, cramming multi-line PEM blocks or token expiration dates into unstructured Login notes, losing safe clipboard defaults (risking accidental pasting of private SSH keys instead of public keys), and lacking metadata-only filtering by Secret kind.

## Solution

Nook extends its Entry model to support three additional typed Secret kinds alongside **Login** (`login`): **Secure Note** (`secure-note`), **API Token** (`api-token`), and **SSH Key** (`ssh-key`), while keeping every existing Vault 100% backward-compatible with zero SQLite table or format-version migrations.

Every Entry continues to pair uniform **Entry Metadata** (decrypted during browsing without touching Secrets) with a single typed **Secret** ciphertext. Users can filter listings by kind (`nook list --kind`), add Entries of any kind via `nook add --kind <kind>` (defaulting to `login` so existing workflows remain unchanged), supply multi-line secrets safely from files or standard input/terminal streams until EOF without ever writing temporary files to disk or passing secrets in command-line flags, update Entries with automatic kind inference and cross-kind flag validation, track 5-item **Rotation History** across both Logins and API Tokens, and generate or import OpenSSH keypairs with derived public keys, SHA-256 fingerprints, and safe public-key clipboard defaults.

## User Stories

1. As an existing Nook user, I want my v1 Vault and existing Login Entries to continue unlocking, listing, updating, and revealing Rotation History without migrating my Vault file, so that upgrading Nook is seamless and risk-free.
2. As a CLI user, I want `nook add <title>` without `--kind` to continue creating an Active Login Entry, so that existing habits and scripts remain 100% compatible.
3. As a CLI user, I want to filter `nook list` by `--kind` (`login`, `secure-note`, `api-token`, `ssh-key`) without decrypting any Secret ciphertexts, so that I can browse specific categories of Entries with minimal in-memory secret exposure.
4. As a CLI user, I want `nook list --kind` with an unknown kind value to fail immediately with a clear validation error rather than returning an empty table, so that typos are caught right away.
5. As a CLI user, I want to combine `nook get <selector> --clip` with `--field <field>`, so that I can copy any specific Entry Metadata or Secret field directly to my OS clipboard without exposing it in terminal scrollback.
6. As a user storing freeform sensitive text, I want to add a **Secure Note** Entry (`nook add <title> --kind secure-note`) containing multi-line encrypted content and optional tags, so that recovery codes and confidential notes are protected inside my Vault.
7. As a user managing Secure Notes, I want Nook to reject `username` and `url` fields when creating or updating a Secure Note Entry, so that freeform notes remain cleanly separated from service credentials.
8. As a user creating or updating a Secure Note, I want to supply multi-line note content via `--from-file` or via multi-line standard input / interactive terminal input terminated by EOF without Nook spawning external editors or creating plaintext temporary files on disk, so that secret text never leaks to swap files or unencrypted disk blocks.
9. As a user retrieving a Secure Note interactively, I want its content masked (`••••••••`) by default, with explicit options to reveal the full multi-line text (`--reveal`), copy it to the clipboard (`--clip`), print raw content for piping (`--field content`), or emit JSON (`--json`), so that shoulder-surfing is prevented by default.
10. As a user editing an Active Secure Note via `nook update`, I want new content to overwrite the previous content in place without retaining Rotation History, so that corrected or redacted notes do not linger in historical buffers.
11. As a developer working with external APIs, I want to add an **API Token** Entry (`nook add <title> --kind api-token`) storing the encrypted token value alongside optional identifier (`--username`), service endpoint (`--url`), tags, case-preserving scopes (`--scope`), expiration timestamp (`--expires-at`), and encrypted notes, so that programmatic credentials and their operational context live together safely.
12. As a developer adding or updating an API Token, I want to supply the token value via hidden terminal prompt or standard input while never passing the token in command-line arguments, so that bearer tokens never leak into shell history or process listings.
13. As a developer recording API Token scopes, I want scopes trimmed and deduplicated while preserving their original letter casing (for example `User.Read` vs `repo`), so that case-sensitive provider scopes are stored accurately.
14. As a developer setting an API Token's `--expires-at` timestamp, I want the CLI to accept RFC3339 timestamps, `YYYY-MM-DD` calendar dates, and relative durations (`30d`, `90d`, `24h`), including past dates when recording historical tokens, so that entering provider expiration policies is effortless.
15. As a developer retrieving an API Token via `nook get`, I want the token masked by default while scopes, expiration timestamp, and notes remain readable, and I want expired tokens clearly flagged as expired without blocking retrieval or clipboard copy, so that I am warned about stale tokens without ever being locked out of my own stored secret.
16. As a developer rotating an Active API Token's secret value via `nook update`, I want Nook to retain up to the 5 most recent previous token values with rotation timestamps in **Rotation History** (viewable via `nook get --history`), so that I can audit or roll back a failed deployment rotation.
17. As a developer rotating an API Token's secret value via `nook update` without specifying a new `--expires-at`, I want Nook to automatically clear the previous token instance's `ExpiresAt` timestamp while preserving existing scopes and notes, so that a freshly rotated token does not falsely inherit an expired date from its predecessor.
18. As a developer updating an API Token's metadata, notes, scopes (`--scope` or `--clear-scopes`), or expiration (`--expires-at` or `--clear-expires`) without changing the token value itself, I want Nook to update those fields cleanly without pushing a duplicate entry into Rotation History.
19. As a developer managing server and repository access, I want to add an **SSH Key** Entry (`nook add <title> --kind ssh-key`) either by generating a fresh Ed25519 OpenSSH keypair inline (`--generate`) or by importing an existing OpenSSH/PEM private key (Ed25519, RSA, or ECDSA) via `--from-file` or standard input, so that my SSH identities are backed up and manageable from my Vault.
20. As a developer generating an Ed25519 SSH Key inline, I want the generated OpenSSH private key to be unencrypted by default (relying on Vault encryption) with an optional key passphrase option to encrypt the OpenSSH PEM block itself and an optional `--comment` flag (defaulting to empty so no metadata leaks into the public key line unless requested), so that exported keys match my target security posture.
21. As a developer importing an existing OpenSSH/PEM private key, I want Nook to validate the private key cryptographically—requiring and storing the matching key passphrase when the PEM is encrypted, and rejecting a key passphrase when the PEM is unencrypted—and automatically derive and store the OpenSSH `authorized_keys` public key string and `SHA256:...` fingerprint, so that corrupt keys or mismatched passphrases can never enter my Vault.
22. As a developer retrieving an SSH Key via `nook get`, I want the derived public key, `SHA256:...` fingerprint, and notes displayed unmasked while the private key and optional key passphrase remain masked (`••••••••`) unless `--reveal`, `--field`, or `--json` is used, so that inspecting key identity never leaks private key material to terminal scrollback.
23. As a developer running `nook get <ssh-key> --clip`, I want Nook to copy the **public key** to the clipboard by default (while allowing `--clip --field passphrase` or `--clip --field private-key` explicitly), so that I never accidentally paste a private PEM block into a remote `authorized_keys` file or web form.
24. As a developer updating an Active SSH Key Entry via `nook update`, I want replacing or regenerating the private key to re-derive its public key and fingerprint and overwrite the previous key and passphrase in place without retaining Rotation History, while metadata-only or notes-only updates preserve the existing keypair untouched.
25. As a CLI user running `nook update <selector>`, I want Nook to automatically determine the Entry's Kind from its Entry Metadata, treat Entry Kind as immutable after creation, and reject any update flags that do not apply to that Entry's Kind with a descriptive error, so that invalid cross-kind mutations are caught cleanly.

## Implementation Decisions

- **Canonical Secret Kinds & Glossary Alignment**:
  - Supported `Kind` discriminators are `login`, `secure-note`, `api-token`, and `ssh-key`, corresponding strictly to **Login**, **Secure Note**, **API Token**, and **SSH Key** in the domain glossary.
  - An Entry's `Kind` is fixed at creation time and cannot be mutated via updates.
  - All four Secret kinds participate identically in the three-state Entry lifecycle (`Active`, `Archived`, `Trashed`, `Restore`, `Purge`): only `Active` Entries can be updated, `Active` and `Archived` Entries can be retrieved via `GetEntry`, and `Trashed` Entries block Secret retrieval and updates until Restored.
- **Uniform Entry Metadata & Wire Compatibility (respecting ADR-0001 and ADR-0002)**:
  - **Entry Metadata** keeps its uniform schema (`id`, `title`, `kind`, optional `username`, optional `primary_url`, normalized `tags`, `status`, `created_at`, `updated_at`) across all four Secret kinds. No SQLite table migration or Vault `FormatVersion` bump is required.
  - Domain validation on both Entry construction/rehydration and Entry updates enforces that `secure-note` Entries must have empty `Username` and empty `PrimaryURL`. `login`, `api-token`, and `ssh-key` Entries permit optional `Username` and `PrimaryURL`.
  - **Entry Metadata** `Filter` adds an optional `Kind` criterion validated against known Secret kinds so `ListEntries` filters in memory after decrypting only Entry Metadata blobs.
- **Shared Rotation History**:
  - The bounded 5-item credential history (`MaxRotationHistory = 5`) is generalized in the Domain layer as **Rotation History**, shared by **Login** and **API Token**.
  - Rotating a Login password or API Token value compares the candidate against the current value in constant time; if identical, no history item is pushed. Otherwise, the outgoing credential and UTC rotation timestamp are prepended, and any item evicted past 5 has its backing buffer zeroed via `clear()`.
  - To preserve full v1 Vault backward compatibility, `Login` Secret ciphertexts retain their existing JSON wire field names (`password`, `notes`, `history[].password`, `history[].rotated_at`), while `API Token` Secret ciphertexts serialize `token`, optional `scopes`, optional `expires_at`, optional `notes`, and `history` (`token`, `rotated_at`).
- **Typed Domain Secret Invariants & Zeroing**:
  - **Secure Note**: Holds non-empty multi-line `Content` in a zeroing byte container. `Zero()` wipes `Content`. Updates overwrite `Content` in place with no Rotation History.
  - **API Token**: Holds non-empty `Token` in a zeroing byte container, optional `Scopes` (trimmed of surrounding whitespace, empty entries dropped, deduplicated preserving first-seen order and exact letter casing), optional UTC `ExpiresAt`, optional `Notes`, and `Rotation History`. `Zero()` wipes `Token` and every historical token buffer. When an update rotates `Token` to a distinct value, `ExpiresAt` is cleared automatically unless the same update explicitly supplies a new `ExpiresAt`; updating `Token` to the identical byte sequence or updating only non-token fields preserves `ExpiresAt` unless explicitly modified or cleared.
  - **SSH Key**: Holds non-empty `PrivateKey` PEM bytes and optional `Passphrase` bytes in zeroing byte containers, non-empty derived OpenSSH `PublicKey` (`authorized_keys` line), non-empty `Fingerprint` (`SHA256:...`), and optional `Notes`. `Zero()` wipes both `PrivateKey` and `Passphrase`. Updates overwrite key material in place with no Rotation History.
- **Port-Isolated OpenSSH Cryptography (respecting ADR-0003)**:
  - The Domain layer retains zero external package dependencies.
  - The Application layer defines a narrow consumer-defined `SSHKeyCodec` port implemented by the Crypto adapter using `golang.org/x/crypto/ssh`:
    - Inline generation creates an Ed25519 keypair, marshaling the OpenSSH private key block either unencrypted (when no key passphrase is supplied) or encrypted via OpenSSH passphrase marshaling (when a key passphrase is supplied), applying the optional key comment (defaulting to empty), and formatting the `authorized_keys` public key string and `SHA256:...` fingerprint.
    - Import validation parses OpenSSH/PEM private keys across Ed25519, RSA, and ECDSA. It enforces strict PEM passphrase coupling: an unencrypted PEM accompanied by a non-empty passphrase fails validation, an encrypted PEM without a passphrase or with an incorrect passphrase fails validation, and valid keys derive their canonical `authorized_keys` public key (preserving any comment parsed from the OpenSSH block if present) and `SHA256:...` fingerprint.
  - When decrypting an already-persisted `SSH Key` Entry from an authenticated Vault Secret ciphertext, the Crypto adapter rehydrates the Domain `SSH Key` directly from stored `private_key`, optional `passphrase`, `public_key`, `fingerprint`, and `notes` fields without re-running `bcrypt_pbkdf` PEM decryption on reads.
- **Unified Application Actions**:
  - `AddEntry` and `UpdateEntry` remain single unified Actions on the composite `Actions` surface rather than splitting into per-kind Action structs.
  - `AddEntryInput` specifies target `Kind` (defaulting to `login` when omitted by callers for backward compatibility), common Entry Metadata fields, and typed per-kind secret/generation inputs.
  - `UpdateEntryInput` carries selector, optional common Entry Metadata patch pointers, and optional per-kind update fields. `UpdateEntry` unlocks/queries Entry Metadata once, checks that the Entry is `Active`, verifies that every requested modification is valid for the Entry's existing `Kind` (failing atomically with a kind-mismatch or domain invariant error before mutating state if invalid), decrypts the Secret, applies the update, and persists both ciphertexts atomically.
- **CLI Adapter Ergonomics & Secret Hygiene**:
  - Plaintext secrets (`password`, `content`, `token`, `private-key`, `passphrase`, and `Master Password`) are never accepted via command-line flags.
  - Multi-line secret inputs (`Secure Note` content and imported `SSH Key` PEM private keys) are read via `--from-file <path>` or via multi-line standard input / interactive terminal read until EOF, wiping temporary read buffers after wrapping in zeroing secret bytes and never creating temporary files or invoking `$EDITOR`.
  - When scripting non-interactively with `--master-password-stdin`, `--from-file` allows supplying multi-line PEM or note content cleanly without colliding with single-line Master Password (and optional `--passphrase-stdin`) reads on standard input; when multi-line secret content itself is read from standard input after single-line stdin credentials, the shared buffered reader consumes the credential line(s) first and reads the remaining bytes until EOF as the multi-line secret.
  - `nook add` adds `--kind` (`login` default), `--from-file`, `--secret-stdin` (alongside existing `--password-stdin`), `--scope` (repeatable), `--expires-at` (accepting RFC3339, `YYYY-MM-DD` normalized to `00:00:00Z` UTC, and relative positive durations using `h` or `d` units against the injected clock, permitting past timestamps), `--comment` (for `ssh-key --generate`), `--prompt-passphrase`, and `--passphrase-stdin`. Flags inapplicable to the chosen `--kind` fail fast before prompting.
  - `nook update` adds `--from-file`, `--secret-stdin`, `--prompt-secret` (retaining `-P` / `--prompt-password` compatibility), `--scope`, `--clear-scopes`, `--expires-at`, `--clear-expires`, `--comment`, `--prompt-passphrase`, `--passphrase-stdin`, and `--clear-passphrase` (when importing/generating an unencrypted SSH key). Supplying flags incompatible with the resolved Entry's `Kind` fails cleanly.
  - `nook list` adds `--kind <kind>`.
  - `nook get` dispatches formatting, field extraction, clipboard copy, and JSON serialization across all four kinds:
    - `--history` is valid on `login` and `api-token`, and rejected with a clear kind error on `secure-note` and `ssh-key`.
    - `--clip` and `--field <field>` may now be combined (`--clip --field <field>`) to copy any supported field directly to the clipboard without printing to stdout; standalone `--clip` copies `password` for `login`, `content` for `secure-note`, `token` for `api-token`, and `public-key` for `ssh-key`.
    - Supported `--field` names include common metadata (`id`, `short-id`, `title`, `kind`, `status`, `username`, `url`, `tags`) plus kind-specific fields (`password`, `notes` on `login`; `content` on `secure-note`; `token`, `scopes`, `expires-at`, `notes` on `api-token`; `private-key`, `passphrase`, `public-key`, `fingerprint`, `notes` on `ssh-key`).
    - Human summary output masks `password`, `content`, `token`, `private-key`, `passphrase`, and `Rotation History` values as `••••••••` unless `--reveal` is passed, while showing `Scopes`, `ExpiresAt` (annotated with `[EXPIRED]` when `now >= ExpiresAt`), `PublicKey`, `Fingerprint`, and `Notes` unmasked.

## Testing Decisions

- **What Makes a Good Test**:
  - Tests verify observable behavior, domain invariants, persisted ciphertext opacity, wire compatibility, and error outcomes across public module boundaries—never private struct internals or mock invocation counts.
  - Real deterministic implementations (real pure-Go SQLite Vault files, real Argon2id/HKDF/XChaCha20-Poly1305 envelope encryption with fast test Argon2 parameters, real OpenSSH key generation and PEM parsing, and an injected deterministic clock) are used instead of mocks wherever in-process execution is deterministic. Fakes are restricted strictly to hardware/OS boundaries (Passkey authenticator, interactive terminal prompter, OS clipboard, and standard I/O buffers).
- **Modules & Seams Under Test**:
  - **Primary Seam — Application Actions + Crypto + SQLite Integration** (extending existing Action integration test prior art):
    - Verifies `AddEntry`, `GetEntry`, `UpdateEntry`, `ListEntries`, and lifecycle transitions (`ArchiveEntry`, `DeleteEntry`, `RestoreEntry`, `PurgeEntries`) across `login`, `secure-note`, `api-token`, and `ssh-key` against real temporary `.nook` SQLite Vaults.
    - Verifies backward-compatible decryption of v1 `Login` ciphertexts, raw SQLite inspection confirming zero plaintext leaks of notes/tokens/scopes/private keys/fingerprints on disk, and AEAD tamper rejection when Metadata or Secret blobs are modified or swapped across Entry kinds.
    - Verifies `API Token` 5-item Rotation History, constant-time no-op on identical token updates, and automatic clearing of `ExpiresAt` when rotating a token value without a new expiration.
    - Verifies `SSH Key` inline Ed25519 generation (with and without key passphrase and comment), RSA/ECDSA/Ed25519 OpenSSH/PEM import validation, strict PEM passphrase coupling rejections, and public-key/fingerprint re-derivation on key replacement.
  - **CLI Driving Adapter Seam** (extending existing CLI test harness prior art):
    - Tests `nook add`, `nook get`, `nook update`, and `nook list` end-to-end through `Execute` with injected streams, fake prompter, and fake clipboard.
    - Verifies `--kind` filtering and unknown-kind errors, `--from-file` and multi-line stdin EOF reading alongside `--master-password-stdin`, `--expires-at` date/RFC3339/relative-duration parsing and `[EXPIRED]` rendering, default secret masking vs `--reveal`, safe per-kind `--clip` defaults (`public-key` for `ssh-key`) and `--clip --field <field>`, and rejection of cross-kind flags on `add` and `update`.
  - **Pure Domain Unit Seam** (extending existing `domain/secret` and `domain/entry` unit test prior art):
    - Fast unit tests for shared 5-item `Rotation History` bounding and buffer zeroing, `Secure Note` rejection of `Username` and `PrimaryURL`, case-preserving `Scopes` normalization, `SSH Key` validation/zeroing, and Entry Metadata `Kind` filtering.

## Out of Scope

- **TOTP** Secret kind, `otpauth://` URI parsing, or live RFC 6238 one-time code calculation.
- Client-side random token generation (`--generate`) for **API Token** Entries (API tokens are issued by external services).
- Spawning `$VISUAL` or `$EDITOR` via temporary plaintext files on disk for editing multi-line secrets.
- Re-encrypting or stripping the passphrase of an imported SSH private key PEM in place without supplying or generating a new key.
- Changing an existing Entry's `Kind` after creation.
- Built-in `ssh-agent` socket daemon or PKCS#11 provider integration.
- Exposing `ExpiresAt` or `Fingerprint` inside **Entry Metadata** (`nook list` table columns remain uniform across all kinds).

## Further Notes

- Ubiquitous language across types, errors, CLI help text, and tests must strictly follow the domain glossary (notably **Secure Note**, **API Token**, **SSH Key**, and **Rotation History**).
- Architectural boundaries must uphold ADR-0001 (multi-slot envelope and split Entry Metadata / Secret ciphertexts), ADR-0002 (pure-Go SQLite storing opaque AEAD blobs), and ADR-0003 (port-isolated OpenSSH key parsing and generation keeping the Domain layer free of external dependencies).
