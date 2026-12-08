# Nook v1: Local-First CLI Password Manager

Status: ready-for-agent

## Problem Statement

Developers and security-conscious users need a fast, local-first password manager that protects sensitive secrets offline using modern authenticated cryptography, supports unlocking via either a memorized Master Password or a hardware/platform Passkey without trusting third-party cloud servers, and keeps daily terminal workflows free from accidental secret exposure in shell history, process lists, or terminal scrollback. At the same time, the core domain and application logic must remain completely decoupled from the terminal interface so future Web Service or Desktop GUI driving adapters and new Secret types can be added without rewriting core rules or migrating Vault formats.

## Solution

Nook v1 delivers a pure-Go (Go 1.27, zero-`cgo`) command-line password manager built around Domain-Driven Design, Hexagonal Ports and Adapters, and single-purpose Usecase Actions wired via explicit Go struct composition.

A user initializes a single portable SQLite-backed Vault protected by Multi-Slot Envelope Encryption: a random 256-bit Vault Key is wrapped independently in Key Slots bound to a Master Password (via Argon2id) and optional Passkeys (via FIDO2 `hmac-secret` / WebAuthn PRF). Separate HKDF subkeys encrypt Entry Metadata and Secret contents as independent XChaCha20-Poly1305 ciphertexts bound with Associated Data, allowing users to list and search Entries without ever decrypting passwords into memory. Nook supports full Login management (`add`, `get`, `list`, `update`), a three-state Entry lifecycle (`Active`, `Archived`, `Trashed`) with `Restore` and explicit `Purge`, bounded Password History on rotation, Key Slot management with lockout prevention, and standalone or inline generation of random character passwords and multi-word Passphrases governed by a Password Policy.

## User Stories

1. As a CLI user, I want to generate a cryptographically random character password without initializing or unlocking a Vault, so that I can quickly create strong secrets for ad-hoc use.
2. As a CLI user, I want to customize character password generation length, enabled character classes (uppercase, lowercase, digits, symbols), and exclusion of visually ambiguous characters under a validated Password Policy, so that generated secrets satisfy target service rules without sacrificing entropy.
3. As a CLI user, I want to generate a multi-word Passphrase with a configurable word count and separator without unlocking a Vault, so that I can create memorable high-entropy secrets when needed.
4. As a CLI user, I want to copy a newly generated secret directly to my OS clipboard or print it raw for piping, so that I can use it immediately without exposing it in terminal scrollback unless requested.
5. As a new user, I want to initialize a Vault secured by a Master Password entered via a hidden terminal prompt or standard input, so that my Vault Key is created and wrapped without my Master Password ever appearing in command-line flags or shell history.
6. As a user managing backups or multiple environments, I want to override the default OS Vault location via a CLI flag or environment variable, so that I can target a specific Vault file when needed while keeping everyday commands flag-free.
7. As a user, I want Vault initialization to refuse overwriting an existing Vault file, so that I cannot accidentally destroy an existing Vault.
8. As a user with a FIDO2 authenticator or platform Windows Hello, I want the option to enroll a Passkey Key Slot during Vault initialization or afterward, so that I can unlock my Vault without typing my Master Password on every sensitive lookup.
9. As a user, I want to unlock my Vault with my Master Password by default in terminal sessions, so that terminal and scripted workflows remain predictable and free of unexpected OS modal dialogs.
10. As a user with an enrolled Passkey Key Slot, I want to unlock my Vault via a Passkey flag or environment preference, so that hardware or platform user verification unwraps my Vault Key directly.
11. As a user, I want any tampered ciphertext or wrong unlock credential to fail cleanly without partial output, so that Vault integrity violations and wrong credentials are caught immediately.
12. As a user, I want to list all Key Slots enrolled on my Vault (showing slot identifier, credential kind, label, and creation timestamp) after unlocking, so that I can audit which credentials can unlock my Vault.
13. As a user, I want to rotate my Master Password by re-wrapping the Vault Key in my Master Password Key Slot, so that changing my Master Password is fast and does not require re-encrypting every Entry.
14. As a user, I want to remove a compromised or retired Key Slot after unlocking the Vault, so that a lost authenticator or old credential can no longer unwrap the Vault Key.
15. As a user, I want the Vault to block removal of the last remaining Key Slot, so that I can never permanently lock myself out of my Vault.
16. As a user, I want to add a new Active Login Entry containing a title, username, primary URL, optional tags, password, and optional notes, so that my service credentials are encrypted and persisted safely.
17. As a user adding a Login Entry, I want to either enter an existing password via a hidden prompt/stdin or generate a new password/Passphrase inline using a Password Policy, so that creating a new Login takes a single command.
18. As a user, I want to create multiple Entries that share the same title (for example, personal and work logins for the same service), so that I am not forced to invent artificial unique titles.
19. As a user, I want to list my Active Entries showing each Entry's short identifier, title, Secret kind, username, primary URL, tags, and last-updated timestamp without decrypting any Secret ciphertexts, so that browsing my Vault minimizes in-memory secret exposure.
20. As a user, I want to filter Entry listings by tag or case-insensitive search text across title, username, and primary URL, so that I can quickly locate the Entry I need.
21. As a user, I want to retrieve a single Entry by its full UUIDv7 identifier, unique identifier prefix, or title, so that both interactive lookups and deterministic scripts are ergonomic.
22. As a user, I want an ambiguous title or identifier-prefix lookup to fail clearly with a disambiguation list showing matching Entry short identifiers, titles, and usernames, so that Nook never guesses and reveals the wrong Login.
23. As a user retrieving a Login Entry interactively, I want the password masked by default in terminal output, with explicit options to reveal it inline, copy it to the clipboard, extract a single field for piping, or emit structured JSON, so that shoulder-surfing and scrollback leaks are prevented by default.
24. As a user, I want to update an Active Entry's Entry Metadata (title, username, primary URL, tags) and/or Login Secret (password, notes), including inline password generation, so that I can keep my credentials current.
25. As a user rotating a Login password, I want Nook to automatically retain up to the 5 most recent previous passwords with rotation timestamps inside the Login's Password History, so that I can recover if an external website fails mid-rotation.
26. As a user retrieving a Login Entry, I want an option to inspect its Password History when needed, so that prior rotated passwords remain accessible without cluttering normal output.
27. As a user retiring an old service login, I want to transition an Active Entry to Archived, so that it disappears from default listings and becomes read-only while remaining retrievable for historical reference.
28. As a user, I want to inspect Archived Entries via a listing filter and still retrieve an Archived Entry's Login when needed, while any attempt to update it is rejected until I Restore it to Active.
29. As a user removing an unwanted Entry, I want deleting an Active or Archived Entry to move it to the Trashed state rather than destroying it immediately, so that accidental deletions are recoverable.
30. As a user, I want Trashed Entries excluded from default listings, blocked from updates, and blocked from Secret retrieval until Restored, so that soft-deleted credentials cannot be accidentally used or exposed while awaiting disposal.
31. As a user, I want to Restore either an Archived Entry or a Trashed Entry back to Active, so that retired or accidentally deleted Entries can return to normal use through one uniform command.
32. As a user, I want to explicitly Purge a specific Trashed Entry or all Trashed Entries (with interactive confirmation or a force flag) while rejecting Purge on Active or Archived Entries, so that permanent erasure is deliberate and safe.
33. As a security-conscious CLI user, I want the CLI to refuse any flag attempting to pass a Master Password or Login password via command-line arguments and to zero in-memory key and Secret buffers before exiting, so that secrets are not leaked through process inspection or lingering heap slices.

## Implementation Decisions

- **Architectural Layers & Composition**:
  - The system is structured as a Go 1.27 single-module codebase (`nook`) composed of four strict dependency rings: a pure Domain layer (zero external package dependencies), an Application layer of single-purpose Usecase Actions, Driven Adapters (SQLite Vault persistence, envelope cryptography, OS Passkey provider, OS CSPRNG, system clock), and a Driving CLI Adapter (`spf13/cobra`), wired explicitly by constructor injection in a Composition Root without reflection or DI containers.
  - All Usecase Actions live in one cohesive Application package, one Action struct per capability (`InitVault`, `UnlockVault`, `ListKeySlots`, `AddPasskeySlot`, `ChangeMasterPassword`, `RemoveKeySlot`, `AddEntry`, `GetEntry`, `ListEntries`, `UpdateEntry`, `ArchiveEntry`, `RestoreEntry`, `DeleteEntry`, `PurgeEntries`, `GeneratePassword`), grouped into a composite `Actions` struct so future HTTP or Desktop GUI driving adapters can invoke the exact same application surface.
  - Driven interfaces (ports) are narrow and consumer-defined in the Application layer; `GeneratePassword` depends only on an entropy source and Password Policy, requiring no Vault or unlock step.
- **Domain Model & Invariants**:
  - **Single-Vault Domain**: Domain logic models a single Vault at a time; selecting which Vault file path to open (defaulting to the OS user application directory and overridable via CLI flag or `NOOK_VAULT` environment variable) is purely a Composition Root / CLI configuration concern.
  - **Key Slot Lockout Invariant**: Vault initialization requires creating an initial Master Password Key Slot. A Vault must always retain at least one Key Slot; attempting to remove the final remaining Key Slot fails with a domain error.
  - **Entry Identity & Structure**: Every Entry is identified by a sortable UUIDv7 identifier; Titles are required and non-empty, and duplicate Titles are permitted. Each Entry pairs Entry Metadata (title, Secret kind discriminator, username/identifier, primary URL, normalized tags, lifecycle state, created/updated timestamps) with a typed Secret (starting with `Login` in v1, holding current password, notes, and Password History bounded to the 5 most recent prior passwords with timestamps).
  - **Lifecycle State Machine**: Entries exist in one of three states: `Active`, `Archived`, or `Trashed`.
    - `UpdateEntry` is permitted exclusively on `Active` Entries.
    - `GetEntry` is permitted on `Active` and `Archived` Entries, and rejected on `Trashed` Entries.
    - `ArchiveEntry` transitions `Active -> Archived`.
    - `DeleteEntry` transitions `Active -> Trashed` or `Archived -> Trashed`.
    - `RestoreEntry` transitions `Archived -> Active` or `Trashed -> Active`.
    - `PurgeEntries` permanently deletes only `Trashed` Entries (rejecting `Active` or `Archived` targets unless `--all` targets exclusively the set of `Trashed` Entries).
  - **Secret Memory Hygiene & Password Policy**: Sensitive byte slices (`Vault Key`, Master Password input, raw Secret passwords) are wrapped in a zeroing byte container whose cleanup clears underlying backing arrays via Go's built-in `clear()`. `PasswordPolicy` validates character-set rules (length bounds, at least one character class, unbiased `crypto/rand` rejection sampling, optional ambiguous-character exclusion) and Passphrase rules (word count bounds, separator, embedded EFF wordlist).
- **Cryptographic Envelope (respecting ADR-0001)**:
  - A Vault generates a random 256-bit `Vault Key` and a unique `VaultID` (UUIDv7) at initialization.
  - Each Key Slot stores its own slot ID, credential kind (`master-password` or `passkey`), KDF/authenticator parameters (for Master Password: 16-byte random salt and Argon2id parameters defaulting to `64 MiB` memory, `3` iterations, `4` lanes; for Passkey: Relying Party ID, credential ID, and 32-byte PRF/`hmac-secret` salt), and an XChaCha20-Poly1305 wrapped copy of the `Vault Key` with slot header fields bound as Associated Data.
  - Once unwrapped into a stateless in-memory `Vault Session`, Go's standard `crypto/hkdf` (SHA-256) derives distinct 256-bit subkeys for `Entry Metadata` encryption and `Secret` encryption.
  - Both `Entry Metadata` and `Secret` are serialized before encryption as versioned, kind-discriminated JSON envelopes (`v` format version + `kind` + fields) and encrypted independently with XChaCha20-Poly1305 using fresh 24-byte random nonces and Associated Data binding `VaultID || EntryID || BlobKind || FormatVersion`.
  - `ListEntries` decrypts only `Entry Metadata` ciphertexts; `GetEntry` and `UpdateEntry` decrypt the targeted Entry's `Secret` ciphertext on demand.
- **Persistence Schema (respecting ADR-0002)**:
  - Each Vault is stored as a single SQLite file via pure-Go `modernc.org/sqlite` configured in WAL journal mode with `busy_timeout` and foreign keys enabled, versioned via `PRAGMA user_version`.
  - SQLite stores structural tables for the Vault header (`vault_id`, format version, created timestamp), Key Slots (`slot_id`, kind, label, parameters blob, wrapped Vault Key ciphertext, created timestamp), and Entries (`id` UUIDv7 primary key, `meta_ciphertext`, `secret_ciphertext`), keeping all descriptive Entry Metadata and Secrets opaque on disk.
- **Passkey Adapter & CLI Interaction Rules**:
  - Passkey enrollment and assertion sit behind a `PasskeyProvider` port. On Windows, a `cgo`-free adapter invokes native `webauthn.dll` (WebAuthn API v6+) supporting both Windows Hello and external USB/NFC FIDO2 authenticators via the `prf` / `hmac-secret` extension; non-Windows build targets provide a clean unsupported-platform adapter error behind Go build tags until platform adapters are added.
  - Unlocking defaults to prompting for the Master Password in the terminal; passing `-k` / `--passkey` or setting `NOOK_UNLOCK=passkey` selects Passkey unlocking.
  - The CLI never defines flags that accept plaintext secrets in `os.Args`; secrets arrive exclusively via hidden TTY prompts (`golang.org/x/term`), `--password-stdin`, or `--generate`.
  - `nook get` masks passwords by default in interactive human output and provides `--reveal`, `-c` / `--clip`, `--field`, `--history`, and `--json`.

## Testing Decisions

- **What Makes a Good Test**:
  - Tests assert observable behavior, invariants, returned outputs, persistence guarantees, and error conditions across public module seams—never private struct fields, internal helper calls, or mock call counts.
  - Real lightweight implementations are preferred over mocks everywhere deterministic in-process execution is possible. Fakes are introduced strictly at non-deterministic or interactive OS/hardware boundaries (`PasskeyProvider`, `Clock`, terminal prompt / clipboard streams).
- **Primary Test Seams & Modules Under Test**:
  - **Domain Modules** (pure unit tests):
    - Entry lifecycle state machine (all legal transitions and rejection of illegal updates/reads/purges across `Active`, `Archived`, and `Trashed`).
    - Login `Update` rotation retaining at most 5 `Password History` entries in chronological order and skipping history push when the password itself did not change.
    - Vault Key Slot collection enforcing the last-slot lockout invariant.
    - `PasswordPolicy` validation, unbiased character-class distribution, ambiguous-character filtering, Passphrase formatting, and deterministic `clear()` zeroing of sensitive byte containers.
  - **Application Actions + Crypto + SQLite Store** (high-leverage integration tests at the Action `Execute` seam):
    - Every Action is tested through its public `Execute` interface backed by a real temporary `.nook` SQLite Vault file and real XChaCha20-Poly1305 + HKDF + Argon2id cryptography (configured with fast test Argon2id cost parameters so tests run in milliseconds), paired with a deterministic in-memory fake `PasskeyProvider` and injectable `Clock`.
    - Dedicated cryptographic tamper tests verify that flipping bytes in ciphertexts, swapping `meta_ciphertext` or `secret_ciphertext` rows across two Entry IDs, or unlocking with a wrong Master Password or wrong Passkey PRF output fails AEAD authentication cleanly, and verify on raw SQLite rows that no plaintext titles, usernames, or passwords appear on disk.
  - **CLI Driving Adapter** (smoke & contract tests):
    - CLI command execution tested over injected `stdin`/`stdout`/`stderr` buffers, fake hidden prompter, and fake clipboard to verify secret-masking defaults on `get`, rejection of secret flags, duplicate-title disambiguation formatting, and `--password-stdin` / `--json` piping workflows.

## Out of Scope

- Multi-Vault registries, named-Vault profiles, or Vault-switching commands inside the domain.
- A background in-memory session daemon (`nook unlock` / `nook lock` IPC agent) in v1 (deferred behind the `Vault Session` seam).
- Web Service (HTTP/gRPC) and Desktop GUI driving adapters in v1.
- Cloud synchronization, multi-device conflict resolution, or multi-user sharing.
- Additional Secret variants beyond `Login` (such as secure notes, API tokens, SSH keys, credit cards, or TOTP code generation) in v1—enabled later via the versioned `kind` envelope.
- Native macOS and Linux Passkey (`libfido2` / platform authenticator) adapters in v1.
- Automatic background timer-based Purge of old Trashed Entries.

## Further Notes

- Canonical domain terminology must strictly follow `CONTEXT.md` across package names, types, Action names, CLI help text, and tests.
- Architectural constraints on Multi-Slot Envelope Encryption, split Entry ciphertexts, and pure-Go SQLite storage are recorded in `docs/adr/0001-multi-slot-envelope-and-split-entry-encryption.md` and `docs/adr/0002-pure-go-sqlite-ciphertext-store.md`.
