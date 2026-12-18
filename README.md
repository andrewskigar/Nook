# Nook

[![CI](https://github.com/andrewskigar/nook/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewskigar/nook/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Website:** <https://andrewskigar.github.io/Nook/>

**Nook** is a local-first, zero-`cgo` password manager written in **Go 1.27**, built with Domain-Driven Design (DDD), Hexagonal Architecture (Ports & Adapters), and a deep `app.Nook` / `*app.VaultSession` application module wired through explicit Go struct composition.

It protects secrets offline inside a single portable SQLite-backed **Vault** using **Multi-Slot Envelope Encryption** (`Argon2id` + `HKDF-SHA256` + `XChaCha20-Poly1305`), unlocks via either a **Master Password** or a hardware/platform **Passkey** (FIDO2 `hmac-secret` / WebAuthn PRF), and isolates **Entry Metadata** from **Secret** ciphertexts so listing and searching never decrypt Secrets into memory.

---

## Key Features

- **Multi-Slot Envelope Encryption**: A random 256-bit **Vault Key** is wrapped independently per credential in **Key Slots**—supporting **Master Password** (`Argon2id`) and **Passkeys** (Windows Hello & FIDO2 hardware keys via native zero-`cgo` `webauthn.dll` PRF / `hmac-secret`). Rotating your Master Password or revoking a Key Slot re-wraps the 32-byte Vault Key in `O(1)` without re-encrypting Entries.
- **Metadata-Only Browsing & Updates**: **Entry Metadata** and **Secrets** are encrypted under distinct HKDF-SHA256 subkeys as separate `XChaCha20-Poly1305` ciphertexts bound via Associated Data (`VaultID || EntryID || BlobKind || FormatVersion`). `nook list`, ambiguous selector checks, lifecycle transitions, and metadata-only `nook update` operations never even read or decrypt `secret_ciphertext` blobs.
- **Three-State Entry Lifecycle**: Manage Entries across `Active`, `Archived` (read-only historical reference), and `Trashed` (discarded but restorable, Secret access blocked) with uniform `Restore` and explicit `Purge`.
- **Typed Secret Kinds**: Store and manage **Logins** (`login`), multi-line **Secure Notes** (`secure-note`), **API Tokens** (`api-token`) with case-preserving scopes and advisory expiration tracking, and **SSH Keys** (`ssh-key`) with inline Ed25519 keypair generation, OpenSSH/PEM import validation (Ed25519, RSA >= 2048-bit, ECDSA P-256/P-384/P-521), derived `authorized_keys` public keys and `SHA256:...` fingerprints, and safe public-key clipboard defaults.
- **SSH Key Export**: `nook ssh export <selector> [path]` writes a stored SSH Key out as ready-to-use OpenSSH identity files: the private key exactly as stored (key passphrase encryption preserved, LF line endings, trailing newline) plus `<path>.pub`, defaulting to `~/.ssh/id_ed25519` / `id_rsa` / `id_ecdsa` by key type. Private keys are created owner-only from the first byte (Unix `0600`; Windows protected DACL for the user, SYSTEM, and Administrators), so `ssh` accepts them immediately. Existing files are never overwritten unless `--force`, which replaces both files atomically via temporary files.
- **Bounded Rotation History**: Rotating a **Login** password or **API Token** value via `nook update` automatically retains up to the 5 most recent prior credentials with rotation timestamps inside the encrypted Secret envelope (`nook get --history`).
- **Standalone Secret Generator**: Generate unbiased `crypto/rand` character passwords or multi-word EFF **Passphrases** (`nook generate`, with optional `--capitalize` and `--include-number` modifiers and honest theoretical entropy reporting via `--entropy`, `--clip`, and `--json`) under a validated **Password Policy** without needing an initialized or unlocked Vault.
- **Hardened Clipboard & Secret-Injected Execution**: Sensitive clipboard copies exclude secrets from Windows `Win+V` Clipboard History and Cloud Clipboard via zero-`cgo` Win32 formats and support opt-in foreground `--clear-after <duration>` auto-clear (clearing only if unchanged). `nook run` injects whole-value `nook://<selector>[/<field>]` **Secret References** from `-e`, `--env-file`, or inherited env into a child process after closing the Vault Session, masking sensitive fields as `[REDACTED]` on stdout and stderr by default (`--no-masking` for direct TTY passthrough).
- **Strict CLI & Memory Hygiene**: Passwords, tokens, Secure Note content, and SSH keys are never accepted via CLI flags (`os.Args`; `--notes` is a flag, so keep sensitive text in a Secure Note), `nook get` masks sensitive Secret Fields (`••••••••`) by default without ever turning them into strings, `nook get <ssh-key> --clip` copies the public key (an SSH Key's Primary Field) by default, `nook ssh export` writes key material only to the identity file (never to stdout or stderr), Secrets are encoded to and decoded from the Vault format straight from and into `*secret.Bytes` (no immutable Go string copies), and sensitive buffers (`*secret.Bytes`, `Vault Key`, HKDF subkeys, exported key buffers) wipe backing memory via `clear()` on cleanup and redact `fmt` output as `[REDACTED]`. New Secrets are size-limited in the domain (64 KiB for passwords, tokens, and passphrases; 1 MiB for Secure Notes and SSH private keys), while Entries already stored always open.
- **100% Pure Go & Adapter-Isolated Core**: `internal/domain` imports **zero** external packages and `internal/app` imports no adapters (both enforced by `depguard` in CI); the entire binary compiles with `CGO_ENABLED=0` across Windows, Linux, and macOS, and `*app.Nook` (returning unlocked `*app.VaultSession` capabilities) can be driven in-process by future Web Service (HTTP/gRPC) or Desktop GUI adapters without touching domain or application code.

---

## Architecture

### 1. Hexagonal Modules & Capability Composition

```mermaid
flowchart TB
    subgraph Cmd["cmd/nook (Composition Root)"]
        Main["main.go: wires concrete adapters into app.New(...)"]
    end

    subgraph Driving["Driving Adapters (Inbound)"]
        CLI["internal/cli (Cobra CLI)"]
        Future["Future HTTP Service / Desktop GUI Adapters"]
    end

    subgraph App["internal/app (Application Module)"]
        Nook["app.Nook (GeneratePassword, InitVault, UnlockVault, AddPasskeySlot, ChangeMasterPassword, RunCommand)"]
        Session["*app.VaultSession (AddEntry, GetEntry, ListEntries, UpdateEntry, ArchiveEntry, TrashEntry, RestoreEntry, PurgeEntries, ListKeySlots, RemoveKeySlot, ExportSSHKey, ResolveSecretReferences, Close)"]
        Sources["Credential sources (ExplicitPassword / GeneratedPassword, GenerateSSHKey / ImportSSHKey; sealed per-kind Add & Update Secret inputs + SecretChange)"]
        Ports["Consumer-Defined Ports (VaultStore, UnlockedVault with VaultReader / VaultWriter scopes, VaultCrypto, SSHKeyCodec, PasskeyProvider, IdentityFileWriter, ProcessLauncher, Clock)"]
    end

    subgraph Domain["internal/domain (Pure Go Stdlib DDD Core)"]
        DID["id: RFC 9562 UUIDv7"]
        DSecret["secret: Bytes (zeroing), Login, SecureNote, APIToken, SSHKey (SSH Key Material), RotationHistory, per-kind Changes, Secret Fields, SizeLimit, PasswordPolicy"]
        DEntry["entry: Entry Aggregate, Metadata, Filter, Lifecycle, SecretReference"]
        DVault["vault: Header, KeySlot, MasterPassword, Lockout Invariants"]
    end

    subgraph Driven["Driven Adapters (Outbound)"]
        ASQL["internal/vaultfile (Vault file: modernc.org/sqlite WAL, Entry sealing with HKDF + XChaCha20-Poly1305 AEAD/AAD)"]
        ACrypto["internal/keyslot (Argon2id / Passkey PRF Key Slot wrapping)"]
        ASSH["internal/sshkey (OpenSSH key generation & parsing via x/crypto/ssh)"]
        ACodec["internal/vaultfile/entrycodec (versioned Entry format: Metadata & Secret ⇄ plaintext bytes)"]
        APasskey["internal/passkey (Windows webauthn.dll PRF)"]
        APath["internal/vaultpath (Vault file location)"]
        AClip["internal/clipboard (Win32 / POSIX Clipboard)"]
        ATerm["internal/terminal (echo-off prompts)"]
        ASecIO["internal/secretio (size-limited, wiping reads of Secrets)"]
        AIdent["internal/identityfile (OpenSSH identity files: transactional keypair writes)"]
        AProc["internal/childprocess (child processes for nook run: signals, exit codes, output masking)"]
        AOwnerFS["internal/ownerfs (Unix 0600/0700 & Windows protected DACL)"]
    end

    Main --> CLI
    Main --> Nook
    Main --> ASQL
    Main --> ACrypto
    Main --> ASSH
    Main --> APasskey
    Main --> AClip
    Main --> ATerm
    Main --> AIdent
    Main --> AProc

    CLI --> Nook
    CLI --> AClip
    CLI --> ATerm
    CLI --> ASecIO
    ATerm --> ASecIO
    CLI --> APath
    Future -.-> Nook

    Nook -->|unlocks| Session
    Session --> Sources
    Nook --> Ports
    Session --> Ports
    Sources --> Ports
    Nook --> DVault
    Nook --> DID
    Nook --> DSecret
    Nook --> DEntry
    Session --> DID
    Session --> DSecret
    Session --> DEntry
    Session --> DVault

    ASQL -.->|implements| Ports
    ASQL --> AOwnerFS
    ASQL --> ACodec
    ACrypto -.->|implements| Ports
    ASSH -.->|implements| Ports
    APasskey -.->|implements| Ports
    AIdent -.->|implements| Ports
    AProc -.->|implements| Ports
    AIdent --> AOwnerFS
```

### 2. Cryptographic Envelope & Split Ciphertexts

```mermaid
flowchart LR
    MP["Master Password"] --> Argon["Argon2id (64 MiB, t=3, p=4) + HKDF-SHA256"]
    Argon --> SlotPW["Master Password Key Slot"]

    PK["Passkey (Windows Hello / FIDO2)"] --> PRF["WebAuthn PRF / hmac-secret + HKDF-SHA256"]
    PRF --> SlotPK["Passkey Key Slot"]

    SlotPW -->|unwraps| VK["256-bit Vault Key"]
    SlotPK -->|unwraps| VK

    VK --> MetaKey["Metadata Subkey (HKDF-SHA256)"]
    VK --> SecKey["Secret Subkey (HKDF-SHA256)"]

    Codec["entrycodec: versioned plaintext (Metadata JSON / per-kind Secret JSON)"]

    MetaKey --> MetaBlob["meta_ciphertext (XChaCha20-Poly1305 + AAD)"]
    SecKey --> SecBlob["secret_ciphertext (XChaCha20-Poly1305 + AAD)"]
    Codec -->|sealed as| MetaBlob
    Codec -->|sealed as| SecBlob
```

`internal/vaultfile` owns the whole Vault file ([ADR-0006](./docs/adr/0006-vault-file-owns-entry-sealing.md)): its `entrycodec` subpackage defines the plaintext Entry format, a `{"v","kind","data"}` envelope with one explicit, pinned data shape per Secret kind (fixtures under `internal/vaultfile/entrycodec/testdata/`), and the Entry cipher beside it seals and opens those bytes. The application layer only ever sees Entries. Sensitive values travel between the format and `*secret.Bytes` without passing through Go strings.

### 3. Three-State Entry Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Active : nook add
    Active --> Active : nook update
    Active --> Archived : nook archive
    Archived --> Active : nook restore
    Active --> Trashed : nook delete
    Archived --> Trashed : nook delete
    Trashed --> Active : nook restore
    Trashed --> [*] : nook purge
```

- **Active**: Shown in default `nook list`, readable via `nook get`, and mutable via `nook update`.
- **Archived**: Omitted from default listings (`nook list --archived`), readable via `nook get` (and exportable via `nook ssh export`), and read-only until Restored.
- **Trashed**: Discarded but restorable (`nook list --trashed`), blocked from `nook update`, `nook get`, and `nook ssh export` Secret access until Restored, and permanently erased only via explicit `nook purge`.

A selector that matches several Entries picks the one the command can act on. After `nook delete "GitHub"` and adding a new "GitHub", `nook get "GitHub"` reads the new Entry and `nook purge "GitHub"` targets the Trashed one. If several still qualify, Nook lists them and asks for an ID prefix.

---

## Project Structure

```text
nook/
├── .github/workflows/ci.yml          # Cross-OS pure-Go CI, race tests, go vet, golangci-lint & Domain/application import guards
├── .github/workflows/release.yml     # GoReleaser binaries + checksums on `v*` tags
├── .github/workflows/pages.yml       # Deploys site/ to GitHub Pages
├── .goreleaser.yaml                  # Release build matrix & unversioned archive names
├── .golangci.yml                     # golangci-lint v2, gofumpt & goimports configuration
├── site/                             # Static landing page (zero third-party requests)
├── CONTEXT.md                        # Canonical domain glossary (ubiquitous language)
├── LICENSE                           # MIT License
├── SECURITY.md                       # Threat model & private vulnerability reporting policy
├── docs/adr/                         # Architecture Decision Records
│   ├── 0001-multi-slot-envelope-and-split-entry-encryption.md
│   ├── 0002-pure-go-sqlite-ciphertext-store.md
│   ├── 0003-port-isolated-ssh-key-parsing-and-generation.md
│   ├── 0004-secret-reference-resolution-and-run-isolation.md
│   ├── 0005-actions-as-methods-and-validation-placement.md
│   └── 0006-vault-file-owns-entry-sealing.md
├── cmd/nook/
│   └── main.go                       # Explicit constructor Composition Root
└── internal/
    ├── domain/                       # Pure Go DDD core (zero third-party imports)
    │   ├── id/                       # Time-ordered RFC 9562 UUIDv7 value object
    │   ├── secret/                   # Zeroing Bytes, Login, SecureNote, APIToken, SSHKey, RotationHistory, per-kind Changes, Secret Fields, size limits, PasswordPolicy
    │   ├── entry/                    # Entry aggregate, Metadata, lifecycle transitions, selector resolution, SecretReference, Filter
    │   └── vault/                    # Header, KeySlot (Argon2 & Passkey params), checked MasterPassword, last-slot lockout guard
    ├── app/                          # Actions on Nook & VaultSession (one file each); each port is declared beside the code that uses it
    │                                 # Every other package is an adapter, named for what it provides:
    ├── cli/                          # Driving Cobra CLI adapter, formatters
    ├── childprocess/                 # Child process launcher for nook run: Ctrl+C and SIGTERM handling, exit codes, streaming output masker
    ├── clipboard/                    # Zero-cgo Win32 (concealed history/cloud) & POSIX conditional-clear clipboard adapter
    ├── identityfile/                 # OpenSSH identity file writer for SSH Key Export (transactional keypair writes)
    ├── keyslot/                      # Argon2id & Passkey PRF Key Slot wrapping of the Vault Key
    ├── ownerfs/                      # Cross-platform owner-only file & directory creation (Unix 0600/0700, Windows protected DACL)
    ├── passkey/                      # Zero-cgo Windows webauthn.dll PRF adapter & non-Windows fallback
    ├── secretio/                     # Reads Secrets from stdin, files, and terminals: size-limited, no read-ahead, buffers wiped
    ├── sshkey/                       # OpenSSH private key generation & parsing (x/crypto/ssh kept out of the domain)
    ├── terminal/                     # Echo-off prompts on the OS terminal, restored on cancellation
    ├── vaultfile/                    # The Vault file: pure-Go SQLite WAL, Entry sealing, and the UnlockedVault scopes
    │   └── entrycodec/               # Versioned plaintext Entry format (pinned per-kind shapes, string-free secrets)
    └── vaultpath/                    # Canonical Vault file location (explicit path, NOOK_VAULT, OS default) for any driving adapter
```

---

## Build & Installation

### Download a prebuilt binary

Grab the archive for your platform from [GitHub Releases](https://github.com/andrewskigar/nook/releases/latest) (Windows, macOS, Linux × amd64/arm64) and verify it against `checksums.txt`. See the [website](https://andrewskigar.github.io/Nook/#install) for copy-paste install commands.

Requires **Go 1.27+** to build from source. No C compiler (`cgo`) is required.

### Install via `go install`

```bash
CGO_ENABLED=0 go install github.com/andrewskigar/nook/cmd/nook@latest
```

### Build from Source

```powershell
# PowerShell (Windows)
$env:CGO_ENABLED = "0"
go build -o .\bin\nook.exe .\cmd\nook
```

```bash
# Bash / Zsh (Linux & macOS)
CGO_ENABLED=0 go build -o ./bin/nook ./cmd/nook
```

### Vault Location Precedence

1. `--vault <path>` persistent CLI flag
2. `NOOK_VAULT` environment variable
3. OS-standard user data path:
   - **Windows**: `%LOCALAPPDATA%\nook\vault.nook`
   - **Linux**: `$XDG_DATA_HOME/nook/vault.nook` (when `$XDG_DATA_HOME` is an absolute path; otherwise `~/.local/share/nook/vault.nook`)
   - **macOS**: `~/Library/Application Support/nook/vault.nook`

> **Backups**: Your entire Vault lives in `vault.nook`. While Nook is in `v0.x` preview, keep regular backups by copying `vault.nook` when no `nook` command is running.

---

## Quick Start

```powershell
# 1. Generate a standalone 24-char password or 5-word EFF Passphrase (no Vault required)
nook generate
nook generate --passphrase --words 5 --separator "-"
nook generate --passphrase --capitalize --include-number --entropy
nook generate --clip --clear-after 30s

# 2. Initialize your Vault (prompts hidden for Master Password + confirmation)
nook init
# Or enroll Windows Hello / FIDO2 Passkey at the same time:
nook init --with-passkey --passkey-label "Windows Hello"

# 3. Add Login, Secure Note, API Token, and SSH Key Entries
nook add "GitHub" -u "andrew@example.com" --url "https://github.com" -t personal -t dev -g
nook add "Recovery Codes" --kind secure-note --from-file .\recovery.txt -t security
nook add "GitHub CI PAT" --kind api-token -u "ci-bot" --url "https://api.github.com" --scope repo --scope User.Read --expires-at 30d
nook add "Prod Bastion" --kind ssh-key -u "ubuntu" --url "ssh://bastion.prod" -g --comment "ops@bastion" --prompt-passphrase

# 4. Browse Active Entries (decrypts Entry Metadata only — Secrets stay encrypted)
nook list
nook list --kind ssh-key
nook list --tag dev --search github

# 5. Retrieve Entries (sensitive fields are masked by default; SSH Key --clip copies public-key safely)
nook get "GitHub"
nook get "GitHub" --reveal
nook get "GitHub" --clip --clear-after 30s
nook get "GitHub" --clip --field username
nook get "Prod Bastion" --clip
nook get "Prod Bastion" --clip --field passphrase
nook ssh export "Prod Bastion"                  # writes ~/.ssh/id_ed25519 (+ .pub), creating ~/.ssh owner-only; never overwrites
nook ssh export "Prod Bastion" ~/.ssh/id_prod   # explicit path: writes id_prod (owner-only) + id_prod.pub
nook ssh export "Prod Bastion" --force          # deliberately replace an existing identity (atomic rename)

# 6. Inject Active Secrets into a subprocess without plaintext .env files (stdout/stderr masked by default)
nook run -e GH_TOKEN="nook://GitHub CI PAT" -- gh pr list
nook run --env-file .env.nook -- go test ./...   # .env.nook holds nook:// references, so it is safe to commit
nook run --no-masking -e DB_PASS="nook://Prod DB/password" -- psql

# 7. Update Entries & inspect bounded 5-item Rotation History (Logins & API Tokens)
nook update "GitHub" --generate --passphrase --words 4 --capitalize --include-number
nook get "GitHub" --history --reveal

# 8. Archive, Trash, Restore, and Purge
nook archive "GitHub CI PAT"
nook list --archived
nook restore "GitHub CI PAT"

nook delete "GitHub CI PAT"
nook list --trashed
nook purge "GitHub CI PAT"

# 9. Manage Key Slots & Unlock with a Passkey
nook key list
nook key add-passkey --label "YubiKey 5C"
nook -k list
nook -k get "GitHub" --clip
nook key change-password
```

> **Tip**: Set `NOOK_UNLOCK=passkey` in your shell profile to use Passkey unlocking automatically on interactive commands without passing `-k` every time. When multiple Passkey Key Slots are enrolled, pass `--passkey-slot "<label-or-id>"` to choose a specific authenticator.

---

## CLI Command Reference

| Command | Description | Key Flags |
| :--- | :--- | :--- |
| `nook generate` | Generate a character password or EFF Passphrase without a Vault | `-l/--length`, `--no-upper`, `--no-lower`, `--no-digits`, `--no-symbols`, `--exclude-ambiguous`, `-p/--passphrase`, `-w/--words`, `-s/--separator`, `--capitalize`, `--include-number`, `--entropy`, `-c/--clip`, `--clear-after`, `-n/--no-newline`, `--json` |
| `nook init` | Create a new encrypted Vault with an initial Master Password Key Slot | `--label`, `--with-passkey`, `--passkey-label`, `--password-stdin`, `--json` |
| `nook add <title>` | Add a new Active Entry (`login`, `secure-note`, `api-token`, `ssh-key`) | `--kind`, `-u/--username`, `--url`, `-t/--tag`, `--scope`, `--expires-at`, `--comment`, `--notes`, `--from-file`, `-g/--generate`, `--prompt-passphrase`, `--passphrase-stdin`, `--secret-stdin`, `--password-stdin`, `--master-password-stdin`, `--json` |
| `nook get <selector>` | Retrieve an Active or Archived Entry by UUIDv7, prefix, or Title; `--clip` without `--field` copies the kind's Primary Field (password, content, token, or SSH public key) | `--reveal`, `--history`, `-c/--clip`, `--clear-after`, `--field` (a Secret Field such as `password`, `token`, `public_key` / `public-key`, or Metadata such as `username`; composable with `--clip`), `-n/--no-newline`, `--json` |
| `nook run [flags] -- <cmd>` | Execute a child command with whole-value `nook://<selector>[/<field>]` Secret References injected into its environment (Active Entries only; Vault Session closed before exec; stdout/stderr masked by default) | `-e/--env`, `--env-file`, `--no-masking`, `--password-stdin`, `--master-password-stdin` |
| `nook ssh export <selector> [path]` | Write an SSH Key to `[path]` (exactly as stored, owner-only) and `[path].pub` as OpenSSH identity files; defaults to `~/.ssh/id_ed25519` / `id_rsa` / `id_ecdsa` by key type; refuses to overwrite existing files unless `--force` (atomic temp-file replace) | `--no-public`, `-f/--force`, `--password-stdin`, `--master-password-stdin` |
| `nook list` | List and search Entry Metadata without decrypting Secrets | `--kind`, `-t/--tag`, `-s/--search`, `--archived`, `--trashed`, `-a/--all`, `--json` |
| `nook update <selector>` | Modify an Active Entry's Metadata and/or typed Secret | `--title`, `-u/--username`, `--url`, `-t/--tag`, `--clear-tags`, `--scope`, `--clear-scopes`, `--expires-at`, `--clear-expires`, `--comment`, `--notes`, `--from-file`, `--prompt-secret`, `-P/--prompt-password`, `--prompt-passphrase`, `--passphrase-stdin`, `-g/--generate`, `--secret-stdin`, `--password-stdin`, `--master-password-stdin`, `--json` |
| `nook archive <selector>` | Transition an Active Entry to Archived (read-only) | `--json` |
| `nook delete <selector>` | Move an Active or Archived Entry to Trashed | `--json` |
| `nook restore <selector>` | Restore an Archived or Trashed Entry back to Active | `--json` |
| `nook purge [<selector>]` | Permanently destroy one or `--all` Trashed Entries | `-a/--all`, `-f/--force`, `--json` |
| `nook key list` | List enrolled Key Slot summaries (no salts or wrapped keys) | `--json` |
| `nook key add-passkey` | Enroll a FIDO2 PRF / `hmac-secret` Passkey Key Slot | `--label`, `--json` |
| `nook key change-password` | Rotate the Master Password in `O(1)` by re-wrapping the Vault Key; authenticate with the current Master Password or a Passkey (`-k`), and without `--label` the replaced Master Password Key Slot keeps its label | `--label`, `--password-stdin`, `--json` |
| `nook key remove <selector>` | Revoke a Key Slot (enforces last-slot lockout guard) | `-f/--force`, `--json` |

Global persistent flags available on all Vault commands: `--vault <path>`, `-k/--passkey`, `--passkey-slot <selector>`. Run `nook <command> --help` (for example `nook add --help` or `nook key change-password --help`) for complete flag details, stdin line-order rules, and runnable examples.

---

## Development, Testing & Linting

```powershell
# Run full uncached unit + integration test suite with cgo disabled
$env:CGO_ENABLED = "0"
go test -v -count=1 ./...

# Static analysis, formatting & linting
go vet ./...
go fix -diff ./...
golangci-lint fmt --diff
golangci-lint run ./...

# Race detector (Linux/macOS or Windows with a C toolchain; enforced in CI)
$env:CGO_ENABLED = "1"
go test -race ./...
```

`golangci-lint run` also enforces the dependency rule with `depguard` (see `.golangci.yml`): `internal/domain` imports only the standard library, and `internal/app` imports only the standard library and the domain. No adapter imports another one; only `cmd/nook` does. Tests are exempt, so they can exercise the real Vault file.

Two test suites pin output byte-for-byte against checked-in files, so format drift fails CI:

- `internal/vaultfile/entrycodec/testdata/*.json`: the plaintext Entry format every existing Vault depends on. Regenerate only for a deliberate format change: `go test ./internal/vaultfile/ -run PinnedPlaintext -record-entry-format`.
- `internal/cli/testdata/get/*.golden`: `nook get` `--json`, `--field`, and `--clip` output per Secret kind. Regenerate after a deliberate output change: `go test ./internal/cli/ -run PinsJSON -update-get-goldens`.

---

## Extending Nook

- **Adding a Use Case**: Add one action as a method on `*app.VaultSession` (or `*app.Nook` when it needs no unlocked Vault), in its own file, taking one input struct and returning one result. Reach the Vault through a read or write scope, and put each check in the layer [ADR-0005](./docs/adr/0005-actions-as-methods-and-validation-placement.md) assigns it to. The command then only parses flags, calls the action, and prints the result.
- **Adding a Web Service or Desktop GUI**: Construct the same `*app.Nook` module wired in `cmd/nook/main.go`, reuse `vaultpath.Resolve` (`internal/vaultpath`) for the canonical OS Vault location, and mount an HTTP/gRPC or GUI (e.g., Wails/Fyne) driving adapter as its own package under `internal/`. Long-lived processes can hold an unlocked `*app.VaultSession` in memory with an idle auto-lock timer calling `session.Close()` to wipe HKDF subkeys, even while an action waits on the user: actions ask through callbacks on their input (`UpdateEntryInput.RequestSecret`, `PurgeEntriesInput.Confirm`, `RemoveKeySlotInput.Confirm`, `ImportSSHKey.RequestPassphrase`) and never hold the session lock while asking.
- **Adding Additional Secret Kinds**: No SQLite table migration or `Entry` aggregate restructuring is required. Each step lives with the kind:
  1. In `internal/domain/secret`, add the `Kind` constant (and accept it in `Kind.IsValid` and `Kind.DisplayName`) and a type implementing `secret.Value` (`Kind()`, `Validate()`, `CheckSize()` against its `SizeLimit` when it enters a Vault, `Zero()`, and `Fields(at)` returning its `FieldSet` and Primary Field), plus a `secret.Change` type that owns its update rules.
  2. In `internal/vaultfile/entrycodec/secret_shapes.go`, add its explicit storage shape (encode and strict decode), then pin it: add an input to `formatFixtureSecrets` in `internal/vaultfile/entry_cipher_format_test.go` and record its fixture with `-record-entry-format`.
  3. In `internal/app`, add its `AddSecretInput` implementation (and a custom `UpdateSecretInput` only if updating requires an external port; pure-domain `secret.Change` values plug directly into `app.SecretChange`, which the `RequestSecret` callback returns); in `internal/cli`, add its flag rules to `planForKind` (`secret_input.go`) and an acquisition branch to `add_secret.go` and `update_secret.go`. `nook get` renders the new kind from its `FieldSet` with no further changes.

## Documentation

- [Domain Glossary (`CONTEXT.md`)](./CONTEXT.md)
- [Security Policy (`SECURITY.md`)](./SECURITY.md)
- [Releasing (`docs/RELEASING.md`)](./docs/RELEASING.md)
- [ADR-0001: Multi-slot envelope encryption and split entry ciphertexts](./docs/adr/0001-multi-slot-envelope-and-split-entry-encryption.md)
- [ADR-0002: Pure-Go SQLite storing opaque AEAD ciphertext blobs](./docs/adr/0002-pure-go-sqlite-ciphertext-store.md)
- [ADR-0003: Isolate OpenSSH key parsing and generation behind an application port](./docs/adr/0003-port-isolated-ssh-key-parsing-and-generation.md)
- [ADR-0004: Whole-value Secret References, Active-only resolution, and masked-by-default subprocess execution](./docs/adr/0004-secret-reference-resolution-and-run-isolation.md)
- [ADR-0005: Actions are methods with one shape, and each layer validates what only it can know](./docs/adr/0005-actions-as-methods-and-validation-placement.md)
- [ADR-0006: The Vault file adapter owns Entry sealing, and the application layer never sees ciphertext](./docs/adr/0006-vault-file-owns-entry-sealing.md)

## License

Released under the [MIT License](./LICENSE).
