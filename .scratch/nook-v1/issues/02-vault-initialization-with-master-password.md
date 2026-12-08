# 02: Vault Initialization with Master Password

**What to build:** Enable users to initialize a new Nook Vault via `nook init`, prompting securely for a Master Password (or reading it from `--password-stdin`) to create a single-file WAL-mode SQLite Vault containing a random 256-bit Vault Key wrapped inside an Argon2id + XChaCha20-Poly1305 Master Password Key Slot, while supporting Vault path overrides and refusing to overwrite an already-existing Vault.

**Blocked by:** 01: Standalone Secret Generation and Go Module Scaffold

**Status:** resolved

- [x] `nook init` creates the Vault at the OS-standard user application path by default (creating parent directories if needed) and honors both a `--vault` CLI flag and `NOOK_VAULT` environment variable override.
- [x] Running `nook init` against an already-existing Vault file refuses to overwrite it and exits with a clear error leaving the existing Vault untouched.
- [x] Interactive initialization reads and confirms the Master Password via a hidden terminal prompt; scripted initialization accepts `--password-stdin`, and the CLI exposes no flag capable of passing a Master Password via command-line arguments.
- [x] Empty Master Passwords or mismatched confirmation prompts are rejected before creating or modifying the Vault file.
- [x] The persisted SQLite Vault runs in WAL mode with schema versioning (`PRAGMA user_version`), stores a unique UUIDv7 `VaultID` header, and persists a Master Password Key Slot containing per-slot Argon2id parameters (`64 MiB` memory, `3` iterations, `4` lanes by default), a random salt, and an XChaCha20-Poly1305 wrapped 256-bit Vault Key bound to slot metadata via Associated Data.
- [x] Raw Master Password and unwrapped Vault Key buffers are zeroed immediately after initialization completes, and `InitVault` is covered by Action integration tests against real temporary SQLite files and CLI tests.
