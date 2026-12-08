# Pure-Go SQLite storing opaque AEAD ciphertext blobs

Each Nook Vault is persisted as a single-file SQLite database via pure-Go `modernc.org/sqlite` in WAL mode, where SQLite acts strictly as an ACID transactional container for Vault headers, Key Slots, and opaque AEAD-encrypted Entry Metadata and Secret blobs. We chose this over full-database encryption or embedded KV stores to preserve zero-`cgo` cross-platform builds, crash-safe single-entry writes, and concurrent multi-process access when a CLI and a future GUI or HTTP service open the same Vault file.

## Considered Options

- **SQLCipher (full-database SQLite encryption)**: rejected because it requires `cgo`, complicating cross-platform Go builds, and decrypts all pages equally rather than isolating Secret payloads from Entry Metadata.
- **`bbolt` (pure-Go B+tree KV store)**: rejected because `bbolt` acquires an exclusive OS file lock on open, blocking a CLI command whenever a future GUI or local HTTP service holds the Vault open.
- **Flat encrypted snapshot file**: rejected because every mutation must serialize, re-encrypt, and atomically rewrite the entire Vault, scaling poorly and risking write contention across processes.

## Consequences

- Structural columns (`id` UUIDv7) remain visible as SQL primary keys to enable O(1) point reads and updates, while all Entry Metadata and Secret contents are stored exclusively as AEAD ciphertext blobs.
