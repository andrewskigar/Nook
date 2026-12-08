# 04: Metadata-Only Entry Listing and Filtering

**What to build:** Enable users to browse and search their Active Entries via `nook list` after unlocking the Vault, displaying each Entry's short ID, Title, Secret kind, username, primary URL, tags, and last-updated timestamp, with filtering by tag and search text—while decrypting only Entry Metadata ciphertexts and never decrypting any Secret ciphertexts into memory.

**Blocked by:** 03: Add and Get Login Entry Tracer Bullet

**Status:** resolved

- [x] `nook list` unlocks a `Vault Session` and decrypts exclusively Entry Metadata ciphertexts; `ListEntries` succeeds even if no Secret subkey decryption is ever invoked (verifiable by proving corrupting an Entry's `secret_ciphertext` does not prevent `ListEntries` from reading Entry Metadata, or via session seam tests).
- [x] Default `nook list` output displays Active Entries in a clean tabular summary showing short ID, Title, Secret kind, username, primary URL, tags, and updated timestamp, and renders a clear empty-state message when no Entries match.
- [x] `--tag` filters Entries matching a given normalized tag, and `--search` performs case-insensitive substring matching across Entry Metadata fields (title, username, primary URL, tags).
- [x] `--json` outputs structured Entry Metadata summaries suitable for scripting without including any Secret fields.
- [x] Action integration tests and CLI tests cover empty Vaults, duplicate-title disambiguation in listings, tag filtering, search filtering, and metadata-only decryption isolation.
