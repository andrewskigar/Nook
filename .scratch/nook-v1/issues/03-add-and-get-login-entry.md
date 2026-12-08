# 03: Add and Get Login Entry Tracer Bullet

**What to build:** Enable users to unlock their Vault with their Master Password to add new Active Login Entries (`nook add`)—either providing a password securely or generating one inline—and retrieve an Entry (`nook get`) by UUIDv7, unique ID prefix, or Title with masked password output by default and explicit options to reveal, copy to clipboard, extract a single field, or emit JSON.

**Blocked by:** 02: Vault Initialization with Master Password

**Status:** resolved

- [x] Unlocking with a valid Master Password unwraps the Vault Key into a zeroing `Vault Session` and derives separate 256-bit HKDF-SHA256 subkeys for Entry Metadata and Secret encryption; wrong Master Passwords or tampered Key Slot ciphertexts fail cleanly with an authentication error.
- [x] `nook add` creates an Active Entry with a sortable UUIDv7 identifier, storing Entry Metadata (title, `login` kind, username, primary URL, normalized tags, lifecycle state, timestamps) and Login Secret (password, notes, empty Password History) as two separate versioned JSON XChaCha20-Poly1305 ciphertexts bound via Associated Data (`VaultID || EntryID || BlobKind || FormatVersion`).
- [x] `nook add` accepts the Login password via hidden terminal prompt, `--password-stdin`, or inline `--generate` (reusing Password Policy flags for character passwords or Passphrases), and never accepts a password via CLI flags.
- [x] Multiple Entries may share the exact same Title; inspecting raw SQLite rows confirms that titles, usernames, URLs, tags, notes, and passwords never appear in plaintext on disk.
- [x] `nook get` resolves an Entry by full UUIDv7, unique ID prefix, or case-insensitive Title; if multiple Entries match a Title or ID prefix, it fails without decrypting Secrets and prints a disambiguation list showing matching short IDs, titles, and usernames.
- [x] Interactive `nook get` masks the Login password by default (`••••••••`) and supports `--reveal`, `-c` / `--clip`, `--field` (for example `password` or `username` raw output for piping), and `--json`.
- [x] Action integration tests verify add/get round-trips, duplicate-title disambiguation, wrong-password rejection, and AEAD tamper detection when ciphertext bytes are modified or swapped across Entry rows.
