# 02: Secure Note Entries

**What to build:** Enable users to add, retrieve, list, update in place, and manage lifecycle transitions for multi-line **Secure Note** (`secure-note`) Entries—supplying note content safely via `--from-file` or multi-line stdin/terminal input until EOF without temporary files, enforcing empty `Username` and `PrimaryURL` in Entry Metadata, and masking note content by default on interactive retrieval.

**Blocked by:** 01: Polymorphic Entry Dispatch, Kind Filtering, and Rotation History Prefactor

**Status:** resolved

- [x] `nook add <title> --kind secure-note` creates an Active **Secure Note** Entry encrypted as split Entry Metadata and `secure-note` Secret ciphertexts, requiring non-empty `Content` and rejecting `--username`, `--url`, and `--generate` with clear validation errors.
- [x] Multi-line **Secure Note** content can be supplied via `--from-file <path>`, piped via `--secret-stdin` (including alongside `--master-password-stdin`, consuming line 1 as Master Password and the remaining stream until EOF as note content), or entered interactively until EOF without creating temporary files on disk or accepting content via CLI flags.
- [x] `nook get <selector>` on a **Secure Note** masks `Content` (`••••••••`) by default in human terminal output, reveals full multi-line content with `--reveal`, copies `Content` to the clipboard with `--clip` (or `--clip --field content`), prints raw `Content` via `--field content` (respecting `--no-newline`), emits structured JSON via `--json`, and rejects `--history` with a clear kind error.
- [x] `nook update <selector>` on an Active **Secure Note** allows updating `Title`, `Tags` (`--tag` / `--clear-tags`), and `Content` (overwriting in place without retaining Rotation History), while rejecting `--username`, `--url`, `--notes`, and `--generate`.
- [x] `nook list --kind secure-note` returns matching Secure Note summaries without decrypting Secret ciphertexts, and `Archive`, `Delete` (blocking `get` while `Trashed`), `Restore`, and `Purge` work identically to Login Entries.
- [x] Raw SQLite inspection confirms note titles, tags, and multi-line content never appear in plaintext on disk, and `Zero()` wipes in-memory `Content` buffers after use.
