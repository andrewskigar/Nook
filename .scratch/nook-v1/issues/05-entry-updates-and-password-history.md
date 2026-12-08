# 05: Updating Login Entries and Password History

**What to build:** Enable users to modify an Active Login Entry's Entry Metadata and/or Login Secret via `nook update` (including rotating the password interactively, via stdin, or via inline `--generate`), automatically preserving up to the 5 most recent prior passwords with rotation timestamps inside Password History and allowing inspection via `nook get --history`.

**Blocked by:** 03: Add and Get Login Entry Tracer Bullet

**Status:** resolved

- [x] `nook update` resolves the target Entry by UUIDv7, unique ID prefix, or unambiguous Title and allows partial updates to Entry Metadata (title, username, primary URL, tags) without touching the Login password, or updates to the Login Secret (password via hidden prompt, `--password-stdin`, or `--generate`, plus notes), updating the Entry's `updated_at` timestamp.
- [x] Whenever a Login's password changes to a new value, the previous password and rotation timestamp are prepended/retained in Password History inside the encrypted Secret envelope, capped at the 5 most recent prior passwords (evicting the oldest beyond 5).
- [x] Updating only Entry Metadata or notes (or setting the exact same password) does not append a duplicate entry to Password History.
- [x] `nook get --history` displays the Login's Password History timestamps (masking historical passwords by default unless combined with `--reveal` or `--json`).
- [x] Domain invariants enforce that only `Active` Entries can be updated, covered by pure Domain tests and end-to-end `UpdateEntry` Action integration tests.
