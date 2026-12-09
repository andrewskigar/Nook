# 03: API Token Entries with Scopes, Expiration, and Rotation History

**What to build:** Enable users to add, retrieve, list, and partially update **API Token** (`api-token`) Entries holding an encrypted bearer token, optional case-preserving scopes, optional advisory expiration timestamp, encrypted notes, and 5-item **Rotation History**, automatically clearing stale expiration dates when a token value is rotated without a new expiration.

**Blocked by:** 01: Polymorphic Entry Dispatch, Kind Filtering, and Rotation History Prefactor

**Status:** resolved

- [x] `nook add <title> --kind api-token` creates an Active **API Token** Entry reading a non-empty token via hidden terminal prompt or stdin (`--secret-stdin` / `--password-stdin`), paired with optional `--username` (identifier), `--url`, `--tag`, repeatable `--scope`, `--expires-at`, and `--notes`, while rejecting `--generate`.
- [x] `Scopes` are trimmed of leading/trailing whitespace, stripped of empty values, and deduplicated while preserving exact original letter casing and order.
- [x] `--expires-at` parses RFC3339 timestamps, `YYYY-MM-DD` calendar dates (`00:00:00Z` UTC), and positive relative durations (`h` and `d`, such as `24h`, `30d`, `90d`) evaluated against the Action/CLI clock, permitting past timestamps when recording historical tokens.
- [x] `nook get <selector>` on an **API Token** masks the current `Token` and historical tokens (`••••••••`) by default unless `--reveal` is passed, displays `Scopes`, `ExpiresAt` (annotated with `[EXPIRED]` when current time is at or past `ExpiresAt` without blocking retrieval or clipboard copy), and `Notes` unmasked, copies `Token` on `--clip`, supports `--history`, `--field` (`token`, `scopes`, `expires-at`, `notes`), `--clip --field <field>`, and `--json`.
- [x] `nook update <selector>` on an Active **API Token** supports partial updates to Entry Metadata, `Token` (via `--prompt-secret` / `-P` or stdin), `Scopes` (`--scope` or `--clear-scopes`), `ExpiresAt` (`--expires-at` or `--clear-expires`), and `Notes`.
- [x] Rotating an **API Token** to a distinct token value pushes the outgoing token and UTC timestamp into **Rotation History** (capped at 5, zeroing evicted tokens) and automatically clears any prior `ExpiresAt` unless a new `--expires-at` is provided in the same update, while preserving `Scopes` and `Notes`; updating non-token fields or supplying the identical token value neither pushes to Rotation History nor clears `ExpiresAt`.
- [x] Domain unit tests, Action + SQLite + Crypto integration tests (including raw SQLite opacity checks and clock-driven expiration transitions), and CLI tests cover all acceptance criteria.
