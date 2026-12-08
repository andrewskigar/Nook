# 06: Three-State Entry Lifecycle — Archive, Trash, Restore, and Purge

**What to build:** Enable users to retire Entries with `nook archive`, soft-delete Entries to Trash with `nook delete`, bring Archived or Trashed Entries back to Active with `nook restore`, permanently destroy Trashed Entries with explicit `nook purge`, and filter `nook list` across `--archived`, `--trashed`, and `--all` lifecycle states while enforcing state-specific read and mutation protections.

**Blocked by:** 04: Metadata-Only Entry Listing and Filtering, 05: Updating Login Entries and Password History

**Status:** resolved

- [x] `nook archive` transitions an `Active` Entry to `Archived` (rejecting `Trashed` Entries); `Archived` Entries are omitted from default `nook list`, remain readable via `nook get`, and reject `nook update` until Restored.
- [x] `nook delete` transitions an `Active` or `Archived` Entry to `Trashed` without destroying its encrypted record on disk; `Trashed` Entries are omitted from default `nook list`, reject `nook update`, and reject `nook get` Secret access until Restored.
- [x] `nook restore` transitions either an `Archived` Entry or a `Trashed` Entry back to `Active`, restoring normal listing, retrieval, and update permissions.
- [x] `nook list` supports `--archived` (only Archived), `--trashed` (only Trashed), and `--all` (Active, Archived, and Trashed with explicit state labels).
- [x] `nook purge <selector>` permanently removes a `Trashed` Entry from the Vault (prompting for confirmation unless `--force` is passed) and rejects `Active` or `Archived` Entries with a clear error; `nook purge --all` permanently removes all `Trashed` Entries while leaving `Active` and `Archived` Entries untouched.
- [x] Domain state-machine unit tests and Action/CLI integration tests verify every legal transition, rejected transition, listing filter, and permanent SQLite row removal on Purge.
