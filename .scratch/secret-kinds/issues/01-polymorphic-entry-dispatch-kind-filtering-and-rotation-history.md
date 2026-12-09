# 01: Polymorphic Entry Dispatch, Kind Filtering, and Rotation History Prefactor

**What to build:** Generalize Nook's Login-only Entry mutation, retrieval, and listing flow into a kind-aware polymorphic pipeline—unifying bounded credential history as **Rotation History** while preserving 100% v1 Login Vault compatibility, adding `--kind` selection on `nook add` (defaulting to `login`), adding metadata-only `--kind` filtering on `nook list`, auto-detecting Entry Kind on `nook update`, and enabling `nook get <selector> --clip --field <field>`.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] **Rotation History** is extracted as a shared domain capability retaining up to the 5 most recent prior secret values with UTC rotation timestamps, skipping duplicate pushes in constant time and zeroing evicted secret buffers, while existing v1 `login` Secret ciphertexts decrypt and re-encrypt with full wire compatibility.
- [x] Unified `AddEntry` and `UpdateEntry` Actions accept typed per-kind inputs, preserve an Entry's `Kind` as immutable after creation, and reject update inputs that do not match the resolved Active Entry's `Kind` before mutating state.
- [x] `nook add` accepts `--kind <kind>` defaulting to `login`, keeping all existing `nook add <title>` flags and workflows working unchanged and failing fast on unknown `--kind` values before prompting for credentials.
- [x] `nook list` and Entry Metadata `Filter` support `--kind <kind>` across known Secret kinds (`login`, `secure-note`, `api-token`, `ssh-key`) without decrypting any Secret ciphertexts, returning a clear validation error when an unknown kind is requested.
- [x] `nook get <selector>` supports combining `--clip` with `--field <field>` to copy any valid Entry Metadata or Secret field directly to the OS clipboard without printing secret values to stdout, while keeping standalone `--clip` behavior unchanged for `login` Entries.
- [x] Domain unit tests, Action integration tests (including v1 Login ciphertext compatibility), and CLI tests pass with `CGO_ENABLED=0` and zero external dependencies in the Domain layer.
