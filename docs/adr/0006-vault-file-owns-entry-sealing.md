# The Vault file adapter owns Entry sealing, and the application layer never sees ciphertext

One adapter, `vaultfile`, owns everything about the bytes of a Vault file: the SQLite schema, the plaintext Entry format, and sealing each Entry's Metadata and Secret under their HKDF subkeys. The application layer opens a Vault through `VaultStore.OpenVault` and gets an `UnlockedVault` whose read and write scopes speak Entries, Entry Metadata, and Key Slots. That `UnlockedVault` also owns the session lock, the closed flag, and wiping the subkeys. Wrapping the Vault Key into Key Slots stays in a separate crypto adapter, because unlocking needs it before any Vault file is open.

## Considered Options

- **Keep sealing in the application layer** (the previous design): rejected. `app` wired a cipher port and four ciphertext ports together in a private module. So the on-disk format was spread over three adapters plus `app`, and `app`'s tests had to wrap cipher and ciphertext ports just to watch a session close.
- **Move Key Slot wrapping into `vaultfile` too**: rejected. Unwrapping needs a Master Password or a Passkey PRF secret before a Vault opens. It is also the most security-sensitive code, and in its own small package it is easier to review.
- **Define the scope interfaces in the domain, or let `app` import `vaultfile`**: rejected. The first puts context-taking storage interfaces in the pure domain. The second makes `app` depend on SQLite. The interfaces stay in `app`, and `vaultfile` imports `app` like every other driven adapter.

## Consequences

- `UnlockedVault` is safe for concurrent use. `Close` waits for running scopes, then zeroes the subkeys. The Entry cipher inside it has no lock of its own.
- An Entry that no longer exists is reported as `entry.ErrEntryNotFound` by `vaultfile` directly. `app` has no ciphertext-level "not found" error to translate.
- The AEAD seal and open helpers exist in both `vaultfile` and `keyslot`, the Key Slot crypto adapter. That is a deliberate copy of about 30 lines, so neither package depends on the other.
- ADR-0005's rule that actions reach the Vault through scopes that do not nest still holds. The scopes are now `app.VaultReader` and `app.VaultWriter`, implemented by `vaultfile`.
