# 08: Passkey Enrollment and Unlock via Windows WebAuthn PRF

**What to build:** Enable users to enroll hardware or platform Passkey Key Slots (`nook key add-passkey` and `nook init --with-passkey`) using FIDO2 `hmac-secret` / WebAuthn PRF behind a `PasskeyProvider` port—backed on Windows by a zero-`cgo` `webauthn.dll` adapter supporting Windows Hello and FIDO2 authenticators—and unlock any Vault command via `-k` / `--passkey` or `NOOK_UNLOCK=passkey`.

**Blocked by:** 07: Key Slot Inspection, Master Password Rotation, and Lockout Guard

**Status:** resolved

- [x] `nook key add-passkey` unlocks the Vault, invokes the `PasskeyProvider` port to register a Passkey credential with PRF / `hmac-secret` support and evaluate a fresh per-slot 32-byte salt, and stores a new `passkey` Key Slot wrapping the existing 256-bit Vault Key with a user-chosen label; `nook init --with-passkey` optionally enrolls a Passkey Key Slot immediately after creating the initial Master Password Key Slot.
- [x] Passing `-k` / `--passkey` (or setting `NOOK_UNLOCK=passkey`) on any Vault command (`add`, `get`, `list`, `update`, `archive`, `delete`, `restore`, `purge`, `key ...`) unlocks the Vault via an enrolled Passkey Key Slot (allowing slot selection by label/ID if multiple Passkey Key Slots exist), while omitting the flag continues to prompt for the Master Password by default.
- [x] Revoking a Passkey Key Slot via `nook key remove` prevents that Passkey from unlocking the Vault while leaving the Master Password Key Slot and all Entries intact; conversely, when both Master Password and Passkey Key Slots exist, either credential unlocks identical Entry Metadata and Secrets.
- [x] On Windows (`windows/amd64`), the `PasskeyProvider` adapter interfaces with native `webauthn.dll` (WebAuthn API v6+) with zero `cgo` dependencies; on non-Windows targets, build-tagged compilation succeeds cleanly and returns a clear unsupported-platform error when Passkey enrollment or unlock is invoked.
- [x] Action integration tests exercise full Passkey enrollment, multi-Passkey selection, unlock, revocation, lockout guard, and wrong-PRF-secret failure using a deterministic fake `PasskeyProvider`, alongside compile/boundary verification of the Windows adapter.
