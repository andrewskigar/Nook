# 07: Key Slot Inspection, Master Password Rotation, and Lockout Guard

**What to build:** Enable users to inspect all Key Slots enrolled on their Vault (`nook key list`), rotate their Master Password without re-encrypting Entries (`nook key change-password`), and revoke retired Key Slots (`nook key remove`) while enforcing the domain lockout invariant that the last remaining Key Slot can never be removed.

**Blocked by:** 03: Add and Get Login Entry Tracer Bullet

**Status:** resolved

- [x] `nook key list` unlocks the Vault and displays each enrolled Key Slot's slot identifier, credential kind, human-readable label, and creation timestamp (in tabular or `--json` output) without exposing raw cryptographic salts or wrapped key bytes.
- [x] `nook key change-password` verifies the current unlock credential, prompts securely for a new Master Password (or reads from stdin), generates a fresh salt, and re-wraps the existing 256-bit Vault Key in the Master Password Key Slot—allowing all previously created Entries to remain readable under the new Master Password while the old Master Password immediately stops working, without rewriting Entry ciphertexts.
- [x] `nook key remove <slot-id>` revokes the targeted Key Slot after unlocking the Vault (with interactive confirmation or `--force`).
- [x] Attempting to remove a Key Slot when only 1 Key Slot remains on the Vault fails with a domain lockout-prevention error and leaves the Key Slot intact.
- [x] Domain unit tests and Action integration tests verify Key Slot listing, O(1) Master Password rotation preserving existing Entries, slot revocation, and last-slot lockout protection.
