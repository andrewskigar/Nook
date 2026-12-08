# Nook

Nook is a personal password manager for storing, generating, and unlocking sensitive secrets inside an encrypted local vault.

## Language

### Vault & Unlock

**Vault**:
An isolated, encrypted container holding a user's Entries and the Key Slots that control access to them.
_Avoid_: Database, store, keychain, repository

**Vault Key**:
The primary symmetric secret that encrypts and decrypts all Entries inside a Vault.
_Avoid_: Master key, data key

**Key Slot**:
An independently wrapped copy of the Vault Key bound to one specific unlock credential.
_Avoid_: Auth method, login method, wrapper

**Master Password**:
A user-memorized secret used to unlock a password-protected Key Slot.
_Avoid_: Master key, PIN

**Passkey**:
A FIDO2 hardware or platform authenticator credential used to unlock a passkey-protected Key Slot.
_Avoid_: Security key, token, biometric

**Vault Session**:
An active, unlocked capability granting Actions access to a Vault's Entries without exposing raw key material or unlock mechanics.
_Avoid_: Auth token, login session, connection

### Entries & Secrets

**Entry**:
A managed Vault record pairing Entry Metadata and a lifecycle state with a typed Secret.
_Avoid_: Item, record, account, credential

**Entry Metadata**:
The descriptive summary of an Entry (title, kind, username/identifier, primary URL, tags, and timestamps) accessible when listing an unlocked Vault without revealing any Secret.
_Avoid_: Header, preview, index row

**Secret**:
The high-sensitivity typed content protected inside an Entry and revealed only on explicit retrieval.
_Avoid_: Payload, blob, data

**Login**:
A Secret type representing authentication credentials for an external service (current password, notes, and Password History, paired with the username and URLs in Entry Metadata).
_Avoid_: Account, site, login entry

**Password History**:
The bounded list of previous passwords and rotation timestamps retained inside a Login when its password is updated.
_Avoid_: Audit log, changelog, versions

### Entry Lifecycle

**Active**:
The normal lifecycle state of an Entry available for everyday listing, lookup, and modification.
_Avoid_: Live, enabled, open

**Archived**:
The lifecycle state of a retired Entry kept for historical reference, omitted from default listings and read-only until restored.
_Avoid_: Inactive, disabled, hidden

**Trashed**:
The lifecycle state of a soft-deleted Entry awaiting either restoration or permanent removal.
_Avoid_: Deleted, recycled, soft-deleted

**Restore**:
The transition returning an Archived or Trashed Entry back to the Active state.
_Avoid_: Unarchive, undelete, recover

**Purge**:
The irreversible removal of one or more Trashed Entries from a Vault.
_Avoid_: Hard delete, expunge, wipe

### Secret Generation

**Password Policy**:
The rules governing how a new secret is generated, defining either character-set constraints or Passphrase structure.
_Avoid_: Generator config, complexity rules

**Passphrase**:
A generated secret formed from randomly chosen words joined by a separator, distinct from a user's memorized Master Password.
_Avoid_: Master password, recovery phrase
