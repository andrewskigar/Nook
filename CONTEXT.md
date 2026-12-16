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
An independently wrapped copy of the Vault Key bound to one specific Unlock Credential.
_Avoid_: Auth method, login method, wrapper

**Master Password**:
A user-memorized secret used to unlock a password-protected Key Slot.
_Avoid_: Master key, PIN

**Passkey**:
A FIDO2 hardware or platform authenticator credential used to unlock a passkey-protected Key Slot.
_Avoid_: Security key, token, biometric

**Unlock Credential**:
What a user presents to open a Key Slot and recover the Vault Key: a Master Password, or a Passkey (optionally naming which Passkey Key Slot to use).
_Avoid_: Auth method, login, factor

**Vault Session**:
An active, unlocked capability through which callers operate on a Vault's Entries and Key Slots without exposing raw key material, persistence mechanics, or unlock mechanics.
_Avoid_: Auth token, login session, connection

### Entries & Secrets

**Entry**:
A managed Vault record pairing Entry Metadata and a lifecycle state with a typed Secret.
_Avoid_: Item, record, account, credential

**Entry Metadata**:
The descriptive summary of an Entry (title, kind, optional username/identifier and primary URL, tags, and timestamps) accessible when listing an unlocked Vault without revealing any Secret.
_Avoid_: Header, preview, index row

**Secret**:
The high-sensitivity typed content protected inside an Entry and revealed only on explicit retrieval.
_Avoid_: Payload, blob, data

**Secret Field**:
One named, revealable part of a Secret (such as a Login's password or an SSH Key's fingerprint), marked sensitive when it must stay masked unless explicitly revealed.
_Avoid_: Attribute, property, column

**Primary Field**:
The Secret Field a Secret offers when a single value is wanted, such as for copying to the clipboard or resolving a Secret Reference: a Login's password, a Secure Note's content, an API Token's token, or an SSH Key's public key (never its private key).
_Avoid_: Main field, default secret

**Secret Reference**:
A URI identifying an Active Entry's Primary Field (or a named Secret Field or Entry Metadata field) so a credential can be resolved at runtime without storing plaintext secrets on disk or in command arguments.
_Avoid_: Secret URI, env template, credential link

**Login**:
A Secret type representing password-based authentication credentials for an external service (current password, notes, and Rotation History, paired with the username and primary URL in Entry Metadata).
_Avoid_: Account, site, login entry

**Secure Note**:
A Secret type representing freeform sensitive text not associated with any service username or URL.
_Avoid_: Memo, text document, snippet

**API Token**:
A Secret type representing an access token issued by an external service (token value, optional scopes and expiration timestamp, notes, and Rotation History, paired with the optional identifier and primary URL in Entry Metadata).
_Avoid_: API key, personal access token, bearer secret

**SSH Key**:
A Secret type representing an SSH keypair credential (its SSH Key Material and notes, paired with the optional username and host URL in Entry Metadata).
_Avoid_: Keypair, certificate, identity file

**SSH Key Material**:
The validated private key, optional key passphrase, derived public key, and fingerprint that together form an SSH Key's credential, whether newly generated or imported; replacing it discards the old material without Rotation History.
_Avoid_: Keypair, key data, key blob

**SSH Key Export**:
Writing an SSH Key's private key (exactly as stored, including any key passphrase encryption) and its public key out of the Vault as OpenSSH identity files on disk, leaving the Entry unchanged.
_Avoid_: Dump, backup, extract, download

**Rotation History**:
The bounded list of previous credential values and rotation timestamps retained inside a Login or API Token when its password or token is replaced.
_Avoid_: Password history, audit log, changelog, versions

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
A generated secret formed from randomly chosen words joined by a separator, distinct from a memorized Master Password or an SSH key passphrase.
_Avoid_: Master password, recovery phrase, key passphrase
