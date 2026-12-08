# Multi-slot envelope encryption and split entry ciphertexts

Nook encrypts Vault contents with a random 256-bit Vault Key wrapped independently per credential in Key Slots (Argon2id for Master Password, FIDO2 `hmac-secret` / WebAuthn PRF for Passkeys), and derives separate HKDF subkeys to encrypt Entry Metadata and Secret payloads as distinct XChaCha20-Poly1305 ciphertexts bound via Associated Data. This lets multiple credentials unlock the same offline Vault without re-encrypting Entries on credential rotation, and ensures `ListEntries` never decrypts passwords or notes into memory.

## Considered Options

- **Encrypting Entries directly with a Master Password KDF**: rejected because changing the Master Password requires re-encrypting every Entry, and Passkeys cannot share the Vault without storing the Master Password.
- **WebAuthn signature + OS Keyring key storage for Passkeys**: rejected as the primary Passkey mechanism because standard signatures produce no symmetric key and OS keyrings expose secrets to any local process running as the same OS user without hardware presence.
- **Single ciphertext blob per Entry**: rejected because listing or searching Titles and Usernames would decrypt every password in the Vault into memory on every `list` command.

## Consequences

- Filtering and searching by Title, Username, URL, or Tag happens in memory after decrypting Entry Metadata blobs rather than via SQL `WHERE` clauses.
- Every AEAD ciphertext must bind `VaultID || EntryID || BlobKind || FormatVersion` in Associated Data so an attacker with file access cannot swap Metadata or Secret blobs across Entries.
