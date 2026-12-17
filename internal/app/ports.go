package app

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

var (
	// ErrInvalidUnlockCredential reports that no enrolled Key Slot accepted the supplied Unlock Credential.
	ErrInvalidUnlockCredential = errors.New("invalid unlock credential or corrupted key slot")

	// ErrMissingUnlockCredential reports that an operation was asked to authenticate without any Unlock Credential.
	ErrMissingUnlockCredential = errors.New("unlock credential is required")

	// ErrSessionClosed reports an operation attempted on a closed VaultSession or SessionStore.
	ErrSessionClosed = errors.New("vault session is closed")

	// ErrCiphertextNotFound reports that no encrypted Entry row exists for the requested Entry ID.
	ErrCiphertextNotFound = errors.New("entry ciphertext not found")
)

// Clock supplies the current wall-clock time for deterministic testing.
type Clock interface {
	Now() time.Time
}

// SystemClock returns the current UTC system time.
type SystemClock struct{}

// Now returns time.Now().UTC().
func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}

// MetadataCiphertext pairs an Entry's UUIDv7 with its opaque AEAD-encrypted Entry Metadata ciphertext.
type MetadataCiphertext struct {
	EntryID    id.UUID
	Ciphertext []byte
}

// EntryCipher seals and opens Entry Metadata and Secret ciphertexts for one unlocked Vault Session.
type EntryCipher interface {
	SealMetadata(meta entry.Metadata) ([]byte, error)
	OpenMetadata(entryID id.UUID, blob []byte) (entry.Metadata, error)
	SealSecret(entryID id.UUID, sec secret.Value) ([]byte, error)
	OpenSecret(entryID id.UUID, blob []byte) (secret.Value, error)
	Zero()
}

// EntryCiphertextReader reads opaque Entry ciphertexts, inside or outside a write transaction.
type EntryCiphertextReader interface {
	ListMetadataCiphertexts(ctx context.Context) ([]MetadataCiphertext, error)
	LoadMetadataCiphertext(ctx context.Context, entryID id.UUID) ([]byte, error)
	LoadSecretCiphertext(ctx context.Context, entryID id.UUID) ([]byte, error)
}

// EntryWriteTx performs opaque Entry ciphertext reads and mutations inside one IMMEDIATE ACID transaction.
type EntryWriteTx interface {
	EntryCiphertextReader
	InsertEntryCiphertexts(ctx context.Context, entryID id.UUID, metaCiphertext, secretCiphertext []byte) error
	UpdateEntryCiphertexts(ctx context.Context, entryID id.UUID, metaCiphertext, secretCiphertext []byte) error
	UpdateMetadataCiphertext(ctx context.Context, entryID id.UUID, metaCiphertext []byte) error
	DeleteEntryCiphertexts(ctx context.Context, ids []id.UUID) error
}

// SessionStore is the opaque-ciphertext persistence seam hidden inside an unlocked VaultSession.
type SessionStore interface {
	EntryCiphertextReader
	InEntryWriteTx(ctx context.Context, fn func(tx EntryWriteTx) error) error
	ListKeySlots(ctx context.Context) ([]vault.KeySlot, error)
	RemoveKeySlot(ctx context.Context, slotID id.UUID) error
	Close() error
}

// VaultStore is the cohesive persistence seam for Vault headers, Key Slots, and unlocked Vault Sessions.
type VaultStore interface {
	VaultExists(ctx context.Context, path string) (bool, error)
	CreateVault(ctx context.Context, path string, header vault.Header, slots []vault.KeySlot) error
	ReadVaultMetadata(ctx context.Context, path string) (vault.Header, []vault.KeySlot, error)
	AddKeySlot(ctx context.Context, path string, slot vault.KeySlot) error
	ReplaceMasterPasswordSlot(ctx context.Context, path string, newSlot vault.KeySlot) error
	OpenSession(ctx context.Context, path string) (SessionStore, error)
}

// VaultCrypto is the cohesive cryptographic seam for Key Slot wrapping and Entry subkey derivation.
type VaultCrypto interface {
	WrapMasterPasswordSlot(
		header vault.Header,
		vaultKey *secret.Bytes,
		masterPassword vault.MasterPassword,
		label string,
		now time.Time,
	) (vault.KeySlot, error)
	UnwrapMasterPasswordSlot(header vault.Header, slot vault.KeySlot, masterPassword vault.MasterPassword) (*secret.Bytes, error)
	WrapPasskeySlot(
		header vault.Header,
		vaultKey *secret.Bytes,
		slotID id.UUID,
		label string,
		params vault.PasskeyParams,
		prfSecret *secret.Bytes,
		now time.Time,
	) (vault.KeySlot, error)
	UnwrapPasskeySlot(header vault.Header, slot vault.KeySlot, prfSecret *secret.Bytes) (*secret.Bytes, error)
	OpenEntryCipher(header vault.Header, vaultKey *secret.Bytes) (EntryCipher, error)
}

// SSHKeyCodec is the narrow consumer-defined port isolating OpenSSH private key parsing and generation (ADR-0003).
type SSHKeyCodec interface {
	GenerateEd25519(comment string, passphrase *secret.Bytes) (privateKey *secret.Bytes, publicKey, fingerprint string, err error)
	ParsePrivateKey(privateKey, passphrase *secret.Bytes) (publicKey, fingerprint string, err error)
}

// PasskeyRegistration describes an authenticator registration + initial PRF evaluation request.
type PasskeyRegistration struct {
	RPID        string
	UserID      []byte
	UserName    string
	DisplayName string
	Salt        []byte
}

// PasskeyEnrollment holds the newly registered FIDO2 Credential ID and evaluated 32-byte PRF secret.
type PasskeyEnrollment struct {
	CredentialID []byte
	PRFSecret    *secret.Bytes
}

// PasskeyAssertion describes an assertion request evaluating a stored Passkey's per-slot 32-byte PRF salt.
type PasskeyAssertion struct {
	RPID         string
	CredentialID []byte
	Salt         []byte
}

// PasskeyProvider is the narrow consumer-defined port interfacing with FIDO2 / WebAuthn PRF authenticators.
type PasskeyProvider interface {
	Enroll(ctx context.Context, req PasskeyRegistration) (PasskeyEnrollment, error)
	AssertPRF(ctx context.Context, req PasskeyAssertion) (*secret.Bytes, error)
}

// IdentityKeypairWrite describes one transactional OpenSSH identity file export.
// PublicPath is empty when the caller opted out of writing <path>.pub; EnsureDir is non-empty when the
// default SSH directory should be created owner-only if absent; Force replaces existing targets atomically.
type IdentityKeypairWrite struct {
	PrivatePath string
	PrivateKey  []byte
	PublicPath  string
	PublicKey   []byte
	EnsureDir   string
	Force       bool
}

// IdentityFileWriter is the narrow consumer-defined port that persists OpenSSH identity files for SSH Key Export.
// WriteKeypair enforces owner-only permissions on PrivatePath (and EnsureDir if created), refuses existing
// targets unless Force is set, rolls back partial creates, and reports the created directory (if any).
type IdentityFileWriter interface {
	WriteKeypair(req IdentityKeypairWrite) (createdDir string, err error)
}

// ChildProcess describes one child process to run. Mask lists sensitive values to replace in Stdout and Stderr;
// when it is empty the child gets the streams as they are.
type ChildProcess struct {
	Command string
	Args    []string
	Env     []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Mask    [][]byte
}

// ChildProcessExit reports how a child process ended. FlushErr is set when a child that exited non-zero also left
// masked output that could not be written.
type ChildProcessExit struct {
	Code     int
	FlushErr error
}

// ProcessLauncher is the narrow consumer-defined port that runs child processes.
// Launch waits for the child and reports a non-zero exit code as a result, not an error. It owns and wipes Mask
// before the child starts.
type ProcessLauncher interface {
	Launch(ctx context.Context, p ChildProcess) (ChildProcessExit, error)
}
