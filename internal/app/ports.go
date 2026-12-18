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

	// ErrSessionClosed reports an operation attempted on a closed VaultSession or UnlockedVault.
	ErrSessionClosed = errors.New("vault session is closed")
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

// EntryReader reads Entries inside any scope of an UnlockedVault.
type EntryReader interface {
	// ListMetadata decrypts every Entry's Metadata and no Secret.
	ListMetadata(ctx context.Context) ([]entry.Metadata, error)
	// LoadMetadata decrypts one Entry's Metadata, reporting entry.ErrEntryNotFound when it no longer exists.
	LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error)
	// OpenEntry decrypts the Secret belonging to meta. The caller must invoke Entry.Zero().
	OpenEntry(ctx context.Context, meta entry.Metadata) (*entry.Entry, error)
}

// VaultReader is what an action can do inside a read scope.
type VaultReader interface {
	EntryReader
	ListKeySlots(ctx context.Context) ([]vault.KeySlot, error)
}

// VaultWriter is what an action can do inside a write scope. Changes commit together when the scope succeeds.
// Saving an Entry that no longer exists reports entry.ErrEntryNotFound.
type VaultWriter interface {
	EntryReader
	InsertEntry(ctx context.Context, e *entry.Entry) error
	// SaveMetadata replaces an Entry's Metadata and leaves its Secret untouched.
	SaveMetadata(ctx context.Context, meta entry.Metadata) error
	// SaveEntry replaces both an Entry's Metadata and its Secret.
	SaveEntry(ctx context.Context, e *entry.Entry) error
	DeleteEntries(ctx context.Context, ids []id.UUID) error
}

// UnlockedVault is an open Vault with its Entry subkeys derived: the persistence seam behind a VaultSession.
// It speaks Entries, never ciphertext, and is safe for concurrent use, including a Close from an idle auto-lock timer.
//
// Scopes must not nest, because a pending Close would deadlock the inner one, and fn must not wait on the user.
// Once closed, every method reports ErrSessionClosed.
type UnlockedVault interface {
	// Read runs fn in a read scope: the Vault stays open until fn returns, and Close waits for it.
	Read(ctx context.Context, fn func(r VaultReader) error) error
	// Write runs fn in a scope whose reads and changes share one immediate write transaction.
	// An error or panic from fn rolls everything back.
	Write(ctx context.Context, fn func(w VaultWriter) error) error
	// RemoveKeySlot revokes a Key Slot, re-checking the last-slot lockout rule in its own transaction.
	RemoveKeySlot(ctx context.Context, slotID id.UUID) error
	// Check reports why a scope could not start now, so an action can fail before asking the user anything.
	Check(ctx context.Context) error
	// Close waits for running scopes, zeroes the Entry subkeys, and releases the Vault file.
	Close() error
}

// VaultStore is the persistence seam for Vault files: their headers and Key Slots, and their Entries once unlocked.
type VaultStore interface {
	VaultExists(ctx context.Context, path string) (bool, error)
	CreateVault(ctx context.Context, path string, header vault.Header, slots []vault.KeySlot) error
	ReadVaultMetadata(ctx context.Context, path string) (vault.Header, []vault.KeySlot, error)
	AddKeySlot(ctx context.Context, path string, slot vault.KeySlot) error
	ReplaceMasterPasswordSlot(ctx context.Context, path string, newSlot vault.KeySlot) error
	// OpenVault opens the Vault at path and derives its Entry subkeys from vaultKey, which it does not keep.
	OpenVault(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (UnlockedVault, error)
}

// VaultCrypto is the cryptographic seam that wraps the Vault Key into Key Slots and unwraps it again.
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
