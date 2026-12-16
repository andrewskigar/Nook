package app

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ErrInvalidUnlockCredential reports that no enrolled Key Slot accepted the supplied Unlock Credential.
var ErrInvalidUnlockCredential = errors.New("invalid unlock credential or corrupted key slot")

// EntryCipher seals and opens Entry Metadata and Secret ciphertexts for one unlocked Vault Session.
type EntryCipher interface {
	SealMetadata(meta entry.Metadata) ([]byte, error)
	OpenMetadata(entryID id.UUID, blob []byte) (entry.Metadata, error)
	SealSecret(entryID id.UUID, sec secret.Value) ([]byte, error)
	OpenSecret(entryID id.UUID, blob []byte) (secret.Value, error)
	Zero()
}

// SessionStore is the persistence seam hidden inside an unlocked VaultSession.
type SessionStore interface {
	SaveEntry(ctx context.Context, e *entry.Entry) error
	SaveMetadata(ctx context.Context, meta entry.Metadata) error
	LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error)
	DeleteEntries(ctx context.Context, ids []id.UUID) error
	ListMetadata(ctx context.Context) ([]entry.Metadata, error)
	LoadSecret(ctx context.Context, entryID id.UUID) (secret.Value, error)
	ListKeySlots(ctx context.Context) ([]vault.KeySlot, error)
	RemoveKeySlot(ctx context.Context, slotID id.UUID) error
	Close() error
}

// VaultStore is the cohesive persistence seam for Vault headers, Key Slots, and unlocked Vault Sessions.
type VaultStore interface {
	CreateVault(ctx context.Context, path string, header vault.Header, slots []vault.KeySlot) error
	ReadVaultMetadata(ctx context.Context, path string) (vault.Header, []vault.KeySlot, error)
	AddKeySlot(ctx context.Context, path string, slot vault.KeySlot) error
	ReplaceMasterPasswordSlot(ctx context.Context, path string, newSlot vault.KeySlot) error
	OpenSession(ctx context.Context, path string, cipher EntryCipher) (SessionStore, error)
}

// VaultCrypto is the cohesive cryptographic seam for Key Slot wrapping, Entry subkey derivation, and OpenSSH key codecs (ADR-0003).
type VaultCrypto interface {
	WrapMasterPasswordSlot(
		header vault.Header,
		vaultKey *secret.Bytes,
		masterPassword *secret.Bytes,
		label string,
		now time.Time,
	) (vault.KeySlot, error)
	UnwrapMasterPasswordSlot(header vault.Header, slot vault.KeySlot, masterPassword *secret.Bytes) (*secret.Bytes, error)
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
	SSHKeyCodec
}

// Config supplies the driven adapters for a Nook application module.
// Entropy defaults to crypto/rand.Reader and Clock defaults to SystemClock{}.
type Config struct {
	Store         VaultStore
	Crypto        VaultCrypto
	Passkeys      PasskeyProvider
	IdentityFiles IdentityFileWriter
	Entropy       EntropySource
	Clock         Clock
}

// Nook is the top-level application module owning standalone secret generation, Vault lifecycle,
// Key Slot authentication/rotation, and opening unlocked Vault Sessions.
type Nook struct {
	store         VaultStore
	crypto        VaultCrypto
	passkeys      PasskeyProvider
	identityFiles IdentityFileWriter
	entropy       EntropySource
	clock         Clock
	auth          *vaultKeyAuthenticator
}

// New constructs a Nook application module from cfg.
func New(cfg Config) *Nook {
	entropy := cfg.Entropy
	if entropy == nil {
		entropy = rand.Reader
	}
	clock := cfg.Clock
	if clock == nil {
		clock = SystemClock{}
	}
	return &Nook{
		store:         cfg.Store,
		crypto:        cfg.Crypto,
		passkeys:      cfg.Passkeys,
		identityFiles: cfg.IdentityFiles,
		entropy:       entropy,
		clock:         clock,
		auth:          newVaultKeyAuthenticator(cfg.Store, cfg.Crypto, cfg.Passkeys),
	}
}

// UnlockVaultInput carries the target Vault path and the Unlock Credential to open it with.
type UnlockVaultInput struct {
	Path       string
	Credential UnlockCredential
}

// UnlockVault authenticates the Unlock Credential, zeroes it, derives HKDF Entry subkeys,
// and returns an unlocked VaultSession capability.
func (n *Nook) UnlockVault(ctx context.Context, in UnlockVaultInput) (*VaultSession, error) {
	defer zeroCredential(in.Credential)

	if n == nil {
		return nil, errors.New("nook application is not configured")
	}
	if n.store == nil || n.crypto == nil {
		return nil, errors.New("vault persistence and crypto adapters are required")
	}

	unlocked, err := n.auth.authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return nil, err
	}
	defer unlocked.zero()

	cipher, err := n.crypto.OpenEntryCipher(unlocked.header, unlocked.vaultKey)
	if err != nil {
		return nil, err
	}

	sessStore, err := n.store.OpenSession(ctx, unlocked.path, cipher)
	if err != nil {
		cipher.Zero()
		return nil, err
	}

	return &VaultSession{
		store:         sessStore,
		sshCodec:      n.crypto,
		identityFiles: n.identityFiles,
		entropy:       n.entropy,
		clock:         n.clock,
	}, nil
}
