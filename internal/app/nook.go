package app

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// Config supplies the driven adapters for a Nook application module.
// Entropy defaults to crypto/rand.Reader and Clock defaults to SystemClock{}.
type Config struct {
	Store         VaultStore
	Crypto        VaultCrypto
	SSHKeys       SSHKeyCodec
	Passkeys      PasskeyProvider
	IdentityFiles IdentityFileWriter
	Processes     ProcessLauncher
	Entropy       io.Reader
	Clock         Clock
}

// Nook is the top-level application module owning standalone secret generation, Vault lifecycle,
// Key Slot authentication/rotation, opening unlocked Vault Sessions, and running commands with Secret References.
type Nook struct {
	store         VaultStore
	crypto        VaultCrypto
	sshCodec      SSHKeyCodec
	passkeys      PasskeyProvider
	identityFiles IdentityFileWriter
	launcher      ProcessLauncher
	entropy       io.Reader
	clock         Clock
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
		sshCodec:      cfg.SSHKeys,
		passkeys:      cfg.Passkeys,
		identityFiles: cfg.IdentityFiles,
		launcher:      cfg.Processes,
		entropy:       entropy,
		clock:         clock,
	}
}

func (n *Nook) checkConfigured(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if n == nil {
		return errors.New("nook application is not configured")
	}
	return nil
}

func (n *Nook) checkVaultAdapters(ctx context.Context) error {
	if err := n.checkConfigured(ctx); err != nil {
		return err
	}
	if n.store == nil || n.crypto == nil {
		return errors.New("vault persistence and crypto adapters are required")
	}
	return nil
}

// requireVaultPath trims path and rejects a blank one.
func requireVaultPath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("vault path is required")
	}
	return path, nil
}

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

// VaultStore is the persistence seam for Vault files: their headers and Key Slots, and their Entries once unlocked.
// Callers pass a path that is not blank.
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
