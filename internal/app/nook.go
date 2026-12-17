package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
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
	Entropy       io.Reader
	Clock         Clock
}

// Nook is the top-level application module owning standalone secret generation, Vault lifecycle,
// Key Slot authentication/rotation, and opening unlocked Vault Sessions.
type Nook struct {
	store         VaultStore
	crypto        VaultCrypto
	sshCodec      SSHKeyCodec
	passkeys      PasskeyProvider
	identityFiles IdentityFileWriter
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

// GeneratePasswordOutput holds the newly generated zeroing secret, policy kind, and theoretical entropy in bits.
type GeneratePasswordOutput struct {
	Secret      *secret.Bytes
	Kind        secret.PolicyKind
	EntropyBits float64
}

// GeneratePassword validates policy (defaulting to DefaultCharacterPolicy when unset) and generates a secret.
func (n *Nook) GeneratePassword(ctx context.Context, policy secret.PasswordPolicy) (GeneratePasswordOutput, error) {
	if err := n.checkConfigured(ctx); err != nil {
		return GeneratePasswordOutput{}, err
	}

	if policy.Kind == "" {
		policy = secret.DefaultCharacterPolicy()
	}

	generated, err := policy.Generate(n.entropy)
	if err != nil {
		return GeneratePasswordOutput{}, err
	}

	return GeneratePasswordOutput{
		Secret:      generated,
		Kind:        policy.Kind,
		EntropyBits: policy.EntropyBits(),
	}, nil
}

// InitVaultInput holds the target Vault path, Master Password, and optional Passkey enrollment parameters.
type InitVaultInput struct {
	Path           string
	MasterPassword *secret.Bytes
	SlotLabel      string
	EnrollPasskey  bool
	PasskeyLabel   string
}

// InitVaultOutput reports the newly initialized Vault identity and initial Key Slot metadata.
type InitVaultOutput struct {
	VaultID       id.UUID
	KeySlotID     id.UUID
	PasskeySlotID *id.UUID
	Path          string
	CreatedAt     time.Time
}

// InitVault validates the Master Password, verifies no Vault already exists at Path before running KDF
// or hardware Passkey enrollment, generates and wraps a fresh 256-bit Vault Key, and persists the new Vault.
func (n *Nook) InitVault(ctx context.Context, in InitVaultInput) (InitVaultOutput, error) {
	defer in.MasterPassword.Zero()

	if err := n.checkVaultAdapters(ctx); err != nil {
		return InitVaultOutput{}, err
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return InitVaultOutput{}, errors.New("vault path is required")
	}
	if err := vault.ValidateMasterPassword(in.MasterPassword); err != nil {
		return InitVaultOutput{}, err
	}

	// Refuse an existing Vault path up front so --with-passkey never strands an orphaned credential on an authenticator.
	exists, err := n.store.VaultExists(ctx, path)
	if err != nil {
		return InitVaultOutput{}, err
	}
	if exists {
		return InitVaultOutput{}, fmt.Errorf("%w: %s", vault.ErrVaultAlreadyExists, path)
	}

	now := n.clock.Now().UTC()
	header, err := vault.NewHeader(now, n.entropy)
	if err != nil {
		return InitVaultOutput{}, err
	}

	vaultKey, err := vault.NewVaultKey(n.entropy)
	if err != nil {
		return InitVaultOutput{}, err
	}
	defer vaultKey.Zero()

	pwSlot, err := n.crypto.WrapMasterPasswordSlot(header, vaultKey, in.MasterPassword, in.SlotLabel, now)
	if err != nil {
		return InitVaultOutput{}, err
	}

	slots := []vault.KeySlot{pwSlot}
	var passkeySlotID *id.UUID
	if in.EnrollPasskey {
		pkSlot, err := n.enrollPasskeyKeySlot(ctx, header, vaultKey, in.PasskeyLabel, now)
		if err != nil {
			return InitVaultOutput{}, err
		}
		slots = append(slots, pkSlot)
		passkeySlotID = new(pkSlot.ID)
	}

	if err := n.store.CreateVault(ctx, path, header, slots); err != nil {
		return InitVaultOutput{}, err
	}

	return InitVaultOutput{
		VaultID:       header.ID,
		KeySlotID:     pwSlot.ID,
		PasskeySlotID: passkeySlotID,
		Path:          path,
		CreatedAt:     header.CreatedAt,
	}, nil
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

	unlocked, err := n.authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return nil, err
	}
	defer unlocked.zero()

	cipher, err := n.crypto.OpenEntryCipher(unlocked.header, unlocked.vaultKey)
	if err != nil {
		return nil, err
	}

	sessStore, err := n.store.OpenSession(ctx, unlocked.path)
	if err != nil {
		cipher.Zero()
		return nil, err
	}

	return &VaultSession{
		unlockedVault: &unlockedVault{store: sessStore, cipher: cipher},
		sshCodec:      n.sshCodec,
		identityFiles: n.identityFiles,
		entropy:       n.entropy,
		clock:         n.clock,
	}, nil
}
