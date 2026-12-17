package app

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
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
