package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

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

// InitVault validates the Master Password, generates and wraps a fresh 256-bit Vault Key,
// optionally enrolls a Passkey Key Slot, and persists the new Vault.
func (n *Nook) InitVault(ctx context.Context, in InitVaultInput) (InitVaultOutput, error) {
	defer in.MasterPassword.Zero()

	if err := ctx.Err(); err != nil {
		return InitVaultOutput{}, err
	}
	if n == nil {
		return InitVaultOutput{}, errors.New("nook application is not configured")
	}
	if n.store == nil || n.crypto == nil {
		return InitVaultOutput{}, errors.New("vault persistence and crypto adapters are required")
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return InitVaultOutput{}, errors.New("vault path is required")
	}
	if err := vault.ValidateMasterPassword(in.MasterPassword); err != nil {
		return InitVaultOutput{}, err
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
		pkSlot, err := enrollPasskeyKeySlot(ctx, header, vaultKey, in.PasskeyLabel, n.passkeys, n.crypto, n.entropy, now)
		if err != nil {
			return InitVaultOutput{}, err
		}
		slots = append(slots, pkSlot)
		idCopy := pkSlot.ID
		passkeySlotID = &idCopy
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
