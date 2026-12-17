package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// InitVaultInput holds the target Vault path, Master Password, and optional Passkey enrollment parameters.
type InitVaultInput struct {
	Path           string
	MasterPassword vault.MasterPassword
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
	// ShortMasterPassword advises that the Master Password is shorter than recommended.
	ShortMasterPassword bool
}

// InitVault verifies no Vault already exists at Path before running KDF or hardware Passkey enrollment,
// generates and wraps a fresh 256-bit Vault Key, and persists the new Vault.
func (n *Nook) InitVault(ctx context.Context, in InitVaultInput) (InitVaultOutput, error) {
	defer in.MasterPassword.Zero()

	if err := n.checkVaultAdapters(ctx); err != nil {
		return InitVaultOutput{}, err
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return InitVaultOutput{}, errors.New("vault path is required")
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
		VaultID:             header.ID,
		KeySlotID:           pwSlot.ID,
		PasskeySlotID:       passkeySlotID,
		Path:                path,
		CreatedAt:           header.CreatedAt,
		ShortMasterPassword: in.MasterPassword.IsShort(),
	}, nil
}
