package app

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ChangeMasterPasswordInput carries the Vault path, the Unlock Credential proving access
// (current Master Password or a Passkey), and the new Master Password.
type ChangeMasterPasswordInput struct {
	Path              string
	Credential        UnlockCredential
	NewMasterPassword *secret.Bytes
	Label             string
}

// ChangeMasterPassword authenticates the Unlock Credential, re-wraps the existing 256-bit Vault Key
// with a fresh salt, and replaces the Master Password Key Slot atomically in O(1).
func (n *Nook) ChangeMasterPassword(ctx context.Context, in ChangeMasterPasswordInput) (vault.KeySlotSummary, error) {
	defer zeroCredential(in.Credential)
	defer in.NewMasterPassword.Zero()

	if err := n.checkConfigured(ctx); err != nil {
		return vault.KeySlotSummary{}, err
	}
	if err := vault.ValidateMasterPassword(in.NewMasterPassword); err != nil {
		return vault.KeySlotSummary{}, err
	}

	unlocked, err := n.authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return vault.KeySlotSummary{}, err
	}
	defer unlocked.zero()

	label := cmp.Or(strings.TrimSpace(in.Label), replacedPasswordSlotLabel(unlocked), vault.DefaultPasswordSlotLabel)

	newSlot, err := n.crypto.WrapMasterPasswordSlot(unlocked.header, unlocked.vaultKey, in.NewMasterPassword, label, n.clock.Now().UTC())
	if err != nil {
		return vault.KeySlotSummary{}, err
	}

	if err := n.store.ReplaceMasterPasswordSlot(ctx, unlocked.path, newSlot); err != nil {
		return vault.KeySlotSummary{}, err
	}

	return newSlot.Summary(), nil
}

// replacedPasswordSlotLabel is the label of the Master Password Key Slot a rotation replaces, whichever Key Slot authenticated it.
func replacedPasswordSlotLabel(v authenticatedVault) string {
	if v.matched.Kind == vault.SlotKindMasterPassword {
		return v.matched.Label
	}
	if i := slices.IndexFunc(v.slots, func(s vault.KeySlot) bool { return s.Kind == vault.SlotKindMasterPassword }); i >= 0 {
		return v.slots[i].Label
	}
	return ""
}
