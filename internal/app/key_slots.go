package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ErrKeySlotRemovalAborted reports that the user declined interactive Key Slot removal confirmation.
var ErrKeySlotRemovalAborted = errors.New("key slot removal aborted by user")

// AddPasskeySlotInput carries the Vault path, the Unlock Credential proving access, and the new slot label.
type AddPasskeySlotInput struct {
	Path       string
	Credential UnlockCredential
	Label      string
}

// AddPasskeySlot authenticates the Unlock Credential, registers a PRF Passkey, wraps the Vault Key,
// and appends the new Key Slot.
func (n *Nook) AddPasskeySlot(ctx context.Context, in AddPasskeySlotInput) (vault.KeySlotSummary, error) {
	defer zeroCredential(in.Credential)

	unlocked, err := n.authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return vault.KeySlotSummary{}, err
	}
	defer unlocked.zero()

	newSlot, err := n.enrollPasskeyKeySlot(ctx, unlocked.header, unlocked.vaultKey, in.Label, n.clock.Now().UTC())
	if err != nil {
		return vault.KeySlotSummary{}, err
	}

	if err := n.store.AddKeySlot(ctx, unlocked.path, newSlot); err != nil {
		return vault.KeySlotSummary{}, err
	}

	return newSlot.Summary(), nil
}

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

// ListKeySlots loads enrolled Key Slots from the unlocked Vault and projects each into a public KeySlotSummary.
func (s *VaultSession) ListKeySlots(ctx context.Context) ([]vault.KeySlotSummary, error) {
	if err := s.rlockReady(ctx); err != nil {
		return nil, err
	}
	defer s.mu.RUnlock()

	slots, err := s.store.ListKeySlots(ctx)
	if err != nil {
		return nil, err
	}

	summaries := make([]vault.KeySlotSummary, 0, len(slots))
	for _, slot := range slots {
		summaries = append(summaries, slot.Summary())
	}
	return summaries, nil
}

// RemoveKeySlotInput specifies the target Key Slot selector and optional interactive confirmation callback.
type RemoveKeySlotInput struct {
	Selector string
	Confirm  func(target vault.KeySlotSummary) (bool, error)
}

// RemoveKeySlot resolves the target Key Slot, verifies removing it will not lock the Vault,
// seeks confirmation if configured, and removes it.
func (s *VaultSession) RemoveKeySlot(ctx context.Context, in RemoveKeySlotInput) (vault.KeySlotSummary, error) {
	if err := s.rlockReady(ctx); err != nil {
		return vault.KeySlotSummary{}, err
	}
	if strings.TrimSpace(in.Selector) == "" {
		s.mu.RUnlock()
		return vault.KeySlotSummary{}, vault.ErrEmptyKeySlotSelector
	}
	slots, err := s.store.ListKeySlots(ctx)
	s.mu.RUnlock()
	if err != nil {
		return vault.KeySlotSummary{}, err
	}

	matched, err := vault.ResolveKeySlotSelector(slots, in.Selector)
	if err != nil {
		return vault.KeySlotSummary{}, err
	}
	if err := vault.EnsureCanRemoveSlot(slots, matched.ID); err != nil {
		return vault.KeySlotSummary{}, err
	}

	summary := matched.Summary()
	if in.Confirm != nil {
		ok, err := in.Confirm(summary)
		if err != nil {
			return vault.KeySlotSummary{}, err
		}
		if !ok {
			return vault.KeySlotSummary{}, ErrKeySlotRemovalAborted
		}
	}

	if err := s.rlockReady(ctx); err != nil {
		return vault.KeySlotSummary{}, err
	}
	defer s.mu.RUnlock()

	if err := s.store.RemoveKeySlot(ctx, matched.ID); err != nil {
		return vault.KeySlotSummary{}, err
	}

	return summary, nil
}
