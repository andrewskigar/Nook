package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ErrMissingUnlockCredential reports that an operation was asked to authenticate without any Unlock Credential.
var ErrMissingUnlockCredential = errors.New("unlock credential is required")

// UnlockCredential is what a user presents to open a Key Slot: a MasterPasswordCredential or a PasskeyCredential.
type UnlockCredential interface {
	openKeySlot(ctx context.Context, a *vaultKeyAuthenticator, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error)
	validate() error
	zero()
}

// MasterPasswordCredential opens a Master Password Key Slot. The operation receiving it owns and zeroes Password.
type MasterPasswordCredential struct {
	Password *secret.Bytes
}

func (c MasterPasswordCredential) validate() error { return vault.ValidateMasterPassword(c.Password) }

func (c MasterPasswordCredential) zero() { c.Password.Zero() }

func (c MasterPasswordCredential) openKeySlot(_ context.Context, a *vaultKeyAuthenticator, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error) {
	return unwrapWithMasterPassword(header, slots, a.crypto, c.Password)
}

// PasskeyCredential opens a Passkey Key Slot; Selector names which one when several are enrolled.
type PasskeyCredential struct {
	Selector string
}

func (PasskeyCredential) validate() error { return nil }

func (PasskeyCredential) zero() {}

func (c PasskeyCredential) openKeySlot(ctx context.Context, a *vaultKeyAuthenticator, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error) {
	return unwrapWithPasskey(ctx, header, slots, c.Selector, a.passkeys, a.crypto)
}

func zeroCredential(c UnlockCredential) {
	if c != nil {
		c.zero()
	}
}

// authenticatedVault is a Vault's Header and Key Slots together with the Vault Key recovered from the matched Key Slot.
type authenticatedVault struct {
	path     string
	header   vault.Header
	slots    []vault.KeySlot
	matched  vault.KeySlot
	vaultKey *secret.Bytes
}

func (v authenticatedVault) zero() { v.vaultKey.Zero() }

// vaultKeyAuthenticator turns a Vault path and an Unlock Credential into the Vault's 256-bit Vault Key.
type vaultKeyAuthenticator struct {
	store    VaultStore
	crypto   VaultCrypto
	passkeys PasskeyProvider
}

func newVaultKeyAuthenticator(store VaultStore, crypto VaultCrypto, passkeys PasskeyProvider) *vaultKeyAuthenticator {
	return &vaultKeyAuthenticator{
		store:    store,
		crypto:   crypto,
		passkeys: passkeys,
	}
}

// authenticate opens the Key Slot cred matches and returns the recovered Vault Key, which the caller must zero.
// It does not zero cred. Failures to open an enrolled Key Slot report ErrInvalidUnlockCredential.
func (a *vaultKeyAuthenticator) authenticate(ctx context.Context, path string, cred UnlockCredential) (authenticatedVault, error) {
	if err := ctx.Err(); err != nil {
		return authenticatedVault{}, err
	}
	if a == nil || a.store == nil || a.crypto == nil {
		return authenticatedVault{}, errors.New("vault persistence and crypto adapters are required")
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return authenticatedVault{}, errors.New("vault path is required")
	}
	if cred == nil {
		return authenticatedVault{}, ErrMissingUnlockCredential
	}
	if err := cred.validate(); err != nil {
		return authenticatedVault{}, err
	}

	header, slots, err := a.store.ReadVaultMetadata(ctx, path)
	if err != nil {
		return authenticatedVault{}, err
	}
	vaultKey, matched, err := cred.openKeySlot(ctx, a, header, slots)
	if err != nil {
		return authenticatedVault{}, err
	}
	return authenticatedVault{
		path:     path,
		header:   header,
		slots:    slots,
		matched:  matched,
		vaultKey: vaultKey,
	}, nil
}

func unwrapWithMasterPassword(
	header vault.Header,
	slots []vault.KeySlot,
	crypto VaultCrypto,
	masterPassword *secret.Bytes,
) (*secret.Bytes, vault.KeySlot, error) {
	var matched bool
	for _, slot := range slots {
		if slot.Kind != vault.SlotKindMasterPassword {
			continue
		}
		matched = true
		vaultKey, unwrapErr := crypto.UnwrapMasterPasswordSlot(header, slot, masterPassword)
		if unwrapErr == nil {
			return vaultKey, slot, nil
		}
	}
	if !matched {
		return nil, vault.KeySlot{}, fmt.Errorf("%w: no master password key slot enrolled", ErrInvalidUnlockCredential)
	}
	return nil, vault.KeySlot{}, ErrInvalidUnlockCredential
}

func unwrapWithPasskey(
	ctx context.Context,
	header vault.Header,
	slots []vault.KeySlot,
	selector string,
	provider PasskeyProvider,
	crypto VaultCrypto,
) (*secret.Bytes, vault.KeySlot, error) {
	if provider == nil || crypto == nil {
		return nil, vault.KeySlot{}, errors.New("passkey unlock is not configured")
	}

	var passkeySlots []vault.KeySlot
	for _, s := range slots {
		if s.Kind == vault.SlotKindPasskey && s.Passkey != nil {
			passkeySlots = append(passkeySlots, s)
		}
	}
	if len(passkeySlots) == 0 {
		return nil, vault.KeySlot{}, fmt.Errorf("%w: no passkey key slot enrolled", ErrInvalidUnlockCredential)
	}

	var target vault.KeySlot
	sel := strings.TrimSpace(selector)
	switch {
	case sel != "":
		matched, err := vault.ResolveKeySlotSelector(passkeySlots, sel)
		if err != nil {
			return nil, vault.KeySlot{}, err
		}
		target = matched
	case len(passkeySlots) == 1:
		target = passkeySlots[0]
	default:
		summaries := make([]vault.KeySlotSummary, 0, len(passkeySlots))
		for _, s := range passkeySlots {
			summaries = append(summaries, s.Summary())
		}
		return nil, vault.KeySlot{}, &vault.AmbiguousKeySlotError{
			Selector: "passkey",
			Matches:  summaries,
		}
	}

	prfSecret, err := provider.AssertPRF(ctx, PasskeyAssertion{
		RPID:         target.Passkey.RPID,
		CredentialID: target.Passkey.CredentialID,
		Salt:         target.Passkey.Salt,
	})
	if err != nil {
		return nil, vault.KeySlot{}, err
	}
	defer prfSecret.Zero()

	vaultKey, err := crypto.UnwrapPasskeySlot(header, target, prfSecret)
	if err != nil {
		return nil, vault.KeySlot{}, ErrInvalidUnlockCredential
	}
	return vaultKey, target, nil
}
