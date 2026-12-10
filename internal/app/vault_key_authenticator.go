package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// ErrMissingUnlockCredential reports that an Action was asked to authenticate without any Unlock Credential.
var ErrMissingUnlockCredential = errors.New("unlock credential is required")

// UnlockCredential is what a user presents to open a Key Slot: a MasterPasswordCredential or a PasskeyCredential.
type UnlockCredential interface {
	openKeySlot(ctx context.Context, a *VaultKeyAuthenticator, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error)
	validate() error
	zero()
}

// MasterPasswordCredential opens a Master Password Key Slot. The Action receiving it owns and zeroes Password.
type MasterPasswordCredential struct {
	Password *secret.Bytes
}

func (c MasterPasswordCredential) validate() error { return vault.ValidateMasterPassword(c.Password) }

func (c MasterPasswordCredential) zero() { c.Password.Zero() }

func (c MasterPasswordCredential) openKeySlot(_ context.Context, a *VaultKeyAuthenticator, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error) {
	return unwrapWithMasterPassword(header, slots, a.pwUnwrapper, c.Password)
}

// PasskeyCredential opens a Passkey Key Slot; Selector names which one when several are enrolled.
type PasskeyCredential struct {
	Selector string
}

func (PasskeyCredential) validate() error { return nil }

func (PasskeyCredential) zero() {}

func (c PasskeyCredential) openKeySlot(ctx context.Context, a *VaultKeyAuthenticator, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error) {
	return unwrapWithPasskey(ctx, header, slots, c.Selector, a.passkeys, a.pkUnwrapper)
}

func zeroCredential(c UnlockCredential) {
	if c != nil {
		c.zero()
	}
}

// AuthenticatedVault is a Vault's Header and Key Slots together with the Vault Key recovered from the Matched Key Slot.
type AuthenticatedVault struct {
	Path     string
	Header   vault.Header
	Slots    []vault.KeySlot
	Matched  vault.KeySlot
	VaultKey *secret.Bytes
}

// Zero wipes the recovered Vault Key.
func (v AuthenticatedVault) Zero() { v.VaultKey.Zero() }

// AuthenticatorOption configures optional Passkey support on a VaultKeyAuthenticator.
type AuthenticatorOption func(*VaultKeyAuthenticator)

// WithPasskeyAuthentication enables opening Passkey Key Slots.
func WithPasskeyAuthentication(unwrapper PasskeySlotUnwrapper, provider PasskeyProvider) AuthenticatorOption {
	return func(a *VaultKeyAuthenticator) {
		a.pkUnwrapper = unwrapper
		a.passkeys = provider
	}
}

// VaultKeyAuthenticator turns a Vault path and an Unlock Credential into the Vault's 256-bit Vault Key.
type VaultKeyAuthenticator struct {
	reader      VaultMetadataReader
	pwUnwrapper PasswordSlotUnwrapper
	pkUnwrapper PasskeySlotUnwrapper
	passkeys    PasskeyProvider
}

// NewVaultKeyAuthenticator constructs a VaultKeyAuthenticator; Passkey Key Slots stay closed unless WithPasskeyAuthentication is given.
func NewVaultKeyAuthenticator(reader VaultMetadataReader, pwUnwrapper PasswordSlotUnwrapper, opts ...AuthenticatorOption) *VaultKeyAuthenticator {
	a := &VaultKeyAuthenticator{reader: reader, pwUnwrapper: pwUnwrapper}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// Authenticate opens the Key Slot cred matches and returns the recovered Vault Key, which the caller must Zero.
// It does not zero cred. Failures to open an enrolled Key Slot report ErrInvalidUnlockCredential.
func (a *VaultKeyAuthenticator) Authenticate(ctx context.Context, path string, cred UnlockCredential) (AuthenticatedVault, error) {
	if err := ctx.Err(); err != nil {
		return AuthenticatedVault{}, err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return AuthenticatedVault{}, errors.New("vault path is required")
	}
	if cred == nil {
		return AuthenticatedVault{}, ErrMissingUnlockCredential
	}
	if err := cred.validate(); err != nil {
		return AuthenticatedVault{}, err
	}

	header, slots, err := a.reader.ReadVaultMetadata(ctx, path)
	if err != nil {
		return AuthenticatedVault{}, err
	}
	vaultKey, matched, err := cred.openKeySlot(ctx, a, header, slots)
	if err != nil {
		return AuthenticatedVault{}, err
	}
	return AuthenticatedVault{
		Path:     path,
		Header:   header,
		Slots:    slots,
		Matched:  matched,
		VaultKey: vaultKey,
	}, nil
}

func unwrapWithMasterPassword(
	header vault.Header,
	slots []vault.KeySlot,
	unwrapper PasswordSlotUnwrapper,
	masterPassword *secret.Bytes,
) (*secret.Bytes, vault.KeySlot, error) {
	var matched bool
	for _, slot := range slots {
		if slot.Kind != vault.SlotKindMasterPassword {
			continue
		}
		matched = true
		vaultKey, unwrapErr := unwrapper.UnwrapMasterPasswordSlot(header, slot, masterPassword)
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
	unwrapper PasskeySlotUnwrapper,
) (*secret.Bytes, vault.KeySlot, error) {
	if provider == nil || unwrapper == nil {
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
	if sel != "" {
		matched, err := vault.ResolveKeySlotSelector(passkeySlots, sel)
		if err != nil {
			return nil, vault.KeySlot{}, err
		}
		target = matched
	} else if len(passkeySlots) == 1 {
		target = passkeySlots[0]
	} else {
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

	vaultKey, err := unwrapper.UnwrapPasskeySlot(header, target, prfSecret)
	if err != nil {
		return nil, vault.KeySlot{}, ErrInvalidUnlockCredential
	}
	return vaultKey, target, nil
}
