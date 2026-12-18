package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

var (
	// ErrInvalidUnlockCredential reports that no enrolled Key Slot accepted the supplied Unlock Credential.
	ErrInvalidUnlockCredential = errors.New("invalid unlock credential or corrupted key slot")

	// ErrMissingUnlockCredential reports that an operation was asked to authenticate without any Unlock Credential.
	ErrMissingUnlockCredential = errors.New("unlock credential is required")
)

// UnlockCredential is what a user presents to open a Key Slot: a MasterPasswordCredential or a PasskeyCredential.
type UnlockCredential interface {
	openKeySlot(ctx context.Context, n *Nook, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error)
	zero()
}

// MasterPasswordCredential opens a Master Password Key Slot. The operation receiving it owns and zeroes Password.
type MasterPasswordCredential struct {
	Password vault.MasterPassword
}

func (c MasterPasswordCredential) zero() { c.Password.Zero() }

func (c MasterPasswordCredential) openKeySlot(ctx context.Context, n *Nook, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error) {
	return n.unwrapWithMasterPassword(ctx, header, slots, c.Password)
}

// PasskeyCredential opens a Passkey Key Slot; Selector names which one when several are enrolled.
type PasskeyCredential struct {
	Selector string
}

func (PasskeyCredential) zero() {}

func (c PasskeyCredential) openKeySlot(ctx context.Context, n *Nook, header vault.Header, slots []vault.KeySlot) (*secret.Bytes, vault.KeySlot, error) {
	return n.unwrapWithPasskey(ctx, header, slots, c.Selector)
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

// authenticate opens the Key Slot cred matches and returns the recovered Vault Key, which the caller must zero.
// It does not zero cred. Failures to open an enrolled Key Slot report ErrInvalidUnlockCredential.
func (n *Nook) authenticate(ctx context.Context, path string, cred UnlockCredential) (authenticatedVault, error) {
	if err := n.checkVaultAdapters(ctx); err != nil {
		return authenticatedVault{}, err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return authenticatedVault{}, errors.New("vault path is required")
	}
	if cred == nil {
		return authenticatedVault{}, ErrMissingUnlockCredential
	}

	header, slots, err := n.store.ReadVaultMetadata(ctx, path)
	if err != nil {
		return authenticatedVault{}, err
	}
	vaultKey, matched, err := cred.openKeySlot(ctx, n, header, slots)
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

func (n *Nook) unwrapWithMasterPassword(
	ctx context.Context,
	header vault.Header,
	slots []vault.KeySlot,
	masterPassword vault.MasterPassword,
) (*secret.Bytes, vault.KeySlot, error) {
	var matched bool
	for _, slot := range slots {
		if slot.Kind != vault.SlotKindMasterPassword {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, vault.KeySlot{}, err
		}
		matched = true
		vaultKey, unwrapErr := n.crypto.UnwrapMasterPasswordSlot(header, slot, masterPassword)
		if unwrapErr == nil {
			return vaultKey, slot, nil
		}
		if errors.Is(unwrapErr, vault.ErrEmptyMasterPassword) {
			return nil, vault.KeySlot{}, unwrapErr // a caller's mistake, not a wrong password
		}
	}
	if !matched {
		return nil, vault.KeySlot{}, fmt.Errorf("%w: no master password key slot enrolled", ErrInvalidUnlockCredential)
	}
	return nil, vault.KeySlot{}, ErrInvalidUnlockCredential
}

func (n *Nook) unwrapWithPasskey(
	ctx context.Context,
	header vault.Header,
	slots []vault.KeySlot,
	selector string,
) (*secret.Bytes, vault.KeySlot, error) {
	if n.passkeys == nil || n.crypto == nil {
		return nil, vault.KeySlot{}, errors.New("passkey unlock is not configured")
	}

	target, err := vault.ResolvePasskeySlot(slots, selector)
	if err != nil {
		if errors.Is(err, vault.ErrNoPasskeySlot) {
			return nil, vault.KeySlot{}, fmt.Errorf("%w: %w", ErrInvalidUnlockCredential, err)
		}
		return nil, vault.KeySlot{}, err
	}

	prfSecret, err := n.passkeys.AssertPRF(ctx, PasskeyAssertion{
		RPID:         target.Passkey.RPID,
		CredentialID: target.Passkey.CredentialID,
		Salt:         target.Passkey.Salt,
	})
	if err != nil {
		return nil, vault.KeySlot{}, err
	}
	defer prfSecret.Zero()

	vaultKey, err := n.crypto.UnwrapPasskeySlot(header, target, prfSecret)
	if err != nil {
		return nil, vault.KeySlot{}, ErrInvalidUnlockCredential
	}
	return vaultKey, target, nil
}

func (n *Nook) enrollPasskeyKeySlot(
	ctx context.Context,
	header vault.Header,
	vaultKey *secret.Bytes,
	label string,
	now time.Time,
) (vault.KeySlot, error) {
	if n.passkeys == nil || n.crypto == nil {
		return vault.KeySlot{}, errors.New("passkey enrollment is not configured")
	}
	if n.entropy == nil {
		return vault.KeySlot{}, errors.New("entropy source is required")
	}

	label = strings.TrimSpace(label)
	if label == "" {
		label = vault.DefaultPasskeySlotLabel
	}

	slotID, err := id.NewV7(now, n.entropy)
	if err != nil {
		return vault.KeySlot{}, err
	}

	salt := make([]byte, vault.PasskeySaltLength)
	if _, err := io.ReadFull(n.entropy, salt); err != nil {
		return vault.KeySlot{}, fmt.Errorf("read passkey PRF salt: %w", err)
	}

	userIDBytes := slotID.Bytes()
	enrollment, err := n.passkeys.Enroll(ctx, PasskeyRegistration{
		RPID:        vault.DefaultPasskeyRPID,
		UserID:      userIDBytes[:],
		UserName:    label,
		DisplayName: label,
		Salt:        salt,
	})
	if err != nil {
		return vault.KeySlot{}, err
	}
	defer enrollment.PRFSecret.Zero()

	params := vault.PasskeyParams{
		RPID:         vault.DefaultPasskeyRPID,
		CredentialID: enrollment.CredentialID,
		Salt:         salt,
	}
	return n.crypto.WrapPasskeySlot(header, vaultKey, slotID, label, params, enrollment.PRFSecret, now)
}

// PasskeyRegistration describes an authenticator registration + initial PRF evaluation request.
type PasskeyRegistration struct {
	RPID        string
	UserID      []byte
	UserName    string
	DisplayName string
	Salt        []byte
}

// PasskeyEnrollment holds the newly registered FIDO2 Credential ID and evaluated 32-byte PRF secret.
type PasskeyEnrollment struct {
	CredentialID []byte
	PRFSecret    *secret.Bytes
}

// PasskeyAssertion describes an assertion request evaluating a stored Passkey's per-slot 32-byte PRF salt.
type PasskeyAssertion struct {
	RPID         string
	CredentialID []byte
	Salt         []byte
}

// PasskeyProvider is the narrow consumer-defined port interfacing with FIDO2 / WebAuthn PRF authenticators.
type PasskeyProvider interface {
	Enroll(ctx context.Context, req PasskeyRegistration) (PasskeyEnrollment, error)
	AssertPRF(ctx context.Context, req PasskeyAssertion) (*secret.Bytes, error)
}
