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

// PasskeySlotWrapper wraps a 256-bit Vault Key into a Passkey Key Slot using a 32-byte PRF secret.
type PasskeySlotWrapper interface {
	WrapPasskeySlot(
		header vault.Header,
		vaultKey *secret.Bytes,
		slotID id.UUID,
		label string,
		params vault.PasskeyParams,
		prfSecret *secret.Bytes,
		now time.Time,
	) (vault.KeySlot, error)
}

// PasskeySlotUnwrapper verifies and decrypts the 256-bit Vault Key from a Passkey Key Slot using a 32-byte PRF secret.
type PasskeySlotUnwrapper interface {
	UnwrapPasskeySlot(header vault.Header, slot vault.KeySlot, prfSecret *secret.Bytes) (*secret.Bytes, error)
}

// KeySlotAdder appends a newly enrolled Key Slot to an existing Vault.
type KeySlotAdder interface {
	AddKeySlot(ctx context.Context, path string, slot vault.KeySlot) error
}

func enrollPasskeyKeySlot(
	ctx context.Context,
	header vault.Header,
	vaultKey *secret.Bytes,
	label string,
	provider PasskeyProvider,
	wrapper PasskeySlotWrapper,
	entropy EntropySource,
	now time.Time,
) (vault.KeySlot, error) {
	if provider == nil || wrapper == nil {
		return vault.KeySlot{}, errors.New("passkey enrollment is not configured")
	}
	if entropy == nil {
		return vault.KeySlot{}, errors.New("entropy source is required")
	}

	label = strings.TrimSpace(label)
	if label == "" {
		label = vault.DefaultPasskeySlotLabel
	}

	slotID, err := id.NewV7(now, entropy)
	if err != nil {
		return vault.KeySlot{}, err
	}

	salt := make([]byte, vault.PasskeySaltLength)
	if _, err := io.ReadFull(entropy, salt); err != nil {
		return vault.KeySlot{}, fmt.Errorf("read passkey PRF salt: %w", err)
	}

	userIDBytes := slotID.Bytes()
	enrollment, err := provider.Enroll(ctx, PasskeyRegistration{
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
	return wrapper.WrapPasskeySlot(header, vaultKey, slotID, label, params, enrollment.PRFSecret, now)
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
