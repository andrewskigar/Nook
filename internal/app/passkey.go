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

func enrollPasskeyKeySlot(
	ctx context.Context,
	header vault.Header,
	vaultKey *secret.Bytes,
	label string,
	provider PasskeyProvider,
	crypto VaultCrypto,
	entropy EntropySource,
	now time.Time,
) (vault.KeySlot, error) {
	if provider == nil || crypto == nil {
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
	return crypto.WrapPasskeySlot(header, vaultKey, slotID, label, params, enrollment.PRFSecret, now)
}
