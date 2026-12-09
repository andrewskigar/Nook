package passkey

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

var (
	// ErrUnsupportedPlatform reports that native OS Passkey PRF support is not implemented on the current OS target.
	ErrUnsupportedPlatform = errors.New("passkey PRF authenticators are not supported on this operating system build")

	// ErrPRFNotSupported reports that the selected authenticator or OS WebAuthn API does not support FIDO2 PRF / hmac-secret.
	ErrPRFNotSupported = errors.New("authenticator does not support FIDO2 PRF / hmac-secret")
)

// OSProvider implements app.PasskeyProvider using native zero-cgo OS WebAuthn / FIDO2 APIs where supported.
type OSProvider struct{}

// NewOSProvider returns a concrete OS-backed PasskeyProvider adapter.
func NewOSProvider() *OSProvider {
	return &OSProvider{}
}

// Enroll registers a Passkey credential with PRF / hmac-secret enabled and evaluates req.Salt.
func (p *OSProvider) Enroll(ctx context.Context, req app.PasskeyRegistration) (app.PasskeyEnrollment, error) {
	if err := ctx.Err(); err != nil {
		return app.PasskeyEnrollment{}, err
	}
	return enrollOS(ctx, req)
}

// AssertPRF evaluates req.Salt against an existing Passkey credential and returns the 32-byte PRF output.
func (p *OSProvider) AssertPRF(ctx context.Context, req app.PasskeyAssertion) (*secret.Bytes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return assertPRFOS(ctx, req)
}

// APIVersion reports the underlying OS WebAuthn API version (0 on unsupported platforms).
func APIVersion() uint32 {
	return apiVersionOS()
}
