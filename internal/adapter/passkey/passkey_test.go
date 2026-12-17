package passkey_test

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/passkey"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestOSProvider_APIVersionAndValidationBoundary(t *testing.T) {
	p := passkey.NewOSProvider()

	if runtime.GOOS == "windows" {
		// Invalid inputs are rejected cleanly before invoking interactive Windows CredentialUIBroker UI.
		_, err := p.Enroll(t.Context(), app.PasskeyRegistration{
			RPID: vault.DefaultPasskeyRPID,
			Salt: []byte("short"),
		})
		if errors.Is(err, passkey.ErrPRFNotSupported) {
			t.Skip("Windows webauthn.dll API version < 6")
		}
		if !errors.Is(err, vault.ErrInvalidPasskeyParams) {
			t.Fatalf("expected ErrInvalidPasskeyParams for invalid salt, got %v", err)
		}
		if _, err := p.AssertPRF(t.Context(), app.PasskeyAssertion{
			RPID: vault.DefaultPasskeyRPID,
			Salt: []byte("short"),
		}); !errors.Is(err, vault.ErrInvalidPasskeyParams) {
			t.Fatalf("expected ErrInvalidPasskeyParams for empty credential ID, got %v", err)
		}
	} else {
		if _, err := p.Enroll(t.Context(), app.PasskeyRegistration{}); !errors.Is(err, passkey.ErrUnsupportedPlatform) {
			t.Fatalf("expected ErrUnsupportedPlatform on %s, got %v", runtime.GOOS, err)
		}
	}

	cancelledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Enroll(cancelledCtx, app.PasskeyRegistration{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
