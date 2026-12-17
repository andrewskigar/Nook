//go:build !windows

package passkey

import (
	"context"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func enrollOS(_ context.Context, _ app.PasskeyRegistration) (app.PasskeyEnrollment, error) {
	return app.PasskeyEnrollment{}, ErrUnsupportedPlatform
}

func assertPRFOS(_ context.Context, _ app.PasskeyAssertion) (*secret.Bytes, error) {
	return nil, ErrUnsupportedPlatform
}
