package app

import (
	"context"
	"errors"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// EntropySource is the narrow consumer-defined port providing cryptographic randomness.
type EntropySource interface {
	Read(p []byte) (n int, err error)
}

// GeneratePasswordInput carries the requested PasswordPolicy (defaulting to DefaultCharacterPolicy when unset).
type GeneratePasswordInput struct {
	Policy secret.PasswordPolicy
}

// GeneratePasswordOutput holds the newly generated zeroing secret, policy kind, and theoretical entropy in bits.
type GeneratePasswordOutput struct {
	Secret      *secret.Bytes
	Kind        secret.PolicyKind
	EntropyBits float64
}

// GeneratePassword validates the PasswordPolicy and generates a secret using the configured EntropySource.
func (n *Nook) GeneratePassword(ctx context.Context, in GeneratePasswordInput) (GeneratePasswordOutput, error) {
	if err := ctx.Err(); err != nil {
		return GeneratePasswordOutput{}, err
	}
	if n == nil {
		return GeneratePasswordOutput{}, errors.New("nook application is not configured")
	}

	policy := in.Policy
	if policy.Kind == "" {
		policy = secret.DefaultCharacterPolicy()
	}

	generated, err := policy.Generate(n.entropy)
	if err != nil {
		return GeneratePasswordOutput{}, err
	}

	return GeneratePasswordOutput{
		Secret:      generated,
		Kind:        policy.Kind,
		EntropyBits: policy.EntropyBits(),
	}, nil
}
