package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// EntropySource is the narrow consumer-defined port providing cryptographic randomness.
type EntropySource interface {
	Read(p []byte) (n int, err error)
}

// GeneratePassword is the Usecase Action for standalone and inline secret generation.
type GeneratePassword struct {
	entropy EntropySource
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

// NewGeneratePassword constructs a GeneratePassword Action bound to an EntropySource.
func NewGeneratePassword(entropy EntropySource) *GeneratePassword {
	return &GeneratePassword{entropy: entropy}
}

// Execute validates the PasswordPolicy and generates a secret using the configured EntropySource.
func (a *GeneratePassword) Execute(ctx context.Context, in GeneratePasswordInput) (GeneratePasswordOutput, error) {
	if err := ctx.Err(); err != nil {
		return GeneratePasswordOutput{}, err
	}

	policy := in.Policy
	if policy.Kind == "" {
		policy = secret.DefaultCharacterPolicy()
	}

	generated, err := policy.Generate(a.entropy)
	if err != nil {
		return GeneratePasswordOutput{}, err
	}

	return GeneratePasswordOutput{
		Secret:      generated,
		Kind:        policy.Kind,
		EntropyBits: policy.EntropyBits(),
	}, nil
}
