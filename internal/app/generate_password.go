package app

import (
	"context"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// GeneratePasswordOutput holds the newly generated zeroing secret, policy kind, and theoretical entropy in bits.
type GeneratePasswordOutput struct {
	Secret      *secret.Bytes
	Kind        secret.PolicyKind
	EntropyBits float64
}

// GeneratePassword validates policy (defaulting to DefaultCharacterPolicy when unset) and generates a secret.
func (n *Nook) GeneratePassword(ctx context.Context, policy secret.PasswordPolicy) (GeneratePasswordOutput, error) {
	if err := n.checkConfigured(ctx); err != nil {
		return GeneratePasswordOutput{}, err
	}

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
