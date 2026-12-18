package app

import "context"

// UnlockVaultInput carries the target Vault path and the Unlock Credential to open it with.
type UnlockVaultInput struct {
	Path       string
	Credential UnlockCredential
}

// UnlockVault authenticates the Unlock Credential, zeroes it, derives HKDF Entry subkeys,
// and returns an unlocked VaultSession capability.
func (n *Nook) UnlockVault(ctx context.Context, in UnlockVaultInput) (*VaultSession, error) {
	defer zeroCredential(in.Credential)

	unlocked, err := n.authenticate(ctx, in.Path, in.Credential)
	if err != nil {
		return nil, err
	}
	defer unlocked.zero()

	opened, err := n.store.OpenVault(ctx, unlocked.path, unlocked.header, unlocked.vaultKey)
	if err != nil {
		return nil, err
	}

	return &VaultSession{
		vault:         opened,
		sshCodec:      n.sshCodec,
		identityFiles: n.identityFiles,
		entropy:       n.entropy,
		clock:         n.clock,
	}, nil
}
