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

	cipher, err := n.crypto.OpenEntryCipher(unlocked.header, unlocked.vaultKey)
	if err != nil {
		return nil, err
	}

	sessStore, err := n.store.OpenSession(ctx, unlocked.path)
	if err != nil {
		cipher.Zero()
		return nil, err
	}

	return &VaultSession{
		unlockedVault: &unlockedVault{store: sessStore, cipher: cipher},
		sshCodec:      n.sshCodec,
		identityFiles: n.identityFiles,
		entropy:       n.entropy,
		clock:         n.clock,
	}, nil
}
