package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const unlockEnvVar = "NOOK_UNLOCK"

func resolveUnlockPreference(rootOpts *rootOptions, getenv func(string) string, masterFromStdin bool) (bool, string, error) {
	selector := strings.TrimSpace(rootOpts.passkeySlot)
	explicitPasskey := rootOpts.usePasskey || selector != ""
	if explicitPasskey && masterFromStdin {
		return false, "", errors.New("cannot combine --passkey with --master-password-stdin")
	}
	if explicitPasskey {
		return true, selector, nil
	}
	if masterFromStdin {
		return false, "", nil
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	if strings.EqualFold(strings.TrimSpace(getenv(unlockEnvVar)), "passkey") {
		return true, selector, nil
	}
	return false, "", nil
}

func unlockVaultSession(
	ctx context.Context,
	deps Dependencies,
	rootOpts *rootOptions,
	stdinReader io.Reader,
	masterFromStdin bool,
) (app.VaultSession, error) {
	if deps.Actions.UnlockVault == nil {
		return nil, errors.New("unlock vault action is not configured")
	}

	vaultPath, err := resolveVaultPath(rootOpts.vaultPath, deps.Getenv)
	if err != nil {
		return nil, err
	}

	cred, err := resolveUnlockCredential(deps, rootOpts, stdinReader, masterFromStdin)
	if err != nil {
		return nil, err
	}

	return deps.Actions.UnlockVault.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: cred,
	})
}

// resolveUnlockCredential returns the Unlock Credential the user chose: a Passkey (via --passkey, --passkey-slot or
// NOOK_UNLOCK=passkey), otherwise a Master Password read from stdin or prompted for. The receiving Action zeroes it.
func resolveUnlockCredential(deps Dependencies, rootOpts *rootOptions, stdin io.Reader, masterFromStdin bool) (app.UnlockCredential, error) {
	usePasskey, passkeySelector, err := resolveUnlockPreference(rootOpts, deps.Getenv, masterFromStdin)
	if err != nil {
		return nil, err
	}
	if usePasskey {
		return app.PasskeyCredential{Selector: passkeySelector}, nil
	}

	var masterPw *secret.Bytes
	switch {
	case masterFromStdin:
		masterPw, err = readSecretLine(stdin)
	case deps.Prompter == nil:
		return nil, errors.New("interactive secret prompter is not configured; use --password-stdin or --passkey")
	default:
		masterPw, err = deps.Prompter.PromptSecret("Enter Master Password: ")
	}
	if err != nil {
		return nil, err
	}
	return app.MasterPasswordCredential{Password: masterPw}, nil
}
