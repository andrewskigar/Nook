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

	usePasskey, passkeySelector, err := resolveUnlockPreference(rootOpts, deps.Getenv, masterFromStdin)
	if err != nil {
		return nil, err
	}
	if usePasskey {
		return deps.Actions.UnlockVault.Execute(ctx, app.UnlockVaultInput{
			Path:                vaultPath,
			UsePasskey:          true,
			PasskeySlotSelector: passkeySelector,
		})
	}

	var masterPw *secret.Bytes
	if masterFromStdin {
		masterPw, err = readSecretLine(stdinReader)
		if err != nil {
			return nil, err
		}
	} else {
		if deps.Prompter == nil {
			return nil, errors.New("interactive secret prompter is not configured; use --password-stdin or --passkey")
		}
		masterPw, err = deps.Prompter.PromptSecret("Enter Master Password: ")
		if err != nil {
			return nil, err
		}
	}
	defer masterPw.Zero()

	return deps.Actions.UnlockVault.Execute(ctx, app.UnlockVaultInput{
		Path:           vaultPath,
		MasterPassword: masterPw,
	})
}
