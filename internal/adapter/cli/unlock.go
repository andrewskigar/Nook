package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/pflag"

	"github.com/andrewskigar/nook/internal/adapter/vaultpath"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

const unlockEnvVar = "NOOK_UNLOCK"

// unlockFlags carries the standard stdin-Master-Password flags shared by Vault-unlocking commands.
type unlockFlags struct {
	passwordStdin       bool
	masterPasswordStdin bool
}

func (u *unlockFlags) bind(f *pflag.FlagSet) {
	f.BoolVar(&u.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&u.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")
}

func (u unlockFlags) fromStdin() bool {
	return u.passwordStdin || u.masterPasswordStdin
}

func resolveVaultPath(deps Dependencies, flagValue string) (string, error) {
	path, err := vaultpath.Resolve(flagValue, vaultpath.Env{
		Getenv:      deps.Getenv,
		UserHomeDir: deps.UserHomeDir,
	})
	if errors.Is(err, vaultpath.ErrNoDefault) {
		return "", fmt.Errorf("%w; specify --vault or %s", err, vaultpath.EnvVar)
	}
	return path, err
}

func resolveUnlockPreference(rootOpts *rootOptions, getenv func(string) string, masterFromStdin bool) (bool, string, error) {
	selector := strings.TrimSpace(rootOpts.passkeySlot)
	explicitPasskey := rootOpts.usePasskey || selector != ""
	if explicitPasskey && masterFromStdin {
		return false, "", errors.New("cannot combine --passkey with --password-stdin/--master-password-stdin")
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

func withVaultSession(
	ctx context.Context,
	deps Dependencies,
	rootOpts *rootOptions,
	stdinReader io.Reader,
	masterFromStdin bool,
	fn func(sess *app.VaultSession) error,
) error {
	sess, err := unlockVaultSession(ctx, deps, rootOpts, stdinReader, masterFromStdin)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	return fn(sess)
}

func unlockVaultSession(
	ctx context.Context,
	deps Dependencies,
	rootOpts *rootOptions,
	stdinReader io.Reader,
	masterFromStdin bool,
) (*app.VaultSession, error) {
	if deps.App == nil {
		return nil, errors.New("nook application is not configured")
	}

	in, err := resolveUnlockInput(ctx, deps, rootOpts, stdinReader, masterFromStdin)
	if err != nil {
		return nil, err
	}
	return deps.App.UnlockVault(ctx, in)
}

// resolveUnlockInput finds the Vault path, then asks for the Unlock Credential. The receiving action zeroes it.
func resolveUnlockInput(
	ctx context.Context,
	deps Dependencies,
	rootOpts *rootOptions,
	stdinReader io.Reader,
	masterFromStdin bool,
) (app.UnlockVaultInput, error) {
	vaultPath, err := resolveVaultPath(deps, rootOpts.vaultPath)
	if err != nil {
		return app.UnlockVaultInput{}, err
	}
	cred, err := resolveUnlockCredential(ctx, deps, rootOpts, stdinReader, masterFromStdin)
	if err != nil {
		return app.UnlockVaultInput{}, err
	}
	return app.UnlockVaultInput{Path: vaultPath, Credential: cred}, nil
}

// resolveUnlockCredential returns the Unlock Credential the user chose: a Passkey (via --passkey, --passkey-slot or
// NOOK_UNLOCK=passkey), otherwise a Master Password read from stdin or prompted for. The receiving Action zeroes it.
func resolveUnlockCredential(ctx context.Context, deps Dependencies, rootOpts *rootOptions, stdin io.Reader, masterFromStdin bool) (app.UnlockCredential, error) {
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
		return nil, errors.New("interactive secret prompter is not configured; use --password-stdin/--master-password-stdin or --passkey")
	default:
		masterPw, err = deps.Prompter.PromptSecret(ctx, "Enter Master Password: ")
	}
	if err != nil {
		return nil, err
	}
	return app.MasterPasswordCredential{Password: masterPw}, nil
}

// promptConfirmedMasterPassword prompts twice (hidden), validates non-empty, and confirms equality in constant time.
func promptConfirmedMasterPassword(ctx context.Context, prompter SecretPrompter, enterPrompt, confirmPrompt string) (*secret.Bytes, error) {
	if prompter == nil {
		return nil, errors.New("interactive secret prompter is not configured; use --password-stdin")
	}

	first, err := prompter.PromptSecret(ctx, enterPrompt)
	if err != nil {
		return nil, err
	}
	if err := vault.ValidateMasterPassword(first); err != nil {
		first.Zero()
		return nil, err
	}

	confirm, err := prompter.PromptSecret(ctx, confirmPrompt)
	if err != nil {
		first.Zero()
		return nil, err
	}
	defer confirm.Zero()

	if !first.Equal(confirm) {
		first.Zero()
		return nil, vault.ErrPasswordMismatch
	}
	return first, nil
}
