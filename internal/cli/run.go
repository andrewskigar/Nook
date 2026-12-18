package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/secretio"
)

// ExitCodeError signals that a subprocess launched by `nook run` exited with a non-zero status code.
type ExitCodeError struct {
	Code int
}

func (e *ExitCodeError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

type runFlags struct {
	unlockFlags
	env       []string
	envFiles  []string
	noMasking bool
}

func newRunCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags runFlags

	cmd := &cobra.Command{
		Use:   "run [flags] -- <command> [args...]",
		Short: "Run a command with nook:// Secret References injected into its environment",
		Long: "Resolve whole-value Secret References (nook://<selector> or nook://<selector>/<field>) from -e,\n" +
			"--env-file, or inherited environment variables against Active Entries only, close the Vault Session\n" +
			"and wipe key material from memory, then execute <command>.\n\n" +
			"Resolved sensitive Secret Fields are masked as [REDACTED] on child stdout and stderr by default;\n" +
			"pass --no-masking when running an interactive TUI or tool requiring direct TTY stdio.\n" +
			"With --master-password-stdin or --password-stdin, line 1 of stdin is consumed for the Master Password\n" +
			"(and discarded even when zero nook:// references exist) while remaining stdin passes to <command>.\n\n" +
			"Ctrl+C goes to <command>, which decides whether to exit; Nook waits for it. SIGTERM stops <command>.",
		Example: `  # Inject a Login password and username inline
  nook run -e DB_USER="nook://Prod DB/username" -e DB_PASS="nook://Prod DB" -- ./migrate.sh

  # Load bindings from a dotenv file containing nook:// Secret References
  nook run --env-file .env.nook -- go test ./...

  # Resolve an inherited environment variable with raw TTY passthrough
  API_TOKEN="nook://GitHub CI" nook run --no-masking -- gh status`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := mergeEnv(deps.Environ(), flags.envFiles, flags.env)
			if err != nil {
				return err
			}
			unlock, wipe, err := runUnlock(cmd, deps, rootOpts, flags.fromStdin(), env.hasSecretReference())
			if err != nil {
				return err
			}
			defer wipe()

			out, err := deps.App.RunCommand(cmd.Context(), app.RunCommandInput{
				Command:        args[0],
				Args:           args[1:],
				Env:            env.vars(),
				Stdin:          cmd.InOrStdin(),
				Stdout:         cmd.OutOrStdout(),
				Stderr:         cmd.ErrOrStderr(),
				DisableMasking: flags.noMasking,
				Unlock:         unlock,
				OnExpiredToken: func(tok app.ExpiredToken) {
					_, _ = fmt.Fprintf(
						cmd.ErrOrStderr(),
						"Warning: API Token %q expired on %s.\n",
						tok.Title,
						tok.ExpiresAt.UTC().Format(time.RFC3339),
					)
				},
			})
			if err != nil {
				return err
			}
			if out.FlushErr != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: flush masked child output: %v\n", out.FlushErr)
			}
			if out.ExitCode != 0 {
				return &ExitCodeError{Code: out.ExitCode}
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.SetInterspersed(false)
	f.StringArrayVarP(&flags.env, "env", "e", nil, "Environment variable binding KEY=VALUE (values starting with nook:// resolve from the Vault)")
	f.StringArrayVar(&flags.envFiles, "env-file", nil, "Load environment variables and nook:// Secret References from a dotenv file (repeatable)")
	f.BoolVar(&flags.noMasking, "no-masking", false, "Disable [REDACTED] masking on child stdout/stderr and pass through direct TTY stdio")
	flags.bind(f)

	return cmd
}

// mergeEnv layers environment sources in precedence order: inherited, then each dotenv file, then each inline binding.
func mergeEnv(inherited, envFiles, inline []string) (*envMap, error) {
	env := newEnvMap(inherited)
	for _, path := range envFiles {
		pairs, err := loadEnvFile(path)
		if err != nil {
			return nil, err
		}
		for _, p := range pairs {
			env.set(p.key, p.value)
		}
	}
	for _, raw := range inline {
		pair, err := parseInlineEnv(raw)
		if err != nil {
			return nil, err
		}
		env.set(pair.key, pair.value)
	}
	return env, nil
}

// runUnlock returns the callback that supplies the Unlock Credential if the environment turns out to need the Vault,
// and a function that wipes whatever was read for it. A Master Password on stdin is read here, needed or not, so its
// line never reaches the child; when it is not needed it is wiped at once rather than kept while the child runs.
func runUnlock(
	cmd *cobra.Command,
	deps Dependencies,
	rootOpts *rootOptions,
	masterFromStdin bool,
	needsVault bool,
) (unlock func(context.Context) (app.UnlockVaultInput, error), wipe func(), err error) {
	if !masterFromStdin {
		return func(ctx context.Context) (app.UnlockVaultInput, error) {
			return resolveUnlockInput(ctx, deps, rootOpts, cmd.InOrStdin(), false)
		}, func() {}, nil
	}

	if _, _, err := resolveUnlockPreference(rootOpts, deps.Getenv, true); err != nil {
		return nil, nil, err
	}
	line, err := secretio.ReadLine(cmd.InOrStdin())
	if err != nil {
		return nil, nil, err
	}
	if !needsVault {
		line.Zero()
	}
	return func(context.Context) (app.UnlockVaultInput, error) {
		vaultPath, err := resolveVaultPath(rootOpts.vaultPath, deps.Getenv, deps.UserHomeDir)
		if err != nil {
			return app.UnlockVaultInput{}, err
		}
		// Checked only now, because an empty line does not matter to a command that needs no Vault.
		masterPw, err := vault.NewMasterPassword(line)
		return app.UnlockVaultInput{Path: vaultPath, Credential: app.MasterPasswordCredential{Password: masterPw}}, err
	}, line.Zero, nil
}
