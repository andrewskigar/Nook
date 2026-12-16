package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
)

// ExitCodeError signals that a subprocess launched by `nook run` exited with a non-zero status code.
type ExitCodeError struct {
	Code int
}

func (e *ExitCodeError) Error() string {
	return fmt.Sprintf("exit status %d", e.Code)
}

type runFlags struct {
	env                 []string
	envFiles            []string
	noMasking           bool
	passwordStdin       bool
	masterPasswordStdin bool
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
			"pass --no-masking when running an interactive TUI or tool requiring direct TTY stdio.",
		Example: `  # Inject a Login password and username inline
  nook run -e DB_USER="nook://Prod DB/username" -e DB_PASS="nook://Prod DB" -- ./migrate.sh

  # Load bindings from a dotenv file containing nook:// Secret References
  nook run --env-file .env.nook -- go test ./...

  # Resolve an inherited environment variable with raw TTY passthrough
  API_TOKEN="nook://GitHub CI" nook run --no-masking -- gh status`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env := newEnvMap(deps.Environ())

			for _, path := range flags.envFiles {
				pairs, err := loadEnvFile(path)
				if err != nil {
					return err
				}
				for _, p := range pairs {
					env.set(p.key, p.value)
				}
			}

			for _, raw := range flags.env {
				pair, err := parseInlineEnv(raw)
				if err != nil {
					return err
				}
				env.set(pair.key, pair.value)
			}

			var bindings []app.SecretReferenceBinding
			for _, k := range env.order {
				v := env.values[k]
				if !entry.IsSecretReference(v) {
					continue
				}
				ref, err := entry.ParseSecretReference(v)
				if err != nil {
					return fmt.Errorf("env %s: %w", k, err)
				}
				bindings = append(bindings, app.SecretReferenceBinding{
					Name:      k,
					Reference: ref,
				})
			}

			var sensitivePatterns [][]byte
			wipePatterns := func() {
				for i := range sensitivePatterns {
					clear(sensitivePatterns[i])
				}
				sensitivePatterns = nil
			}
			defer wipePatterns()

			childStdin := deps.In
			if len(bindings) > 0 {
				masterFromStdin := flags.passwordStdin || flags.masterPasswordStdin
				unlockIn := deps.In
				if masterFromStdin {
					stdinBuf := bufio.NewReader(deps.In)
					unlockIn = stdinBuf
					// Hand the same buffered reader to the child so bytes read ahead past the password line are not lost.
					childStdin = stdinBuf
				}

				sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, unlockIn, masterFromStdin)
				if err != nil {
					return err
				}

				resolved, err := sess.ResolveSecretReferences(cmd.Context(), app.ResolveSecretReferencesInput{
					Bindings: bindings,
				})
				// Close VaultSession immediately before spawning the child so no Vault Key remains in memory.
				_ = sess.Close()
				if err != nil {
					return err
				}

				warnedExpired := make(map[id.UUID]bool)
				for _, b := range resolved.Bindings {
					if b.Expired && b.ExpiresAt != nil && !warnedExpired[b.EntryID] {
						warnedExpired[b.EntryID] = true
						_, _ = fmt.Fprintf(
							cmd.ErrOrStderr(),
							"Warning: API Token %q expired on %s.\n",
							b.EntryTitle,
							b.ExpiresAt.UTC().Format(time.RFC3339),
						)
					}
					env.set(b.Name, b.Value.UnsafeString())
					if b.Sensitive && b.Value.Len() > 0 {
						sensitivePatterns = append(sensitivePatterns, b.Value.CloneBytes())
					}
				}
				resolved.Zero()
			}

			child := exec.CommandContext(cmd.Context(), args[0], args[1:]...)
			// Forward os.Interrupt cleanly so child shutdown handlers can run before falling back to Kill.
			child.Cancel = func() error {
				if child.Process == nil {
					return nil
				}
				if err := child.Process.Signal(os.Interrupt); err != nil {
					if errors.Is(err, os.ErrProcessDone) {
						return nil
					}
					return child.Process.Kill()
				}
				return nil
			}
			child.WaitDelay = 5 * time.Second
			child.Env = env.slice()
			child.Stdin = childStdin

			var (
				outMasker *secretMasker
				errMasker *secretMasker
			)
			if !flags.noMasking && len(sensitivePatterns) > 0 {
				outMasker = newSecretMasker(deps.Out, sensitivePatterns)
				errMasker = newSecretMasker(deps.Err, sensitivePatterns)
				child.Stdout = outMasker
				child.Stderr = errMasker
			} else {
				child.Stdout = deps.Out
				child.Stderr = deps.Err
			}
			// newSecretMasker clones its own patterns, so drop this extra copy before running the child.
			wipePatterns()

			runErr := child.Run()

			var closeErr error
			if outMasker != nil {
				closeErr = errors.Join(closeErr, outMasker.Close())
			}
			if errMasker != nil {
				closeErr = errors.Join(closeErr, errMasker.Close())
			}

			if runErr != nil {
				if exitErr, ok := errors.AsType[*exec.ExitError](runErr); ok {
					return &ExitCodeError{Code: exitErr.ExitCode()}
				}
				return runErr
			}
			return closeErr
		},
	}

	f := cmd.Flags()
	f.SetInterspersed(false)
	f.StringArrayVarP(&flags.env, "env", "e", nil, "Environment variable binding KEY=VALUE (values starting with nook:// resolve from the Vault)")
	f.StringArrayVar(&flags.envFiles, "env-file", nil, "Load environment variables and nook:// Secret References from a dotenv file (repeatable)")
	f.BoolVar(&flags.noMasking, "no-masking", false, "Disable [REDACTED] masking on child stdout/stderr and pass through direct TTY stdio")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}
