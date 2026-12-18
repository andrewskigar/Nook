package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/secretio"
)

// Clipboard is the narrow port used by CLI commands that copy values to the OS clipboard.
// When sensitive is true, supported platforms exclude the value from OS clipboard history and cloud sync.
// The returned function clears the clipboard only if its contents have not changed since this write.
type Clipboard interface {
	Write(value []byte, sensitive bool) (clearIfUnchanged func() (bool, error), err error)
}

// Dependencies wires the Nook application module and I/O seams into the CLI driving adapter.
type Dependencies struct {
	App       *app.Nook
	Clipboard Clipboard
	Prompter  SecretPrompter
	// Clock resolves relative --expires-at durations; actions use the clock given to app.New.
	Clock app.Clock
	// Sleep waits for d or until ctx is cancelled; defaults to time.NewTimer.
	Sleep  func(ctx context.Context, d time.Duration) error
	Getenv func(string) string
	// Environ returns the process environment as "KEY=VALUE" entries; defaults to os.Environ.
	Environ func() []string
	// UserHomeDir resolves the home directory for default ~/.ssh paths; defaults to os.UserHomeDir.
	UserHomeDir func() (string, error)
	In          io.Reader
	Out         io.Writer
	Err         io.Writer
	// Version is reported by `nook --version`; empty disables the flag.
	Version string
}

type rootOptions struct {
	vaultPath   string
	usePasskey  bool
	passkeySlot string
}

// Execute builds and runs the Nook CLI command tree against the supplied arguments and dependencies.
func Execute(ctx context.Context, args []string, deps Dependencies) error {
	if deps.In == nil {
		deps.In = os.Stdin
	}
	if deps.Out == nil {
		deps.Out = os.Stdout
	}
	if deps.Err == nil {
		deps.Err = os.Stderr
	}
	if deps.Getenv == nil {
		deps.Getenv = os.Getenv
	}
	if deps.Environ == nil {
		deps.Environ = os.Environ
	}
	if deps.UserHomeDir == nil {
		deps.UserHomeDir = os.UserHomeDir
	}
	if deps.Clock == nil {
		deps.Clock = app.SystemClock{}
	}
	if deps.Sleep == nil {
		deps.Sleep = defaultSleep
	}

	root := newRootCommand(deps)
	root.SetArgs(args)
	root.SetIn(deps.In)
	root.SetOut(deps.Out)
	root.SetErr(deps.Err)
	err := root.ExecuteContext(ctx)
	if errors.Is(err, secretio.ErrNoTerminal) {
		return fmt.Errorf("%w; use --password-stdin or --master-password-stdin", err)
	}
	return err
}

func newRootCommand(deps Dependencies) *cobra.Command {
	var opts rootOptions

	root := &cobra.Command{
		Use:   "nook",
		Short: "Local-first encrypted CLI password manager",
		Long: "Nook stores and generates secrets inside a local encrypted SQLite Vault protected by a Master Password\n" +
			"and/or hardware/platform Passkeys (FIDO2 PRF). Entry Metadata and Secrets are encrypted separately so\n" +
			"listing and searching never decrypt passwords, tokens, notes, or SSH keys into memory.\n\n" +
			"Passwords, tokens, Secure Notes, and SSH keys are never accepted as CLI flags: pass them via interactive\n" +
			"echo-disabled prompts, stdin, or --from-file.\n" +
			"Use --vault or NOOK_VAULT to pick a Vault file, and -k/--passkey or NOOK_UNLOCK=passkey to unlock with a Passkey.",
		Example: `  # Initialize a Vault and add a generated Login
  nook init
  nook add "GitHub" -u octocat --url https://github.com --generate

  # List Active Entries and copy a password to the clipboard for 30s
  nook list --search github
  nook get "GitHub" --clip --clear-after 30s

  # Inject Secrets into a subprocess without writing plaintext to disk
  nook run -e DB_PASS="nook://Prod DB/password" -- ./migrate.sh`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       deps.Version,
	}

	pf := root.PersistentFlags()
	pf.StringVar(
		&opts.vaultPath,
		"vault",
		"",
		"Path to the Nook Vault file (overrides NOOK_VAULT and the default OS path)",
	)
	pf.BoolVarP(
		&opts.usePasskey,
		"passkey",
		"k",
		false,
		"Unlock the Vault using an enrolled Passkey Key Slot (also enabled via NOOK_UNLOCK=passkey)",
	)
	pf.StringVar(
		&opts.passkeySlot,
		"passkey-slot",
		"",
		"Select a specific Passkey Key Slot by UUIDv7, prefix, or label when multiple Passkeys are enrolled",
	)

	root.AddCommand(
		newGenerateCommand(deps),
		newInitCommand(deps, &opts),
		newAddCommand(deps, &opts),
		newGetCommand(deps, &opts),
		newListCommand(deps, &opts),
		newUpdateCommand(deps, &opts),
		newArchiveCommand(deps, &opts),
		newDeleteCommand(deps, &opts),
		newRestoreCommand(deps, &opts),
		newPurgeCommand(deps, &opts),
		newKeyCommand(deps, &opts),
		newSSHCommand(deps, &opts),
		newRunCommand(deps, &opts),
	)
	return root
}
