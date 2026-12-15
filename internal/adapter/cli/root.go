package cli

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
)

// Clipboard is the narrow port used by CLI commands that copy values to the OS clipboard.
// When sensitive is true, supported platforms exclude the value from OS clipboard history and cloud sync.
// The returned function clears the clipboard only if its contents have not changed since this write.
type Clipboard interface {
	Write(text string, sensitive bool) (clearIfUnchanged func() (bool, error), err error)
}

// Dependencies wires the Application Actions and I/O boundaries into the CLI driving adapter.
type Dependencies struct {
	Actions   app.Actions
	Clipboard Clipboard
	Prompter  SecretPrompter
	Clock     app.Clock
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
	return root.ExecuteContext(ctx)
}

func newRootCommand(deps Dependencies) *cobra.Command {
	var opts rootOptions

	root := &cobra.Command{
		Use:           "nook",
		Short:         "Nook local-first encrypted password manager",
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
