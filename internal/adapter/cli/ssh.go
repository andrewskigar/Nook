package cli

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
)

type sshExportFlags struct {
	noPublic            bool
	force               bool
	passwordStdin       bool
	masterPasswordStdin bool
}

// newSSHCommand groups commands that work with SSH Key Entries as OpenSSH artifacts. It deliberately does not live
// under `nook key`, which manages Key Slots.
func newSSHCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh",
		Short: "Work with SSH Key Entries as OpenSSH identity files",
		Long:  "Commands for exporting SSH Key Entries stored in a Vault as ready-to-use OpenSSH identity files on disk.",
		Example: `  # Export an SSH Key to its default ~/.ssh/id_<type> path
  nook ssh export "Prod Bastion"

  # Export to an explicit path and overwrite existing files atomically
  nook ssh export "Prod Bastion" ~/.ssh/id_prod --force`,
	}
	cmd.AddCommand(newSSHExportCommand(deps, rootOpts))
	return cmd
}

func newSSHExportCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags sshExportFlags

	cmd := &cobra.Command{
		Use:   "export <selector> [path]",
		Short: "Write an SSH Key Entry to disk as an OpenSSH identity file and public key (<path>.pub)",
		Long: "Write an SSH Key Entry's private key, exactly as stored (including any key passphrase encryption), to [path]\n" +
			"with owner-only permissions, and its public key to [path].pub. Existing files are never overwritten unless\n" +
			"--force is given, which replaces them atomically via temporary files.\n" +
			"Without [path], the ssh-keygen default for the key type is used (~/.ssh/id_ed25519, id_rsa, or id_ecdsa),\n" +
			"creating ~/.ssh owner-only if needed. A missing parent directory of an explicit path is an error.\n" +
			"Retrieve a key passphrase separately with `nook get <selector> --field passphrase`.",
		Example: `  # Export to the default OpenSSH path (~/.ssh/id_ed25519, id_rsa, or id_ecdsa)
  nook ssh export "Prod Bastion"

  # Export to an explicit path (writes ./deploy_key and ./deploy_key.pub)
  nook ssh export "Prod Bastion" ./deploy_key

  # Atomically replace existing identity files without writing .pub
  nook ssh export "Prod Bastion" ~/.ssh/id_prod --force --no-public`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := app.ExportSSHKeyInput{
				Selector:      args[0],
				IncludePublic: !flags.noPublic,
				Force:         flags.force,
			}
			if len(args) == 2 {
				in.Path = args[1]
			} else {
				home, err := deps.UserHomeDir()
				if err != nil || strings.TrimSpace(home) == "" {
					return fmt.Errorf("cannot determine home directory for the default ~/.ssh path (pass an explicit path): %w",
						cmp.Or(err, errors.New("home directory is empty")))
				}
				in.HomeDir = home
			}

			stdinBuf := bufio.NewReader(deps.In)
			masterFromStdin := flags.passwordStdin || flags.masterPasswordStdin

			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, masterFromStdin)
			if err != nil {
				return err
			}
			defer func() {
				_ = sess.Close()
			}()

			out, err := sess.ExportSSHKey(cmd.Context(), in)
			if err != nil {
				if errors.Is(err, app.ErrIdentityFileExists) {
					return fmt.Errorf("%w (pass --force to overwrite)", err)
				}
				return err
			}

			var b strings.Builder
			if out.CreatedDir != "" {
				fmt.Fprintf(&b, "Created directory %s (owner-only)\n", out.CreatedDir)
			}
			fmt.Fprintf(&b, "Exported SSH Key %q:\n", out.Title)
			fmt.Fprintf(&b, "  private key: %s\n", out.PrivateKeyPath)
			if out.PublicKeyPath != "" {
				fmt.Fprintf(&b, "  public key:  %s\n", out.PublicKeyPath)
			}
			_, err = fmt.Fprint(cmd.ErrOrStderr(), b.String())
			return err
		},
	}

	f := cmd.Flags()
	f.BoolVar(&flags.noPublic, "no-public", false, "Write only the private key file, skipping <path>.pub")
	f.BoolVarP(&flags.force, "force", "f", false, "Overwrite existing identity files (replaced atomically via temporary files)")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}
