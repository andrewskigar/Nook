package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
)

type transitionFlags struct {
	asJSON              bool
	passwordStdin       bool
	masterPasswordStdin bool
}

func newTransitionCommand(
	deps Dependencies,
	rootOpts *rootOptions,
	use string,
	short string,
	long string,
	example string,
	successFormat string,
	transition func(sess *app.VaultSession, ctx context.Context, selector string) (entry.Metadata, error),
) *cobra.Command {
	var flags transitionFlags

	cmd := &cobra.Command{
		Use:     use,
		Short:   short,
		Long:    long,
		Example: example,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			meta, err := transition(sess, cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toEntryMetadataJSON(meta))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), successFormat, meta.Title, meta.ShortID())
			return err
		},
	}
	bindTransitionFlags(cmd, &flags)
	return cmd
}

func newArchiveCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	return newTransitionCommand(
		deps,
		rootOpts,
		"archive <selector>",
		"Transition an Active Entry to Archived (read-only until Restored)",
		"Archive an Active Entry without decrypting its Secret. Archived Entries are omitted from default `nook list`\n"+
			"and cannot be updated or injected by `nook run`, but remain readable via `nook get` until Restored.",
		`  # Archive an Entry by Title or unique ID prefix
  nook archive "Old Hosting"
  nook archive 0193a6e2-5c00 --json`,
		"Archived Entry %q (ID: %s)\n",
		(*app.VaultSession).ArchiveEntry,
	)
}

func newDeleteCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	return newTransitionCommand(
		deps,
		rootOpts,
		"delete <selector>",
		"Move an Active or Archived Entry to Trashed",
		"Soft-delete an Active or Archived Entry by moving it to Trashed without decrypting its Secret.\n"+
			"Trashed Entries block `nook get` and `nook update`, and can be either Restored (`nook restore`) or\n"+
			"permanently removed (`nook purge`).",
		`  # Move an Entry to Trashed (reversible via nook restore)
  nook delete "Old Hosting"
  nook delete 0193a6e2-5c00`,
		"Moved Entry %q to Trashed (ID: %s)\n",
		(*app.VaultSession).TrashEntry,
	)
}

func newRestoreCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	return newTransitionCommand(
		deps,
		rootOpts,
		"restore <selector>",
		"Restore an Archived or Trashed Entry back to Active",
		"Return an Archived or Trashed Entry back to Active without decrypting its Secret so it appears in\n"+
			"default listings and can be read, updated, or referenced again.",
		`  # Restore an Archived or Trashed Entry back to Active
  nook restore "Old Hosting"
  nook restore 0193a6e2-5c00`,
		"Restored Entry %q to Active (ID: %s)\n",
		(*app.VaultSession).RestoreEntry,
	)
}

type purgeFlags struct {
	all                 bool
	force               bool
	asJSON              bool
	passwordStdin       bool
	masterPasswordStdin bool
}

func newPurgeCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags purgeFlags

	cmd := &cobra.Command{
		Use:   "purge [<selector> | --all]",
		Short: "Irreversibly Purge one or all Trashed Entries from the Vault",
		Long: "Permanently delete one Trashed Entry (by selector) or all Trashed Entries (--all) from the Vault.\n" +
			"Active and Archived Entries must be moved to Trashed with `nook delete` first.\n" +
			"Prompts for confirmation unless --force is passed.",
		Example: `  # Permanently remove a single Trashed Entry (prompts for confirmation)
  nook purge "Old Hosting"

  # Permanently remove all Trashed Entries without prompting
  nook purge --all --force`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if flags.all && len(args) > 0 {
				return errors.New("cannot specify both an Entry selector and --all")
			}
			if !flags.all && len(args) == 0 {
				return errors.New("specify a Trashed Entry selector or pass --all")
			}

			var selector string
			if len(args) == 1 {
				selector = args[0]
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			var confirmFn func(targets []entry.Metadata) (bool, error)
			if !flags.force {
				confirmFn = func(targets []entry.Metadata) (bool, error) {
					var prompt string
					if len(targets) == 1 {
						prompt = fmt.Sprintf(
							"Permanently Purge Trashed Entry %q (%s)? This cannot be undone [y/N]: ",
							targets[0].Title,
							targets[0].ShortID(),
						)
					} else {
						prompt = fmt.Sprintf(
							"Permanently Purge %d Trashed Entries? This cannot be undone [y/N]: ",
							len(targets),
						)
					}
					return promptYesNo(cmd.ErrOrStderr(), stdinBuf, prompt)
				}
			}

			out, err := sess.PurgeEntries(cmd.Context(), app.PurgeEntriesInput{
				Selector:   selector,
				AllTrashed: flags.all,
				Confirm:    confirmFn,
			})
			if err != nil {
				return err
			}

			if flags.asJSON {
				rows := make([]entryMetadataJSON, 0, len(out.Purged))
				for _, m := range out.Purged {
					rows = append(rows, toEntryMetadataJSON(m))
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(rows)
			}

			switch len(out.Purged) {
			case 0:
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "No Trashed Entries to purge.")
			case 1:
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Purged Entry %q (ID: %s)\n", out.Purged[0].Title, out.Purged[0].ShortID())
			default:
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Purged %d Trashed Entries.\n", len(out.Purged))
			}
			return err
		},
	}

	f := cmd.Flags()
	f.BoolVarP(&flags.all, "all", "a", false, "Purge all Trashed Entries")
	f.BoolVarP(&flags.force, "force", "f", false, "Skip interactive confirmation prompt")
	f.BoolVar(&flags.asJSON, "json", false, "Emit Purged Entry Metadata summaries as a JSON array")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}

func bindTransitionFlags(cmd *cobra.Command, flags *transitionFlags) {
	f := cmd.Flags()
	f.BoolVar(&flags.asJSON, "json", false, "Emit updated Entry Metadata as structured JSON")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")
}

func promptYesNo(errOut io.Writer, r *bufio.Reader, prompt string) (bool, error) {
	if errOut != nil {
		if _, err := fmt.Fprint(errOut, prompt); err != nil {
			return false, err
		}
	}
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}
