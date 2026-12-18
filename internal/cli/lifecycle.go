package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
)

type transitionFlags struct {
	unlockFlags
	asJSON bool
}

// transitionCommand describes one command that moves an Entry to another lifecycle state.
type transitionCommand struct {
	use     string
	short   string
	long    string
	example string
	// done is the success message, formatted with the Entry's Title and short ID.
	done       string
	transition func(sess *app.VaultSession, ctx context.Context, in app.TransitionEntryInput) (entry.Metadata, error)
}

func newTransitionCommand(deps Dependencies, rootOpts *rootOptions, c transitionCommand) *cobra.Command {
	var flags transitionFlags

	cmd := &cobra.Command{
		Use:     c.use,
		Short:   c.short,
		Long:    c.long,
		Example: c.example,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVaultSession(cmd.Context(), deps, rootOpts, cmd.InOrStdin(), flags.fromStdin(), func(sess *app.VaultSession) error {
				meta, err := c.transition(sess, cmd.Context(), app.TransitionEntryInput{Selector: args[0]})
				if err != nil {
					return err
				}
				if flags.asJSON {
					return writeJSON(cmd.OutOrStdout(), toEntryMetadataJSON(meta))
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), c.done, meta.Title, meta.ShortID())
				return err
			})
		},
	}
	bindTransitionFlags(cmd, &flags)
	return cmd
}

func newArchiveCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	return newTransitionCommand(deps, rootOpts, transitionCommand{
		use:   "archive <selector>",
		short: "Transition an Active Entry to Archived (read-only until Restored)",
		long: "Archive an Active Entry without decrypting its Secret. Archived Entries are omitted from default `nook list`\n" +
			"and cannot be updated or injected by `nook run`, but remain readable via `nook get` until Restored.",
		example: `  # Archive an Entry by Title or unique ID prefix
  nook archive "Old Hosting"
  nook archive 0193a6e2-5c00 --json`,
		done:       "Archived Entry %q (ID: %s)\n",
		transition: (*app.VaultSession).ArchiveEntry,
	})
}

func newDeleteCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	return newTransitionCommand(deps, rootOpts, transitionCommand{
		use:   "delete <selector>",
		short: "Move an Active or Archived Entry to Trashed",
		long: "Move an Active or Archived Entry to Trashed without decrypting its Secret.\n" +
			"Trashed Entries block `nook get` and `nook update`, and can be either Restored (`nook restore`) or\n" +
			"permanently removed (`nook purge`).",
		example: `  # Move an Entry to Trashed (reversible via nook restore)
  nook delete "Old Hosting"
  nook delete 0193a6e2-5c00`,
		done:       "Moved Entry %q to Trashed (ID: %s)\n",
		transition: (*app.VaultSession).TrashEntry,
	})
}

func newRestoreCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	return newTransitionCommand(deps, rootOpts, transitionCommand{
		use:   "restore <selector>",
		short: "Restore an Archived or Trashed Entry back to Active",
		long: "Return an Archived or Trashed Entry back to Active without decrypting its Secret so it appears in\n" +
			"default listings and can be read, updated, or referenced again.",
		example: `  # Restore an Archived or Trashed Entry back to Active
  nook restore "Old Hosting"
  nook restore 0193a6e2-5c00`,
		done:       "Restored Entry %q to Active (ID: %s)\n",
		transition: (*app.VaultSession).RestoreEntry,
	})
}

type purgeFlags struct {
	unlockFlags
	all    bool
	force  bool
	asJSON bool
}

func newPurgeCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags purgeFlags

	cmd := &cobra.Command{
		Use:   "purge [<selector> | --all]",
		Short: "Irreversibly Purge one or all Trashed Entries from the Vault",
		Long: "Permanently remove one Trashed Entry (by selector) or all Trashed Entries (--all) from the Vault.\n" +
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

			return withVaultSession(cmd.Context(), deps, rootOpts, cmd.InOrStdin(), flags.fromStdin(), func(sess *app.VaultSession) error {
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
						return promptYesNo(cmd.Context(), cmd.ErrOrStderr(), cmd.InOrStdin(), prompt)
					}
				}

				purged, err := sess.PurgeEntries(cmd.Context(), app.PurgeEntriesInput{
					Selector:   selector,
					AllTrashed: flags.all,
					Confirm:    confirmFn,
				})
				if err != nil {
					return err
				}

				if flags.asJSON {
					rows := make([]entryMetadataJSON, 0, len(purged))
					for _, m := range purged {
						rows = append(rows, toEntryMetadataJSON(m))
					}
					return writeJSON(cmd.OutOrStdout(), rows)
				}

				switch len(purged) {
				case 0:
					_, err = fmt.Fprintln(cmd.OutOrStdout(), "No Trashed Entries to purge.")
				case 1:
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "Purged Entry %q (ID: %s)\n", purged[0].Title, purged[0].ShortID())
				default:
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "Purged %d Trashed Entries.\n", len(purged))
				}
				return err
			})
		},
	}

	f := cmd.Flags()
	f.BoolVarP(&flags.all, "all", "a", false, "Purge all Trashed Entries")
	f.BoolVarP(&flags.force, "force", "f", false, "Skip interactive confirmation prompt")
	f.BoolVar(&flags.asJSON, "json", false, "Emit Purged Entry Metadata summaries as a JSON array")
	flags.bind(f)

	return cmd
}

func bindTransitionFlags(cmd *cobra.Command, flags *transitionFlags) {
	f := cmd.Flags()
	f.BoolVar(&flags.asJSON, "json", false, "Emit updated Entry Metadata as structured JSON")
	flags.bind(f)
}
