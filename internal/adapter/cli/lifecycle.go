package cli

import (
	"bufio"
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

func newArchiveCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags transitionFlags

	cmd := &cobra.Command{
		Use:   "archive <selector>",
		Short: "Transition an Active Entry to Archived (read-only until Restored)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.ArchiveEntry == nil {
				return errors.New("archive entry action is not configured")
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			out, err := deps.Actions.ArchiveEntry.Execute(cmd.Context(), sess, app.ArchiveEntryInput{Selector: args[0]})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toEntryMetadataJSON(out.Metadata))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Archived Entry %q (ID: %s)\n", out.Metadata.Title, out.Metadata.ShortID())
			return err
		},
	}
	bindTransitionFlags(cmd, &flags)
	return cmd
}

func newDeleteCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags transitionFlags

	cmd := &cobra.Command{
		Use:   "delete <selector>",
		Short: "Move an Active or Archived Entry to Trashed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.DeleteEntry == nil {
				return errors.New("delete entry action is not configured")
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			out, err := deps.Actions.DeleteEntry.Execute(cmd.Context(), sess, app.DeleteEntryInput{Selector: args[0]})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toEntryMetadataJSON(out.Metadata))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Moved Entry %q to Trashed (ID: %s)\n", out.Metadata.Title, out.Metadata.ShortID())
			return err
		},
	}
	bindTransitionFlags(cmd, &flags)
	return cmd
}

func newRestoreCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags transitionFlags

	cmd := &cobra.Command{
		Use:   "restore <selector>",
		Short: "Restore an Archived or Trashed Entry back to Active",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.RestoreEntry == nil {
				return errors.New("restore entry action is not configured")
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			out, err := deps.Actions.RestoreEntry.Execute(cmd.Context(), sess, app.RestoreEntryInput{Selector: args[0]})
			if err != nil {
				return err
			}
			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toEntryMetadataJSON(out.Metadata))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Restored Entry %q to Active (ID: %s)\n", out.Metadata.Title, out.Metadata.ShortID())
			return err
		},
	}
	bindTransitionFlags(cmd, &flags)
	return cmd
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
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.PurgeEntries == nil {
				return errors.New("purge entries action is not configured")
			}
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

			out, err := deps.Actions.PurgeEntries.Execute(cmd.Context(), sess, app.PurgeEntriesInput{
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
