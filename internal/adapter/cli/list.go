package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

type listFlags struct {
	kind                string
	tag                 string
	search              string
	archived            bool
	trashed             bool
	all                 bool
	asJSON              bool
	passwordStdin       bool
	masterPasswordStdin bool
}

func newListCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags listFlags

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List and filter Active Entries without decrypting any Secret ciphertexts",
		Long: "List Entry Metadata summaries from the unlocked Vault without reading or decrypting any Secret ciphertexts.\n" +
			"Shows Active Entries by default; pass --archived, --trashed, or --all to view other lifecycle states.",
		Example: `  # List all Active Entries
  nook list

  # Filter by Secret Kind and tag
  nook list --kind api-token --tag ci

  # Case-insensitive search across Title, username, URL, and tags
  nook list --search github

  # Inspect Trashed Entries as JSON before restoring or purging
  nook list --trashed --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			statusModes := 0
			if flags.archived {
				statusModes++
			}
			if flags.trashed {
				statusModes++
			}
			if flags.all {
				statusModes++
			}
			if statusModes > 1 {
				return errors.New("flags --archived, --trashed, and --all are mutually exclusive")
			}

			filter := entry.Filter{
				Tag:         flags.tag,
				Search:      flags.search,
				AllStatuses: flags.all,
			}
			if strings.TrimSpace(flags.kind) != "" {
				parsedKind, err := secret.ParseKind(flags.kind)
				if err != nil {
					return err
				}
				filter.Kind = parsedKind
			}
			if flags.archived {
				filter.Status = entry.StatusArchived
			} else if flags.trashed {
				filter.Status = entry.StatusTrashed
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

			entries, err := sess.ListEntries(cmd.Context(), filter)
			if err != nil {
				return err
			}

			if flags.asJSON {
				rows := make([]entryMetadataJSON, 0, len(entries))
				for _, m := range entries {
					rows = append(rows, toEntryMetadataJSON(m))
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(rows)
			}

			return writeEntriesTable(cmd.OutOrStdout(), entries)
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.kind, "kind", "", "Filter Entries matching a Secret Kind (login, secure-note, api-token, ssh-key)")
	f.StringVarP(&flags.tag, "tag", "t", "", "Filter Entries matching a tag")
	f.StringVarP(&flags.search, "search", "s", "", "Case-insensitive search across Title, username, primary URL, and tags")
	f.BoolVar(&flags.archived, "archived", false, "List only Archived Entries")
	f.BoolVar(&flags.trashed, "trashed", false, "List only Trashed Entries")
	f.BoolVarP(&flags.all, "all", "a", false, "List Active, Archived, and Trashed Entries together")
	f.BoolVar(&flags.asJSON, "json", false, "Emit matching Entry Metadata summaries as a JSON array")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}

func writeEntriesTable(w io.Writer, items []entry.Metadata) error {
	if len(items) == 0 {
		_, err := fmt.Fprintln(w, "No matching Entries found.")
		return err
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tTITLE\tKIND\tUSERNAME\tURL\tTAGS\tSTATUS\tUPDATED"); err != nil {
		return err
	}
	for _, m := range items {
		_, err := fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			m.ShortID(),
			m.Title,
			m.Kind,
			dashIfEmpty(m.Username),
			dashIfEmpty(m.PrimaryURL),
			dashIfEmpty(strings.Join(m.Tags, ",")),
			m.Status,
			m.UpdatedAt.UTC().Format(time.RFC3339),
		)
		if err != nil {
			return err
		}
	}
	return tw.Flush()
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
