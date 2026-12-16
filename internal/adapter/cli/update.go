package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
)

type updateFlags struct {
	secretFlags
	title      string
	username   string
	primaryURL string
	tags       []string
	clearTags  bool
	asJSON     bool
}

func newUpdateCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags updateFlags

	cmd := &cobra.Command{
		Use:   "update <selector>",
		Short: "Update an Active Entry's Metadata and/or Secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f := cmd.Flags()
			if f.Changed("tag") && flags.clearTags {
				return errors.New("cannot combine --tag and --clear-tags")
			}

			now := deps.Clock.Now()
			plan, err := prepareSecretInput(f, flags.secretFlags, now, true)
			if err != nil {
				return err
			}

			in := app.UpdateEntryInput{
				Selector: args[0],
			}
			if f.Changed("title") {
				v := flags.title
				in.Title = &v
			}
			if f.Changed("username") {
				v := flags.username
				in.Username = &v
			}
			if f.Changed("url") {
				v := flags.primaryURL
				in.PrimaryURL = &v
			}
			if f.Changed("tag") {
				cp := append([]string(nil), flags.tags...)
				in.Tags = &cp
			} else if flags.clearTags {
				empty := []string{}
				in.Tags = &empty
			}

			if in.Title == nil && in.Username == nil && in.PrimaryURL == nil && in.Tags == nil && !plan.hasSecretChange {
				return app.ErrNoUpdateFields
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, plan.masterFromStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			matchedMeta, err := sess.ResolveActiveEntry(cmd.Context(), in.Selector)
			if err != nil {
				return err
			}
			in.EntryID = matchedMeta.ID

			if err := plan.validateForKind(matchedMeta.Kind, now); err != nil {
				return err
			}

			secretIn, cleanup, err := plan.acquireUpdateSecret(matchedMeta.Kind, stdinBuf, deps.Prompter)
			if err != nil {
				return err
			}
			defer cleanup()
			in.Secret = secretIn

			out, err := sess.UpdateEntry(cmd.Context(), in)
			if err != nil {
				return err
			}

			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toEntryMetadataJSON(out.Metadata))
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Updated Entry %q (ID: %s)\n",
				out.Metadata.Title,
				out.Metadata.ShortID(),
			)
			return err
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.title, "title", "", "New Entry Title")
	f.StringVarP(&flags.username, "username", "u", "", "New username or account identifier")
	f.StringVar(&flags.primaryURL, "url", "", "New primary service URL")
	f.StringSliceVarP(&flags.tags, "tag", "t", nil, "Replace Entry tags with the provided tag(s) (repeatable)")
	f.BoolVar(&flags.clearTags, "clear-tags", false, "Remove all tags from the Entry")
	f.BoolVar(&flags.asJSON, "json", false, "Emit updated Entry Metadata as structured JSON")
	bindSecretFlags(f, &flags.secretFlags, true)

	return cmd
}
