package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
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
		Long: "Partially update an Active Entry's Metadata (title, username, URL, tags) and/or typed Secret.\n" +
			"Metadata-only updates never decrypt the Entry's Secret ciphertext. Archived and Trashed Entries are\n" +
			"read-only and must be Restored before updating.\n\n" +
			"Rotating a Login password or API Token retains up to 5 previous values in Rotation History (rotating an\n" +
			"API Token without --expires-at also clears any stale expiration). Replacing an SSH Key discards the old\n" +
			"SSH Key Material without Rotation History.",
		Example: `  # Metadata-only update (never decrypts the Secret)
  nook update "GitHub" --username new-handle -t dev,primary

  # Rotate a Login password interactively (hidden prompt)
  nook update "GitHub" --prompt-secret

  # Rotate a Login password with a newly generated Passphrase
  nook update "GitHub" --generate --passphrase --capitalize --include-number

  # Rotate an API Token and set a new 60-day expiry
  nook update "GitHub CI" --prompt-secret --expires-at 60d

  # Replace a Secure Note's content from a file
  nook update "Recovery Codes" --from-file ./new-codes.txt

  # Regenerate an SSH Key with a new comment
  nook update "Prod Bastion" --generate --comment ops@prod-v2`,
		Args: cobra.ExactArgs(1),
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
				in.Title = new(flags.title)
			}
			if f.Changed("username") {
				in.Username = new(flags.username)
			}
			if f.Changed("url") {
				in.PrimaryURL = new(flags.primaryURL)
			}
			if f.Changed("tag") {
				in.Tags = new(append([]string(nil), flags.tags...))
			} else if flags.clearTags {
				in.Tags = new([]string{})
			}

			if in.Title == nil && in.Username == nil && in.PrimaryURL == nil && in.Tags == nil && !plan.hasSecretChange {
				return app.ErrNoUpdateFields
			}

			return withVaultSession(cmd.Context(), deps, rootOpts, cmd.InOrStdin(), plan.masterFromStdin, func(sess *app.VaultSession) error {
				matchedMeta, err := sess.ResolveActiveEntry(cmd.Context(), in.Selector)
				if err != nil {
					return err
				}
				in.EntryID = matchedMeta.ID

				if matchedMeta.Kind == secret.KindSecureNote && (in.Username != nil || in.PrimaryURL != nil) {
					return entry.ErrSecureNoteDisallowsCredentialMetadata
				}
				if err := plan.validateForKind(matchedMeta.Kind, now); err != nil {
					return err
				}

				secretIn, cleanup, err := plan.acquireUpdateSecret(cmd.Context(), matchedMeta.Kind, cmd.InOrStdin(), deps.Prompter)
				if err != nil {
					return err
				}
				defer cleanup()
				in.Secret = secretIn

				meta, err := sess.UpdateEntry(cmd.Context(), in)
				if err != nil {
					return err
				}

				if flags.asJSON {
					return writeJSON(cmd.OutOrStdout(), toEntryMetadataJSON(meta))
				}

				_, err = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Updated Entry %q (ID: %s)\n",
					meta.Title,
					meta.ShortID(),
				)
				return err
			})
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
