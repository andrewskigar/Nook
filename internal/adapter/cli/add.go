package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

type addFlags struct {
	secretFlags
	kind       string
	title      string
	username   string
	primaryURL string
	tags       []string
	asJSON     bool
}

func newAddCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags addFlags

	cmd := &cobra.Command{
		Use:   "add <title>",
		Short: "Add a new Active Entry to the Vault",
		Long: "Add a new Active Entry of kind login (default), secure-note, api-token, or ssh-key.\n" +
			"Secrets are never passed as flags: omit source flags to enter them interactively with terminal echo hidden,\n" +
			"or use --generate (login/ssh-key), --from-file (secure-note/ssh-key), or --secret-stdin.\n\n" +
			"When piping both the Master Password and Entry Secret on stdin, pass --master-password-stdin --secret-stdin\n" +
			"(line 1: Master Password, remaining lines: Entry Secret).",
		Example: `  # Add a Login with an inline generated Passphrase
  nook add "GitHub" -u octocat --url https://github.com -t dev,work --generate --passphrase

  # Add a Secure Note from a local file
  nook add "Recovery Codes" --kind secure-note -t backup --from-file ./codes.txt

  # Add an API Token with scopes and 90-day expiry (prompts hidden for token)
  nook add "GitHub CI" --kind api-token -u ci-bot --scope repo --scope read:org --expires-at 90d

  # Generate a passphrase-protected Ed25519 SSH Key inline
  nook add "Prod Bastion" --kind ssh-key -u ops --url ssh://bastion.example --generate --comment ops@prod --prompt-passphrase

  # Import an existing OpenSSH private key file (prompts for key passphrase if encrypted)
  nook add "Legacy Deploy" --kind ssh-key --from-file ~/.ssh/id_rsa`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f := cmd.Flags()
			kind, err := secret.ParseKind(flags.kind)
			if err != nil {
				return err
			}

			title := strings.TrimSpace(flags.title)
			if len(args) == 1 {
				if title != "" {
					return errors.New("specify Entry title either as an argument or via --title, not both")
				}
				title = strings.TrimSpace(args[0])
			}
			if title == "" {
				return entry.ErrEmptyTitle
			}
			if kind == secret.KindSecureNote && (strings.TrimSpace(flags.username) != "" || strings.TrimSpace(flags.primaryURL) != "") {
				return entry.ErrSecureNoteDisallowsCredentialMetadata
			}

			now := deps.Clock.Now()
			plan, err := prepareSecretInput(f, flags.secretFlags, now, false)
			if err != nil {
				return err
			}
			if err := plan.validateForKind(kind, now); err != nil {
				return err
			}

			return withVaultSession(cmd.Context(), deps, rootOpts, cmd.InOrStdin(), plan.masterFromStdin, func(sess *app.VaultSession) error {
				secretIn, cleanup, err := plan.acquireAddSecret(cmd.Context(), kind, cmd.InOrStdin(), deps.Prompter)
				if err != nil {
					return err
				}
				defer cleanup()

				meta, err := sess.AddEntry(cmd.Context(), app.AddEntryInput{
					Title:      title,
					Username:   flags.username,
					PrimaryURL: flags.primaryURL,
					Tags:       flags.tags,
					Secret:     secretIn,
				})
				if err != nil {
					return err
				}

				if flags.asJSON {
					return writeJSON(cmd.OutOrStdout(), toEntryMetadataJSON(meta))
				}

				_, err = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Added %s Entry %q (ID: %s)\n",
					meta.Kind.DisplayName(),
					meta.Title,
					meta.ShortID(),
				)
				return err
			})
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.kind, "kind", string(secret.KindLogin), "Entry Secret Kind (login, secure-note, api-token, ssh-key)")
	f.StringVar(&flags.title, "title", "", "Entry Title (alternative to positional argument)")
	f.StringVarP(&flags.username, "username", "u", "", "Username or account identifier")
	f.StringVar(&flags.primaryURL, "url", "", "Primary service URL")
	f.StringSliceVarP(&flags.tags, "tag", "t", nil, "Tag to attach to the Entry (repeatable)")
	f.BoolVar(&flags.asJSON, "json", false, "Emit added Entry Metadata as structured JSON")
	bindSecretFlags(f, &flags.secretFlags, false)

	return cmd
}
