package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"nook/internal/app"
	"nook/internal/domain/entry"
	"nook/internal/domain/secret"
)

type addFlags struct {
	policyFlags
	title               string
	username            string
	primaryURL          string
	tags                []string
	notes               string
	generate            bool
	passwordStdin       bool
	masterPasswordStdin bool
	asJSON              bool
}

type entryMetadataJSON struct {
	ID         string       `json:"id"`
	ShortID    string       `json:"short_id"`
	Title      string       `json:"title"`
	Kind       secret.Kind  `json:"kind"`
	Username   string       `json:"username,omitempty"`
	PrimaryURL string       `json:"primary_url,omitempty"`
	Tags       []string     `json:"tags,omitempty"`
	Status     entry.Status `json:"status"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

func toEntryMetadataJSON(m entry.Metadata) entryMetadataJSON {
	return entryMetadataJSON{
		ID:         m.ID.String(),
		ShortID:    m.ShortID(),
		Title:      m.Title,
		Kind:       m.Kind,
		Username:   m.Username,
		PrimaryURL: m.PrimaryURL,
		Tags:       m.Tags,
		Status:     m.Status,
		CreatedAt:  m.CreatedAt,
		UpdatedAt:  m.UpdatedAt,
	}
}

func newAddCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags addFlags

	cmd := &cobra.Command{
		Use:   "add <title>",
		Short: "Add a new Active Login Entry to the Vault",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.AddEntry == nil {
				return errors.New("add entry action is not configured")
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

			var genPolicy *secret.PasswordPolicy
			if flags.generate {
				p, err := buildPasswordPolicy(cmd.Flags(), flags.policyFlags)
				if err != nil {
					return err
				}
				genPolicy = &p
			} else if anyPolicyFlagChanged(cmd.Flags()) {
				return errors.New("password generation policy flags require --generate")
			}

			stdinBuf := bufio.NewReader(deps.In)
			// When --generate is active, --password-stdin supplies the Master Password (since no Login password is read).
			// When --generate is false, --password-stdin reads the Login password from stdin while --master-password-stdin
			// optionally reads the Master Password from line 1 of stdin before line 2's Login password.
			masterFromStdin := flags.masterPasswordStdin || (flags.generate && flags.passwordStdin)

			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, masterFromStdin)
			if err != nil {
				return err
			}
			defer func() {
				_ = sess.Close()
			}()

			var loginPw *secret.Bytes
			if !flags.generate {
				if flags.passwordStdin {
					loginPw, err = readSecretLineBuffered(stdinBuf)
					if err != nil {
						return err
					}
				} else {
					if deps.Prompter == nil {
						return errors.New("interactive secret prompter is not configured; use --password-stdin or --generate")
					}
					loginPw, err = deps.Prompter.PromptSecret("Enter Login Password: ")
					if err != nil {
						return err
					}
				}
				defer loginPw.Zero()
			}

			out, err := deps.Actions.AddEntry.Execute(cmd.Context(), sess, app.AddEntryInput{
				Title:          title,
				Username:       flags.username,
				PrimaryURL:     flags.primaryURL,
				Tags:           flags.tags,
				Notes:          flags.notes,
				Password:       loginPw,
				GeneratePolicy: genPolicy,
			})
			if err != nil {
				return err
			}

			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toEntryMetadataJSON(out.Metadata))
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Added Login Entry %q (ID: %s)\n",
				out.Metadata.Title,
				out.Metadata.ShortID(),
			)
			return err
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.title, "title", "", "Entry Title (alternative to positional argument)")
	f.StringVarP(&flags.username, "username", "u", "", "Login username or account identifier")
	f.StringVar(&flags.primaryURL, "url", "", "Primary service URL")
	f.StringSliceVarP(&flags.tags, "tag", "t", nil, "Tag to attach to the Entry (repeatable)")
	f.StringVar(&flags.notes, "notes", "", "Encrypted notes stored inside the Login Secret")
	f.BoolVarP(&flags.generate, "generate", "g", false, "Generate the Login password inline using a Password Policy")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.asJSON, "json", false, "Emit added Entry Metadata as structured JSON")
	bindPolicyFlags(f, &flags.policyFlags)

	return cmd
}
