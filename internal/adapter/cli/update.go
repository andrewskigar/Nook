package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"nook/internal/app"
	"nook/internal/domain/secret"
)

type updateFlags struct {
	policyFlags
	title               string
	username            string
	primaryURL          string
	tags                []string
	clearTags           bool
	notes               string
	promptPassword      bool
	generate            bool
	passwordStdin       bool
	masterPasswordStdin bool
	asJSON              bool
}

func newUpdateCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags updateFlags

	cmd := &cobra.Command{
		Use:   "update <selector>",
		Short: "Update an Active Entry's Metadata and/or Login Secret (retaining Password History)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.UpdateEntry == nil {
				return errors.New("update entry action is not configured")
			}

			f := cmd.Flags()
			if f.Changed("tag") && flags.clearTags {
				return errors.New("cannot combine --tag and --clear-tags")
			}

			pwModes := 0
			if flags.promptPassword {
				pwModes++
			}
			if flags.generate {
				pwModes++
			}
			// When --generate is NOT set, --password-stdin supplies the new Login password.
			if flags.passwordStdin && !flags.generate {
				pwModes++
			}
			if pwModes > 1 {
				return errors.New("flags --prompt-password, --password-stdin, and --generate are mutually exclusive")
			}

			var genPolicy *secret.PasswordPolicy
			if flags.generate {
				p, err := buildPasswordPolicy(f, flags.policyFlags)
				if err != nil {
					return err
				}
				genPolicy = &p
			} else if anyPolicyFlagChanged(f) {
				return errors.New("password generation policy flags require --generate")
			}

			in := app.UpdateEntryInput{
				Selector:       args[0],
				GeneratePolicy: genPolicy,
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
			if f.Changed("notes") {
				v := flags.notes
				in.Notes = &v
			}

			wantsNewLoginPw := flags.promptPassword || (flags.passwordStdin && !flags.generate)
			if in.Title == nil && in.Username == nil && in.PrimaryURL == nil && in.Tags == nil && in.Notes == nil && in.GeneratePolicy == nil && !wantsNewLoginPw {
				return app.ErrNoUpdateFields
			}

			stdinBuf := bufio.NewReader(deps.In)
			masterFromStdin := flags.masterPasswordStdin || (flags.generate && flags.passwordStdin)

			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, masterFromStdin)
			if err != nil {
				return err
			}
			defer func() {
				_ = sess.Close()
			}()

			if wantsNewLoginPw {
				var newPw *secret.Bytes
				if flags.passwordStdin {
					newPw, err = readSecretLineBuffered(stdinBuf)
					if err != nil {
						return err
					}
				} else {
					if deps.Prompter == nil {
						return errors.New("interactive secret prompter is not configured; use --password-stdin or --generate")
					}
					newPw, err = deps.Prompter.PromptSecret("Enter New Login Password: ")
					if err != nil {
						return err
					}
				}
				defer newPw.Zero()
				in.NewPassword = newPw
			}

			out, err := deps.Actions.UpdateEntry.Execute(cmd.Context(), sess, in)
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
	f.StringVarP(&flags.username, "username", "u", "", "New Login username or account identifier")
	f.StringVar(&flags.primaryURL, "url", "", "New primary service URL")
	f.StringSliceVarP(&flags.tags, "tag", "t", nil, "Replace Entry tags with the provided tag(s) (repeatable)")
	f.BoolVar(&flags.clearTags, "clear-tags", false, "Remove all tags from the Entry")
	f.StringVar(&flags.notes, "notes", "", "New encrypted notes stored inside the Login Secret")
	f.BoolVarP(&flags.promptPassword, "prompt-password", "P", false, "Prompt interactively for a new Login password")
	f.BoolVarP(&flags.generate, "generate", "g", false, "Rotate the Login password inline using a Password Policy")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.asJSON, "json", false, "Emit updated Entry Metadata as structured JSON")
	bindPolicyFlags(f, &flags.policyFlags)

	return cmd
}
