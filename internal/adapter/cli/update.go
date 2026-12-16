package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

type updateFlags struct {
	policyFlags
	title               string
	username            string
	primaryURL          string
	tags                []string
	clearTags           bool
	scopes              []string
	clearScopes         bool
	expiresAt           string
	clearExpires        bool
	comment             string
	notes               string
	fromFile            string
	promptPassword      bool
	promptSecret        bool
	promptPassphrase    bool
	passphraseStdin     bool
	generate            bool
	secretStdin         bool
	passwordStdin       bool
	masterPasswordStdin bool
	asJSON              bool
}

func newUpdateCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags updateFlags

	cmd := &cobra.Command{
		Use:   "update <selector>",
		Short: "Update an Active Entry's Metadata and/or Secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.UpdateEntry == nil {
				return errors.New("update entry action is not configured")
			}

			f := cmd.Flags()
			if f.Changed("tag") && flags.clearTags {
				return errors.New("cannot combine --tag and --clear-tags")
			}
			if f.Changed("scope") && flags.clearScopes {
				return errors.New("cannot combine --scope and --clear-scopes")
			}
			if f.Changed("expires-at") && flags.clearExpires {
				return errors.New("cannot combine --expires-at and --clear-expires")
			}
			if flags.promptPassphrase && flags.passphraseStdin {
				return errors.New("flags --prompt-passphrase and --passphrase-stdin are mutually exclusive")
			}
			if f.Changed("comment") && !flags.generate {
				return errors.New("--comment requires --generate")
			}
			if !flags.generate && anyPolicyFlagChanged(f) {
				return errors.New("password generation policy flags require --generate")
			}

			var parsedExpAt *time.Time
			if f.Changed("expires-at") {
				exp, err := parseExpiresAt(flags.expiresAt, deps.Clock.Now())
				if err != nil {
					return err
				}
				parsedExpAt = &exp
			}

			wantsInteractivePrompt := flags.promptPassword || flags.promptSecret
			wantsStdinSecret := flags.secretStdin || (flags.passwordStdin && !flags.generate && flags.fromFile == "")

			secretModes := 0
			if wantsInteractivePrompt {
				secretModes++
			}
			if flags.fromFile != "" {
				secretModes++
			}
			if flags.generate {
				secretModes++
			}
			if wantsStdinSecret {
				secretModes++
			}
			if secretModes > 1 {
				return errors.New("flags --prompt-secret/--prompt-password, --from-file, --secret-stdin/--password-stdin, and --generate are mutually exclusive")
			}

			hasSSHPassphraseFlag := flags.promptPassphrase || flags.passphraseStdin
			if hasSSHPassphraseFlag && secretModes == 0 {
				return errors.New("updating an SSH key passphrase requires supplying or generating a private key")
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

			hasNotesChange := f.Changed("notes")
			hasAPITokenMetaChange := f.Changed("scope") || flags.clearScopes || f.Changed("expires-at") || flags.clearExpires
			hasSSHMetaChange := f.Changed("comment") || hasSSHPassphraseFlag
			hasSecretChange := secretModes > 0 || hasNotesChange || hasAPITokenMetaChange || hasSSHMetaChange
			if in.Title == nil && in.Username == nil && in.PrimaryURL == nil && in.Tags == nil && !hasSecretChange {
				return app.ErrNoUpdateFields
			}

			stdinBuf := bufio.NewReader(deps.In)
			masterFromStdin := flags.masterPasswordStdin || ((flags.generate || flags.fromFile != "") && flags.passwordStdin)

			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, masterFromStdin)
			if err != nil {
				return err
			}
			defer func() {
				_ = sess.Close()
			}()

			metas, err := sess.ListMetadata(cmd.Context())
			if err != nil {
				return err
			}
			matchedMeta, err := entry.ResolveMetadataSelector(metas, in.Selector)
			if err != nil {
				return err
			}
			if matchedMeta.Status != entry.StatusActive {
				return fmt.Errorf("%w: current status is %q", entry.ErrEntryNotActive, matchedMeta.Status)
			}

			if hasAPITokenMetaChange && matchedMeta.Kind != secret.KindAPIToken {
				return fmt.Errorf("%w: --scope/--clear-scopes and --expires-at/--clear-expires are only supported for %q entries", entry.ErrKindMismatch, secret.KindAPIToken)
			}
			if hasSSHMetaChange && matchedMeta.Kind != secret.KindSSHKey {
				return fmt.Errorf("%w: --comment, --prompt-passphrase, and --passphrase-stdin are only supported for %q entries", entry.ErrKindMismatch, secret.KindSSHKey)
			}
			if matchedMeta.Kind != secret.KindLogin && anyPolicyFlagChanged(f) {
				return fmt.Errorf("%w: password policy flags are not supported for %q entries", entry.ErrKindMismatch, matchedMeta.Kind)
			}

			var retrySSHPEM *secret.Bytes

			switch matchedMeta.Kind {
			case secret.KindLogin:
				if f.Changed("from-file") {
					return fmt.Errorf("%w: --from-file is not supported for %q entries", entry.ErrKindMismatch, matchedMeta.Kind)
				}
				var loginIn *app.UpdateLoginInput
				ensureLogin := func() *app.UpdateLoginInput {
					if loginIn == nil {
						loginIn = &app.UpdateLoginInput{}
					}
					return loginIn
				}
				if flags.generate {
					p, err := buildPasswordPolicy(f, flags.policyFlags)
					if err != nil {
						return err
					}
					ensureLogin().NewPassword = app.GeneratedPassword{Policy: p}
				}
				if hasNotesChange {
					v := flags.notes
					ensureLogin().Notes = &v
				}
				if wantsInteractivePrompt || wantsStdinSecret {
					var newPw *secret.Bytes
					if wantsStdinSecret {
						newPw, err = readSecretLineBuffered(stdinBuf)
						if err != nil {
							return err
						}
					} else {
						if deps.Prompter == nil {
							return errors.New("interactive secret prompter is not configured; use --password-stdin, --secret-stdin, or --generate")
						}
						newPw, err = deps.Prompter.PromptSecret("Enter New Login Password: ")
						if err != nil {
							return err
						}
					}
					defer newPw.Zero()
					ensureLogin().NewPassword = app.ExplicitPassword{Value: newPw}
				}
				if loginIn != nil {
					in.Secret = loginIn
				}

			case secret.KindSecureNote:
				if hasNotesChange {
					return fmt.Errorf("%w: --notes is not supported for %q entries", entry.ErrKindMismatch, matchedMeta.Kind)
				}
				if flags.generate {
					return fmt.Errorf("%w: --generate is not supported for %q entries", entry.ErrKindMismatch, matchedMeta.Kind)
				}
				if flags.fromFile != "" || wantsStdinSecret || wantsInteractivePrompt {
					var newContent *secret.Bytes
					switch {
					case flags.fromFile != "":
						newContent, err = readSecretFile(flags.fromFile)
					case wantsStdinSecret:
						newContent, err = readSecretUntilEOFBuffered(stdinBuf)
					default:
						newContent, err = promptMultiLineSecret(deps.Prompter, multiLineNotePrompt)
					}
					if err != nil {
						return err
					}
					defer newContent.Zero()
					in.Secret = &app.UpdateSecureNoteInput{
						NewContent: newContent,
					}
				}

			case secret.KindAPIToken:
				if f.Changed("from-file") {
					return fmt.Errorf("%w: --from-file is not supported for %q entries", entry.ErrKindMismatch, matchedMeta.Kind)
				}
				if flags.generate {
					return fmt.Errorf("%w: --generate is not supported for %q entries", entry.ErrKindMismatch, matchedMeta.Kind)
				}
				var tokIn *app.UpdateAPITokenInput
				ensureToken := func() *app.UpdateAPITokenInput {
					if tokIn == nil {
						tokIn = &app.UpdateAPITokenInput{}
					}
					return tokIn
				}
				if f.Changed("scope") {
					cp := append([]string(nil), flags.scopes...)
					ensureToken().Scopes = &cp
				} else if flags.clearScopes {
					empty := []string{}
					ensureToken().Scopes = &empty
				}
				if parsedExpAt != nil {
					ensureToken().ExpiresAt = parsedExpAt
				} else if flags.clearExpires {
					ensureToken().ClearExpiresAt = true
				}
				if hasNotesChange {
					v := flags.notes
					ensureToken().Notes = &v
				}
				if wantsInteractivePrompt || wantsStdinSecret {
					var newTok *secret.Bytes
					if wantsStdinSecret {
						newTok, err = readSecretLineBuffered(stdinBuf)
						if err != nil {
							return err
						}
					} else {
						if deps.Prompter == nil {
							return errors.New("interactive secret prompter is not configured; use --secret-stdin or --password-stdin")
						}
						newTok, err = deps.Prompter.PromptSecret("Enter New API Token: ")
						if err != nil {
							return err
						}
					}
					defer newTok.Zero()
					ensureToken().NewToken = newTok
				}
				if tokIn != nil {
					in.Secret = tokIn
				}

			case secret.KindSSHKey:
				var sshIn *app.UpdateSSHKeyInput
				ensureSSH := func() *app.UpdateSSHKeyInput {
					if sshIn == nil {
						sshIn = &app.UpdateSSHKeyInput{}
					}
					return sshIn
				}
				if hasNotesChange {
					v := flags.notes
					ensureSSH().Notes = &v
				}

				var sshPass *secret.Bytes
				if flags.passphraseStdin {
					sshPass, err = readSecretLineBuffered(stdinBuf)
				} else if flags.promptPassphrase {
					if deps.Prompter == nil {
						return errors.New("interactive secret prompter is not configured; use --passphrase-stdin")
					}
					sshPass, err = deps.Prompter.PromptSecret("Enter SSH Key Passphrase: ")
				}
				if err != nil {
					return err
				}
				defer sshPass.Zero()

				if flags.generate {
					ensureSSH().NewKey = app.GenerateSSHKey{Comment: flags.comment, Passphrase: sshPass}
				} else if flags.fromFile != "" || wantsStdinSecret || wantsInteractivePrompt {
					var pemBytes *secret.Bytes
					switch {
					case flags.fromFile != "":
						pemBytes, err = readSecretFile(flags.fromFile)
					case wantsStdinSecret:
						pemBytes, err = readSecretUntilEOFBuffered(stdinBuf)
					default:
						pemBytes, err = promptMultiLineSecret(deps.Prompter, multiLineSSHKeyPrompt)
					}
					if err != nil {
						return err
					}
					defer pemBytes.Zero()

					if sshPass == nil && !flags.passphraseStdin && !flags.promptPassphrase && deps.Prompter != nil {
						retrySSHPEM = secret.TakeBytes(pemBytes.CloneBytes())
						defer retrySSHPEM.Zero()
					}
					ensureSSH().NewKey = app.ImportSSHKey{PrivateKey: pemBytes, Passphrase: sshPass}
				}
				if sshIn != nil {
					in.Secret = sshIn
				}
			}

			out, err := deps.Actions.UpdateEntry.Execute(cmd.Context(), sess, in)
			if err != nil && retrySSHPEM != nil && errors.Is(err, secret.ErrSSHPassphraseRequired) {
				promptedPass, pErr := deps.Prompter.PromptSecret("Enter SSH Key Passphrase: ")
				if pErr != nil {
					return pErr
				}
				defer promptedPass.Zero()
				var notesPtr *string
				if hasNotesChange {
					v := flags.notes
					notesPtr = &v
				}
				in.Secret = &app.UpdateSSHKeyInput{
					NewKey: app.ImportSSHKey{PrivateKey: retrySSHPEM, Passphrase: promptedPass},
					Notes:  notesPtr,
				}
				out, err = deps.Actions.UpdateEntry.Execute(cmd.Context(), sess, in)
			}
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
	f.StringSliceVar(&flags.scopes, "scope", nil, "Replace API Token scopes with the provided scope(s) (repeatable)")
	f.BoolVar(&flags.clearScopes, "clear-scopes", false, "Remove all scopes from an API Token Entry")
	f.StringVar(&flags.expiresAt, "expires-at", "", "Set API Token expiration (RFC3339, YYYY-MM-DD, or positive duration like 24h / 30d)")
	f.BoolVar(&flags.clearExpires, "clear-expires", false, "Clear API Token expiration timestamp")
	f.StringVar(&flags.comment, "comment", "", "Optional OpenSSH key comment when generating a replacement SSH Key (--generate)")
	f.StringVar(&flags.notes, "notes", "", "New encrypted notes stored inside the Entry Secret (note: CLI flags appear in shell history; use a Secure Note for sensitive text)")
	f.StringVar(&flags.fromFile, "from-file", "", "Read replacement multi-line Secret content from a local file")
	f.BoolVarP(&flags.promptPassword, "prompt-password", "P", false, "Prompt interactively for a new Entry Secret")
	f.BoolVar(&flags.promptSecret, "prompt-secret", false, "Prompt interactively for a new Entry Secret")
	f.BoolVar(&flags.promptPassphrase, "prompt-passphrase", false, "Prompt interactively for an SSH Key passphrase")
	f.BoolVar(&flags.passphraseStdin, "passphrase-stdin", false, "Read SSH Key passphrase from standard input")
	f.BoolVarP(&flags.generate, "generate", "g", false, "Generate a replacement Entry Secret inline")
	f.BoolVar(&flags.secretStdin, "secret-stdin", false, "Read replacement Entry Secret from standard input")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.asJSON, "json", false, "Emit updated Entry Metadata as structured JSON")
	bindPolicyFlags(f, &flags.policyFlags)

	return cmd
}
