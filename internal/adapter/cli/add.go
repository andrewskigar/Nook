package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const (
	multiLineNotePrompt   = "Enter Secure Note (finish with EOF: Ctrl+Z then Enter on Windows, Ctrl+D on Unix):\n"
	multiLineSSHKeyPrompt = "Paste OpenSSH/PEM Private Key (finish with EOF: Ctrl+Z then Enter on Windows, Ctrl+D on Unix):\n"
)

type addFlags struct {
	policyFlags
	kind                string
	title               string
	username            string
	primaryURL          string
	tags                []string
	scopes              []string
	expiresAt           string
	comment             string
	notes               string
	fromFile            string
	generate            bool
	promptPassphrase    bool
	passphraseStdin     bool
	secretStdin         bool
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

func kindDisplayName(k secret.Kind) string {
	switch k {
	case secret.KindLogin:
		return "Login"
	case secret.KindSecureNote:
		return "Secure Note"
	case secret.KindAPIToken:
		return "API Token"
	case secret.KindSSHKey:
		return "SSH Key"
	default:
		return string(k)
	}
}

func newAddCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags addFlags

	cmd := &cobra.Command{
		Use:   "add <title>",
		Short: "Add a new Active Entry to the Vault",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.AddEntry == nil {
				return errors.New("add entry action is not configured")
			}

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

			if flags.fromFile != "" && flags.secretStdin {
				return errors.New("flags --from-file and --secret-stdin are mutually exclusive")
			}
			if flags.fromFile != "" && flags.generate {
				return errors.New("flags --from-file and --generate are mutually exclusive")
			}
			if flags.promptPassphrase && flags.passphraseStdin {
				return errors.New("flags --prompt-passphrase and --passphrase-stdin are mutually exclusive")
			}

			if kind != secret.KindAPIToken && (f.Changed("scope") || f.Changed("expires-at")) {
				return fmt.Errorf("--scope and --expires-at are only supported for %q entries", secret.KindAPIToken)
			}
			if kind != secret.KindSSHKey && (f.Changed("comment") || flags.promptPassphrase || flags.passphraseStdin) {
				return fmt.Errorf("--comment, --prompt-passphrase, and --passphrase-stdin are only supported for %q entries", secret.KindSSHKey)
			}

			var (
				genPolicy   *secret.PasswordPolicy
				parsedExpAt *time.Time
			)
			switch kind {
			case secret.KindLogin:
				if f.Changed("from-file") {
					return fmt.Errorf("--from-file is not supported for %q entries", kind)
				}
				if flags.generate {
					p, err := buildPasswordPolicy(f, flags.policyFlags)
					if err != nil {
						return err
					}
					genPolicy = &p
				} else if anyPolicyFlagChanged(f) {
					return errors.New("password generation policy flags require --generate")
				}
			case secret.KindSecureNote:
				if f.Changed("username") || f.Changed("url") {
					return entry.ErrSecureNoteDisallowsCredentialMetadata
				}
				if f.Changed("notes") {
					return fmt.Errorf("--notes is not supported for %q entries", kind)
				}
				if flags.generate || anyPolicyFlagChanged(f) {
					return fmt.Errorf("--generate is not supported for %q entries", kind)
				}
			case secret.KindAPIToken:
				if f.Changed("from-file") {
					return fmt.Errorf("--from-file is not supported for %q entries", kind)
				}
				if flags.generate || anyPolicyFlagChanged(f) {
					return fmt.Errorf("--generate is not supported for %q entries", kind)
				}
				if f.Changed("expires-at") {
					exp, err := parseExpiresAt(flags.expiresAt, deps.Clock.Now())
					if err != nil {
						return err
					}
					parsedExpAt = &exp
				}
			case secret.KindSSHKey:
				if anyPolicyFlagChanged(f) {
					return fmt.Errorf("password policy flags are not supported for %q entries; use --prompt-passphrase or --passphrase-stdin for an SSH key passphrase", kind)
				}
				if f.Changed("comment") && !flags.generate {
					return errors.New("--comment requires --generate")
				}
			}

			stdinBuf := bufio.NewReader(deps.In)
			secretUsesStdin := flags.secretStdin || (!flags.generate && flags.fromFile == "" && flags.passwordStdin)
			masterFromStdin := flags.masterPasswordStdin || ((flags.generate || flags.fromFile != "") && flags.passwordStdin)

			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, masterFromStdin)
			if err != nil {
				return err
			}
			defer func() {
				_ = sess.Close()
			}()

			in := app.AddEntryInput{
				Kind:       kind,
				Title:      title,
				Username:   flags.username,
				PrimaryURL: flags.primaryURL,
				Tags:       flags.tags,
			}

			// importedPEM and importedPass are kept for the encrypted-key passphrase retry below.
			var importedPEM, importedPass *secret.Bytes
			switch kind {
			case secret.KindLogin:
				var pwSource app.LoginPasswordSource
				if flags.generate {
					pwSource = app.GeneratedPassword{Policy: *genPolicy}
				} else {
					var loginPw *secret.Bytes
					if secretUsesStdin {
						loginPw, err = readSecretLineBuffered(stdinBuf)
						if err != nil {
							return err
						}
					} else {
						if deps.Prompter == nil {
							return errors.New("interactive secret prompter is not configured; use --password-stdin, --secret-stdin, or --generate")
						}
						loginPw, err = deps.Prompter.PromptSecret("Enter Login Password: ")
						if err != nil {
							return err
						}
					}
					defer loginPw.Zero()
					pwSource = app.ExplicitPassword{Value: loginPw}
				}
				in.Login = &app.AddLoginInput{
					Notes:    flags.notes,
					Password: pwSource,
				}
			case secret.KindSecureNote:
				var noteContent *secret.Bytes
				switch {
				case flags.fromFile != "":
					noteContent, err = readSecretFile(flags.fromFile)
				case secretUsesStdin:
					noteContent, err = readSecretUntilEOFBuffered(stdinBuf)
				default:
					noteContent, err = promptMultiLineSecret(deps.Prompter, multiLineNotePrompt)
				}
				if err != nil {
					return err
				}
				defer noteContent.Zero()
				in.SecureNote = &app.AddSecureNoteInput{
					Content: noteContent,
				}
			case secret.KindAPIToken:
				var tokBytes *secret.Bytes
				if secretUsesStdin {
					tokBytes, err = readSecretLineBuffered(stdinBuf)
				} else {
					if deps.Prompter == nil {
						return errors.New("interactive secret prompter is not configured; use --secret-stdin or --password-stdin")
					}
					tokBytes, err = deps.Prompter.PromptSecret("Enter API Token: ")
				}
				if err != nil {
					return err
				}
				defer tokBytes.Zero()
				in.APIToken = &app.AddAPITokenInput{
					Token:     tokBytes,
					Scopes:    flags.scopes,
					ExpiresAt: parsedExpAt,
					Notes:     flags.notes,
				}
			case secret.KindSSHKey:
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
					in.SSHKey = &app.AddSSHKeyInput{
						Source: app.GenerateSSHKey{Comment: flags.comment, Passphrase: sshPass},
						Notes:  flags.notes,
					}
				} else {
					var pemBytes *secret.Bytes
					switch {
					case flags.fromFile != "":
						pemBytes, err = readSecretFile(flags.fromFile)
					case secretUsesStdin:
						pemBytes, err = readSecretUntilEOFBuffered(stdinBuf)
					default:
						pemBytes, err = promptMultiLineSecret(deps.Prompter, multiLineSSHKeyPrompt)
					}
					if err != nil {
						return err
					}
					defer pemBytes.Zero()

					importedPEM, importedPass = pemBytes, sshPass
					in.SSHKey = &app.AddSSHKeyInput{
						Source: app.ImportSSHKey{PrivateKey: pemBytes, Passphrase: sshPass},
						Notes:  flags.notes,
					}
				}
			}

			// AddEntry wipes its inputs, so keep a copy of an imported key that may turn out to need a passphrase.
			var retryPEM *secret.Bytes
			if importedPEM != nil && importedPass == nil && !flags.passphraseStdin && !flags.promptPassphrase && deps.Prompter != nil {
				retryPEM = secret.TakeBytes(importedPEM.CloneBytes())
				defer retryPEM.Zero()
			}

			out, err := deps.Actions.AddEntry.Execute(cmd.Context(), sess, in)
			if err != nil && retryPEM != nil && errors.Is(err, secret.ErrSSHPassphraseRequired) {
				promptedPass, pErr := deps.Prompter.PromptSecret("Enter SSH Key Passphrase: ")
				if pErr != nil {
					return pErr
				}
				defer promptedPass.Zero()
				in.SSHKey = &app.AddSSHKeyInput{
					Source: app.ImportSSHKey{PrivateKey: retryPEM, Passphrase: promptedPass},
					Notes:  flags.notes,
				}
				out, err = deps.Actions.AddEntry.Execute(cmd.Context(), sess, in)
			}
			if err != nil {
				return err
			}

			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toEntryMetadataJSON(out.Metadata))
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Added %s Entry %q (ID: %s)\n",
				kindDisplayName(out.Metadata.Kind),
				out.Metadata.Title,
				out.Metadata.ShortID(),
			)
			return err
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.kind, "kind", string(secret.KindLogin), "Entry Secret Kind (login, secure-note, api-token, ssh-key)")
	f.StringVar(&flags.title, "title", "", "Entry Title (alternative to positional argument)")
	f.StringVarP(&flags.username, "username", "u", "", "Username or account identifier")
	f.StringVar(&flags.primaryURL, "url", "", "Primary service URL")
	f.StringSliceVarP(&flags.tags, "tag", "t", nil, "Tag to attach to the Entry (repeatable)")
	f.StringSliceVar(&flags.scopes, "scope", nil, "API Token permission scope (repeatable, case-preserving)")
	f.StringVar(&flags.expiresAt, "expires-at", "", "API Token expiration (RFC3339, YYYY-MM-DD, or positive duration like 24h / 30d)")
	f.StringVar(&flags.comment, "comment", "", "Optional OpenSSH key comment when generating an SSH Key (--generate)")
	f.StringVar(&flags.notes, "notes", "", "Encrypted notes stored inside the Entry Secret")
	f.StringVar(&flags.fromFile, "from-file", "", "Read multi-line Secret content from a local file")
	f.BoolVarP(&flags.generate, "generate", "g", false, "Generate the Entry Secret inline")
	f.BoolVar(&flags.promptPassphrase, "prompt-passphrase", false, "Prompt interactively for an SSH Key passphrase")
	f.BoolVar(&flags.passphraseStdin, "passphrase-stdin", false, "Read SSH Key passphrase from standard input")
	f.BoolVar(&flags.secretStdin, "secret-stdin", false, "Read Entry Secret from standard input")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.asJSON, "json", false, "Emit added Entry Metadata as structured JSON")
	bindPolicyFlags(f, &flags.policyFlags)

	return cmd
}
