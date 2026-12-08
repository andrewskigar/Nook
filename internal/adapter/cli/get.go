package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"nook/internal/app"
	"nook/internal/domain/entry"
	"nook/internal/domain/secret"
)

const maskedPasswordPlaceholder = "••••••••"

type getFlags struct {
	reveal              bool
	history             bool
	clip                bool
	field               string
	asJSON              bool
	noNewline           bool
	passwordStdin       bool
	masterPasswordStdin bool
}

type passwordHistoryItemJSON struct {
	Password  string    `json:"password"`
	RotatedAt time.Time `json:"rotated_at"`
}

type getEntryJSON struct {
	entryMetadataJSON
	Password string                     `json:"password,omitempty"`
	Notes    string                     `json:"notes,omitempty"`
	History  *[]passwordHistoryItemJSON `json:"history,omitempty"`
}

func newGetCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags getFlags

	cmd := &cobra.Command{
		Use:   "get <selector>",
		Short: "Retrieve an Entry by UUIDv7, unique ID prefix, or Title",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.GetEntry == nil {
				return errors.New("get entry action is not configured")
			}
			if err := validateGetModeFlags(flags); err != nil {
				return err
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

			out, err := deps.Actions.GetEntry.Execute(cmd.Context(), sess, app.GetEntryInput{
				Selector: args[0],
			})
			if err != nil {
				return err
			}
			defer out.Entry.Zero()

			login, ok := out.Entry.Secret.(*secret.Login)
			if !ok {
				return fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, out.Entry.Secret.Kind())
			}

			if flags.clip {
				if deps.Clipboard == nil {
					return errors.New("clipboard is not available")
				}
				if err := deps.Clipboard.WriteAll(login.Password.UnsafeString()); err != nil {
					return fmt.Errorf("copy password to clipboard: %w", err)
				}
				_, err := fmt.Fprintf(cmd.ErrOrStderr(), "Copied password for %q to clipboard.\n", out.Entry.Metadata.Title)
				return err
			}

			if flags.field != "" {
				return writeSingleEntryField(cmd.OutOrStdout(), out.Entry.Metadata, login, flags.field, flags.noNewline)
			}

			if flags.asJSON {
				payload := getEntryJSON{
					entryMetadataJSON: toEntryMetadataJSON(out.Entry.Metadata),
					Password:          login.Password.UnsafeString(),
					Notes:             login.Notes,
				}
				if flags.history {
					hist := make([]passwordHistoryItemJSON, 0, len(login.History))
					for _, h := range login.History {
						hist = append(hist, passwordHistoryItemJSON{
							Password:  h.Password.UnsafeString(),
							RotatedAt: h.RotatedAt.UTC(),
						})
					}
					payload.History = &hist
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(payload)
			}

			return writeHumanEntrySummary(cmd.OutOrStdout(), out.Entry.Metadata, login, flags.reveal, flags.history)
		},
	}

	f := cmd.Flags()
	f.BoolVar(&flags.reveal, "reveal", false, "Reveal plaintext password(s) in terminal output")
	f.BoolVar(&flags.history, "history", false, "Include rotated Password History in output")
	f.BoolVarP(&flags.clip, "clip", "c", false, "Copy the Login password directly to the OS clipboard")
	f.StringVar(&flags.field, "field", "", "Print a single raw field value (id, title, kind, status, username, url, tags, password, notes)")
	f.BoolVar(&flags.asJSON, "json", false, "Emit the Entry Metadata and Secret as structured JSON")
	f.BoolVarP(&flags.noNewline, "no-newline", "n", false, "Omit trailing newline when using --field")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}

func validateGetModeFlags(flags getFlags) error {
	if flags.history && (flags.clip || flags.field != "") {
		return errors.New("flag --history cannot be combined with --clip or --field")
	}
	modes := 0
	if flags.reveal {
		modes++
	}
	if flags.clip {
		modes++
	}
	if flags.field != "" {
		modes++
	}
	if flags.asJSON {
		modes++
	}
	if modes > 1 {
		return errors.New("flags --reveal, --clip, --field, and --json are mutually exclusive")
	}
	return nil
}

func writeSingleEntryField(w io.Writer, meta entry.Metadata, login *secret.Login, field string, noNewline bool) error {
	var val string
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "id":
		val = meta.ID.String()
	case "short_id", "short-id":
		val = meta.ShortID()
	case "title":
		val = meta.Title
	case "kind":
		val = string(meta.Kind)
	case "status":
		val = string(meta.Status)
	case "username":
		val = meta.Username
	case "url", "primary_url", "primary-url":
		val = meta.PrimaryURL
	case "tags":
		val = strings.Join(meta.Tags, ",")
	case "password":
		val = login.Password.UnsafeString()
	case "notes":
		val = login.Notes
	default:
		return fmt.Errorf("unknown Entry field %q", field)
	}

	if noNewline {
		_, err := io.WriteString(w, val)
		return err
	}
	_, err := fmt.Fprintln(w, val)
	return err
}

func writeHumanEntrySummary(w io.Writer, meta entry.Metadata, login *secret.Login, reveal, showHistory bool) error {
	pwDisplay := maskedPasswordPlaceholder
	if reveal {
		pwDisplay = login.Password.UnsafeString()
	}

	var b strings.Builder
	fmt.Fprintf(&b, "ID:       %s\n", meta.ID.String())
	fmt.Fprintf(&b, "Title:    %s\n", meta.Title)
	fmt.Fprintf(&b, "Kind:     %s\n", meta.Kind)
	fmt.Fprintf(&b, "Status:   %s\n", meta.Status)
	if meta.Username != "" {
		fmt.Fprintf(&b, "Username: %s\n", meta.Username)
	}
	if meta.PrimaryURL != "" {
		fmt.Fprintf(&b, "URL:      %s\n", meta.PrimaryURL)
	}
	if len(meta.Tags) > 0 {
		fmt.Fprintf(&b, "Tags:     %s\n", strings.Join(meta.Tags, ", "))
	}
	fmt.Fprintf(&b, "Password: %s\n", pwDisplay)
	if login.Notes != "" {
		fmt.Fprintf(&b, "Notes:    %s\n", login.Notes)
	}
	fmt.Fprintf(&b, "Updated:  %s\n", meta.UpdatedAt.UTC().Format(time.RFC3339))

	if showHistory {
		if len(login.History) == 0 {
			fmt.Fprintln(&b, "Password History: (none)")
		} else {
			fmt.Fprintln(&b, "Password History:")
			for i, h := range login.History {
				histPw := maskedPasswordPlaceholder
				if reveal {
					histPw = h.Password.UnsafeString()
				}
				fmt.Fprintf(&b, "  %d. %s  %s\n", i+1, h.RotatedAt.UTC().Format(time.RFC3339), histPw)
			}
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}
