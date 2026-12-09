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

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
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

type historyItemJSON struct {
	Password  string    `json:"password,omitempty"`
	Token     string    `json:"token,omitempty"`
	RotatedAt time.Time `json:"rotated_at"`
}

type getEntryJSON struct {
	entryMetadataJSON
	Password    string             `json:"password,omitempty"`
	Content     string             `json:"content,omitempty"`
	Token       string             `json:"token,omitempty"`
	Scopes      []string           `json:"scopes,omitempty"`
	ExpiresAt   *time.Time         `json:"expires_at,omitempty"`
	Expired     *bool              `json:"expired,omitempty"`
	PublicKey   string             `json:"public_key,omitempty"`
	Fingerprint string             `json:"fingerprint,omitempty"`
	PrivateKey  string             `json:"private_key,omitempty"`
	Passphrase  string             `json:"passphrase,omitempty"`
	Notes       string             `json:"notes,omitempty"`
	History     *[]historyItemJSON `json:"history,omitempty"`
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

			if flags.history && !supportsRotationHistory(out.Entry.Metadata.Kind) {
				return fmt.Errorf("%w: rotation history is not supported for %q entries", entry.ErrKindMismatch, out.Entry.Metadata.Kind)
			}

			if flags.clip {
				if deps.Clipboard == nil {
					return errors.New("clipboard is not available")
				}
				var (
					label string
					val   string
				)
				if strings.TrimSpace(flags.field) != "" {
					label = strings.ToLower(strings.TrimSpace(flags.field))
					val, err = resolveEntryField(out.Entry, flags.field)
				} else {
					label, val, err = defaultClipField(out.Entry)
				}
				if err != nil {
					return err
				}
				if err := deps.Clipboard.WriteAll(val); err != nil {
					return fmt.Errorf("copy %s to clipboard: %w", label, err)
				}
				_, err := fmt.Fprintf(cmd.ErrOrStderr(), "Copied %s for %q to clipboard.\n", label, out.Entry.Metadata.Title)
				return err
			}

			if flags.field != "" {
				return writeSingleEntryField(cmd.OutOrStdout(), out.Entry, flags.field, flags.noNewline)
			}

			now := deps.Clock.Now().UTC()
			if flags.asJSON {
				return writeEntryJSON(cmd.OutOrStdout(), out.Entry, now, flags.history)
			}

			return writeHumanEntrySummary(cmd.OutOrStdout(), out.Entry, now, flags.reveal, flags.history)
		},
	}

	f := cmd.Flags()
	f.BoolVar(&flags.reveal, "reveal", false, "Reveal plaintext secret(s) in terminal output")
	f.BoolVar(&flags.history, "history", false, "Include Rotation History in output")
	f.BoolVarP(&flags.clip, "clip", "c", false, "Copy the Entry's default clipboard field (or --field) directly to the OS clipboard")
	f.StringVar(&flags.field, "field", "", "Extract a single field value (combine with --clip to copy that field to the clipboard)")
	f.BoolVar(&flags.asJSON, "json", false, "Emit the Entry Metadata and Secret as structured JSON")
	f.BoolVarP(&flags.noNewline, "no-newline", "n", false, "Omit trailing newline when printing --field")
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
	if flags.clip || flags.field != "" {
		modes++
	}
	if flags.asJSON {
		modes++
	}
	if modes > 1 {
		return errors.New("flags --reveal, --clip/--field, and --json are mutually exclusive")
	}
	return nil
}

func supportsRotationHistory(kind secret.Kind) bool {
	return kind == secret.KindLogin || kind == secret.KindAPIToken
}

func defaultClipField(e *entry.Entry) (string, string, error) {
	switch sec := e.Secret.(type) {
	case *secret.Login:
		return "password", sec.Password.UnsafeString(), nil
	case *secret.SecureNote:
		return "content", sec.Content.UnsafeString(), nil
	case *secret.APIToken:
		return "token", sec.Token.UnsafeString(), nil
	case *secret.SSHKey:
		return "public-key", sec.PublicKey, nil
	default:
		return "", "", fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, e.Secret.Kind())
	}
}

func resolveEntryField(e *entry.Entry, field string) (string, error) {
	meta := e.Metadata
	normField := strings.ToLower(strings.TrimSpace(field))

	switch normField {
	case "id":
		return meta.ID.String(), nil
	case "short_id", "short-id":
		return meta.ShortID(), nil
	case "title":
		return meta.Title, nil
	case "kind":
		return string(meta.Kind), nil
	case "status":
		return string(meta.Status), nil
	case "username":
		return meta.Username, nil
	case "url", "primary_url", "primary-url":
		return meta.PrimaryURL, nil
	case "tags":
		return strings.Join(meta.Tags, ","), nil
	}

	switch sec := e.Secret.(type) {
	case *secret.Login:
		switch normField {
		case "password":
			return sec.Password.UnsafeString(), nil
		case "notes":
			return sec.Notes, nil
		}
	case *secret.SecureNote:
		if normField == "content" {
			return sec.Content.UnsafeString(), nil
		}
	case *secret.APIToken:
		switch normField {
		case "token":
			return sec.Token.UnsafeString(), nil
		case "scopes":
			return strings.Join(sec.Scopes, ","), nil
		case "expires-at", "expires_at":
			if sec.ExpiresAt == nil {
				return "", nil
			}
			return sec.ExpiresAt.UTC().Format(time.RFC3339), nil
		case "notes":
			return sec.Notes, nil
		}
	case *secret.SSHKey:
		switch normField {
		case "public-key", "public_key":
			return sec.PublicKey, nil
		case "fingerprint":
			return sec.Fingerprint, nil
		case "private-key", "private_key":
			return sec.PrivateKey.UnsafeString(), nil
		case "passphrase":
			return sec.Passphrase.UnsafeString(), nil
		case "notes":
			return sec.Notes, nil
		}
	default:
		return "", fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, e.Secret.Kind())
	}

	return "", fmt.Errorf("unknown Entry field %q for kind %q", field, meta.Kind)
}

func writeSingleEntryField(w io.Writer, e *entry.Entry, field string, noNewline bool) error {
	val, err := resolveEntryField(e, field)
	if err != nil {
		return err
	}
	if noNewline {
		_, err := io.WriteString(w, val)
		return err
	}
	_, err = fmt.Fprintln(w, val)
	return err
}

func writeEntryJSON(w io.Writer, e *entry.Entry, now time.Time, showHistory bool) error {
	switch sec := e.Secret.(type) {
	case *secret.Login:
		payload := getEntryJSON{
			entryMetadataJSON: toEntryMetadataJSON(e.Metadata),
			Password:          sec.Password.UnsafeString(),
			Notes:             sec.Notes,
		}
		if showHistory {
			hist := make([]historyItemJSON, 0, len(sec.History))
			for _, h := range sec.History {
				hist = append(hist, historyItemJSON{
					Password:  h.Value.UnsafeString(),
					RotatedAt: h.RotatedAt.UTC(),
				})
			}
			payload.History = &hist
		}
		return json.NewEncoder(w).Encode(payload)
	case *secret.SecureNote:
		return json.NewEncoder(w).Encode(getEntryJSON{
			entryMetadataJSON: toEntryMetadataJSON(e.Metadata),
			Content:           sec.Content.UnsafeString(),
		})
	case *secret.APIToken:
		payload := getEntryJSON{
			entryMetadataJSON: toEntryMetadataJSON(e.Metadata),
			Token:             sec.Token.UnsafeString(),
			Scopes:            sec.Scopes,
			Notes:             sec.Notes,
		}
		if sec.ExpiresAt != nil {
			expUTC := sec.ExpiresAt.UTC()
			expired := sec.IsExpired(now)
			payload.ExpiresAt = &expUTC
			payload.Expired = &expired
		}
		if showHistory {
			hist := make([]historyItemJSON, 0, len(sec.History))
			for _, h := range sec.History {
				hist = append(hist, historyItemJSON{
					Token:     h.Value.UnsafeString(),
					RotatedAt: h.RotatedAt.UTC(),
				})
			}
			payload.History = &hist
		}
		return json.NewEncoder(w).Encode(payload)
	case *secret.SSHKey:
		var passStr string
		if sec.Passphrase != nil {
			passStr = sec.Passphrase.UnsafeString()
		}
		return json.NewEncoder(w).Encode(getEntryJSON{
			entryMetadataJSON: toEntryMetadataJSON(e.Metadata),
			PublicKey:         sec.PublicKey,
			Fingerprint:       sec.Fingerprint,
			PrivateKey:        sec.PrivateKey.UnsafeString(),
			Passphrase:        passStr,
			Notes:             sec.Notes,
		})
	default:
		return fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, e.Secret.Kind())
	}
}

func writeHumanEntrySummary(w io.Writer, e *entry.Entry, now time.Time, reveal, showHistory bool) error {
	meta := e.Metadata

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

	switch sec := e.Secret.(type) {
	case *secret.Login:
		pwDisplay := maskedPasswordPlaceholder
		if reveal {
			pwDisplay = sec.Password.UnsafeString()
		}
		fmt.Fprintf(&b, "Password: %s\n", pwDisplay)
		if sec.Notes != "" {
			fmt.Fprintf(&b, "Notes:    %s\n", sec.Notes)
		}
		fmt.Fprintf(&b, "Updated:  %s\n", meta.UpdatedAt.UTC().Format(time.RFC3339))
		if showHistory {
			writeHumanRotationHistory(&b, sec.History, reveal)
		}

	case *secret.SecureNote:
		if !reveal {
			fmt.Fprintf(&b, "Content:  %s\n", maskedPasswordPlaceholder)
		} else {
			content := sec.Content.UnsafeString()
			if strings.ContainsRune(content, '\n') {
				fmt.Fprintf(&b, "Content:\n%s\n", content)
			} else {
				fmt.Fprintf(&b, "Content:  %s\n", content)
			}
		}
		fmt.Fprintf(&b, "Updated:  %s\n", meta.UpdatedAt.UTC().Format(time.RFC3339))

	case *secret.APIToken:
		tokDisplay := maskedPasswordPlaceholder
		if reveal {
			tokDisplay = sec.Token.UnsafeString()
		}
		fmt.Fprintf(&b, "Token:    %s\n", tokDisplay)
		if len(sec.Scopes) > 0 {
			fmt.Fprintf(&b, "Scopes:   %s\n", strings.Join(sec.Scopes, ", "))
		}
		if sec.ExpiresAt != nil {
			expStr := sec.ExpiresAt.UTC().Format(time.RFC3339)
			if sec.IsExpired(now) {
				fmt.Fprintf(&b, "Expires:  %s [EXPIRED]\n", expStr)
			} else {
				fmt.Fprintf(&b, "Expires:  %s\n", expStr)
			}
		}
		if sec.Notes != "" {
			fmt.Fprintf(&b, "Notes:    %s\n", sec.Notes)
		}
		fmt.Fprintf(&b, "Updated:  %s\n", meta.UpdatedAt.UTC().Format(time.RFC3339))
		if showHistory {
			writeHumanRotationHistory(&b, sec.History, reveal)
		}

	case *secret.SSHKey:
		fmt.Fprintf(&b, "Public Key:  %s\n", sec.PublicKey)
		fmt.Fprintf(&b, "Fingerprint: %s\n", sec.Fingerprint)
		if !reveal {
			fmt.Fprintf(&b, "Private Key: %s\n", maskedPasswordPlaceholder)
		} else {
			fmt.Fprintf(&b, "Private Key:\n%s\n", sec.PrivateKey.UnsafeString())
		}
		if sec.Passphrase != nil && sec.Passphrase.Len() > 0 {
			passDisplay := maskedPasswordPlaceholder
			if reveal {
				passDisplay = sec.Passphrase.UnsafeString()
			}
			fmt.Fprintf(&b, "Passphrase:  %s\n", passDisplay)
		}
		if sec.Notes != "" {
			fmt.Fprintf(&b, "Notes:       %s\n", sec.Notes)
		}
		fmt.Fprintf(&b, "Updated:     %s\n", meta.UpdatedAt.UTC().Format(time.RFC3339))

	default:
		return fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, e.Secret.Kind())
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func writeHumanRotationHistory(b *strings.Builder, history []secret.RotationHistoryEntry, reveal bool) {
	if len(history) == 0 {
		fmt.Fprintln(b, "Rotation History: (none)")
		return
	}
	fmt.Fprintln(b, "Rotation History:")
	for i, h := range history {
		histVal := maskedPasswordPlaceholder
		if reveal {
			histVal = h.Value.UnsafeString()
		}
		fmt.Fprintf(b, "  %d. %s  %s\n", i+1, h.RotatedAt.UTC().Format(time.RFC3339), histVal)
	}
}
