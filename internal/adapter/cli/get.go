package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const maskedPasswordPlaceholder = "••••••••"

type getFlags struct {
	reveal              bool
	history             bool
	clip                bool
	clearAfter          time.Duration
	field               string
	asJSON              bool
	noNewline           bool
	passwordStdin       bool
	masterPasswordStdin bool
}

func newGetCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags getFlags

	cmd := &cobra.Command{
		Use:   "get <selector>",
		Short: "Retrieve an Entry by UUIDv7, unique ID prefix, or Title",
		Long: "Look up an Active or Archived Entry by full UUIDv7, unique ID prefix, or case-insensitive Title.\n" +
			"Sensitive Secret Fields are masked (••••••••) by default; pass --reveal to print plaintext.\n\n" +
			"With --clip, Nook copies the Entry's Primary Field: password (login), content (secure-note), token (api-token),\n" +
			"or public-key (ssh-key — never private-key unless requested explicitly via --field private-key).\n" +
			"Supported --field names include metadata fields (id, short-id, title, kind, status, username, url, tags)\n" +
			"and kind-specific Secret Fields (password, content, token, scopes, expires-at, private-key, public-key, fingerprint, passphrase, notes).",
		Example: `  # Inspect an Entry with sensitive fields masked
  nook get "GitHub"

  # Copy the Primary Field to the clipboard and clear it automatically after 30s
  nook get "GitHub" --clip --clear-after 30s

  # Reveal plaintext and show up to 5 prior rotated credentials
  nook get "GitHub" --reveal --history

  # Extract a single field for scripts (no trailing newline)
  nook get "Prod Bastion" --field public-key --no-newline

  # Copy an SSH Key's passphrase explicitly
  nook get "Prod Bastion" --field passphrase --clip --clear-after 15s`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateGetModeFlags(flags); err != nil {
				return err
			}
			if err := validateClearAfterFlag(cmd.Flags().Changed("clear-after"), flags.clip, flags.clearAfter); err != nil {
				return err
			}

			stdinBuf := bufio.NewReader(deps.In)
			masterFromStdin := flags.passwordStdin || flags.masterPasswordStdin

			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, masterFromStdin)
			if err != nil {
				return err
			}
			sessClosed := false
			closeSession := func() {
				if !sessClosed {
					sessClosed = true
					_ = sess.Close()
				}
			}
			defer closeSession()

			ent, err := sess.GetEntry(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			defer ent.Zero()

			fields := ent.Secret.Fields(deps.Clock.Now().UTC())
			if flags.history && !fields.KeepsHistory {
				return fmt.Errorf("%w: rotation history is not supported for %q entries", entry.ErrKindMismatch, ent.Metadata.Kind)
			}

			if flags.clip {
				if deps.Clipboard == nil {
					return errors.New("clipboard is not available")
				}
				var (
					label     string
					val       string
					sensitive bool
				)
				if strings.TrimSpace(flags.field) != "" {
					label = strings.ToLower(strings.TrimSpace(flags.field))
					f, ok := ent.Metadata.LookupField(fields, flags.field)
					if !ok {
						return fmt.Errorf("unknown Entry field %q for kind %q", flags.field, ent.Metadata.Kind)
					}
					val = f.Reveal()
					sensitive = f.IsSensitive()
				} else {
					primary := fields.PrimaryField()
					label = strings.ReplaceAll(primary.Name, "_", "-")
					val = primary.Reveal()
					sensitive = primary.IsSensitive()
				}
				entryTitle := ent.Metadata.Title
				clearFn, err := deps.Clipboard.Write(val, sensitive)
				ent.Zero()
				closeSession()
				if err != nil {
					return fmt.Errorf("copy %s to clipboard: %w", label, err)
				}
				if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "Copied %s for %q to clipboard.\n", label, entryTitle); err != nil {
					return err
				}
				if flags.clearAfter > 0 {
					return waitAndClearClipboard(cmd.Context(), cmd.ErrOrStderr(), deps.Sleep, flags.clearAfter, clearFn)
				}
				return nil
			}

			if flags.field != "" {
				return writeSingleEntryField(cmd.OutOrStdout(), ent.Metadata, fields, flags.field, flags.noNewline)
			}

			if flags.asJSON {
				return writeEntryJSON(cmd.OutOrStdout(), ent.Metadata, fields, flags.history)
			}

			return writeHumanEntrySummary(cmd.OutOrStdout(), ent.Metadata, fields, flags.reveal, flags.history)
		},
	}

	f := cmd.Flags()
	f.BoolVar(&flags.reveal, "reveal", false, "Reveal plaintext secret(s) in terminal output")
	f.BoolVar(&flags.history, "history", false, "Include Rotation History in output")
	f.BoolVarP(&flags.clip, "clip", "c", false, "Copy the Entry's default clipboard field (or --field) directly to the OS clipboard")
	f.DurationVar(&flags.clearAfter, "clear-after", 0, "Clear clipboard after duration if unchanged (requires --clip, e.g. 30s)")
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

// entryMetadataLabelWidth fits "Username:" plus one space; every kind's human summary shares at least this label column.
const entryMetadataLabelWidth = len("Username: ")

func writeSingleEntryField(w io.Writer, meta entry.Metadata, fields secret.SecretFields, field string, noNewline bool) error {
	f, ok := meta.LookupField(fields, field)
	if !ok {
		return fmt.Errorf("unknown Entry field %q for kind %q", field, meta.Kind)
	}
	val := f.Reveal()
	if noNewline {
		_, err := io.WriteString(w, val)
		return err
	}
	_, err := fmt.Fprintln(w, val)
	return err
}

// writeEntryJSON emits the Entry Metadata object extended with every non-empty Secret Field, keyed by its canonical name.
// An expiry timestamp is followed by its "expired" mark; Rotation History items key each previous value by the Primary Field's name.
func writeEntryJSON(w io.Writer, meta entry.Metadata, fields secret.SecretFields, showHistory bool) error {
	obj, err := json.Marshal(toEntryMetadataJSON(meta))
	if err != nil {
		return err
	}
	buf := bytes.NewBuffer(obj[:len(obj)-1]) // reopen the object
	defer func() { clear(buf.Bytes()) }()
	members := jsonMemberWriter{buf: buf}
	for _, f := range fields.Fields {
		if f.IsEmpty() {
			continue
		}
		switch f.Kind {
		case secret.FieldSensitive:
			members.add(f.Name, f.Reveal())
		case secret.FieldList:
			members.add(f.Name, f.List)
		case secret.FieldTime:
			members.add(f.Name, f.Time.UTC())
			members.add("expired", f.Expired)
		case secret.FieldText:
			members.add(f.Name, f.Text)
		default:
			members.add(f.Name, f.Text)
		}
	}
	if showHistory {
		buf.WriteString(`,"history":[`)
		for i, h := range fields.History {
			if i > 0 {
				buf.WriteByte(',')
			}
			item := jsonMemberWriter{buf: buf, first: true}
			buf.WriteByte('{')
			item.add(fields.Primary, h.Value.UnsafeString())
			item.add("rotated_at", h.RotatedAt.UTC())
			buf.WriteByte('}')
			if item.err != nil {
				return item.err
			}
		}
		buf.WriteByte(']')
	}
	if members.err != nil {
		return members.err
	}
	buf.WriteString("}\n")
	_, err = w.Write(buf.Bytes())
	return err
}

// jsonMemberWriter appends `"name":value` members to an open JSON object, encoding values as encoding/json does.
type jsonMemberWriter struct {
	buf   *bytes.Buffer
	first bool
	err   error
}

func (m *jsonMemberWriter) add(name string, value any) {
	if m.err != nil {
		return
	}
	key, err := json.Marshal(name)
	if err != nil {
		m.err = err
		return
	}
	val, err := json.Marshal(value)
	if err != nil {
		m.err = err
		return
	}
	if !m.first {
		m.buf.WriteByte(',')
	}
	m.first = false
	m.buf.Write(key)
	m.buf.WriteByte(':')
	m.buf.Write(val)
}

type summaryLine struct {
	label string
	value string
}

// writeHumanEntrySummary prints Entry Metadata then every non-empty Secret Field, masking sensitive ones unless reveal is set.
// A value spanning several lines starts on the line after its label.
func writeHumanEntrySummary(w io.Writer, meta entry.Metadata, fields secret.SecretFields, reveal, showHistory bool) error {
	lines := []summaryLine{
		{"ID", meta.ID.String()},
		{"Title", meta.Title},
		{"Kind", string(meta.Kind)},
		{"Status", string(meta.Status)},
	}
	if meta.Username != "" {
		lines = append(lines, summaryLine{"Username", meta.Username})
	}
	if meta.PrimaryURL != "" {
		lines = append(lines, summaryLine{"URL", meta.PrimaryURL})
	}
	if len(meta.Tags) > 0 {
		lines = append(lines, summaryLine{"Tags", strings.Join(meta.Tags, ", ")})
	}
	for _, f := range fields.Fields {
		if f.IsEmpty() {
			continue
		}
		lines = append(lines, summaryLine{f.Label, humanFieldValue(f, reveal)})
	}
	lines = append(lines, summaryLine{"Updated", meta.UpdatedAt.UTC().Format(time.RFC3339)})

	width := entryMetadataLabelWidth
	for _, l := range lines {
		width = max(width, len(l.label)+len(": "))
	}

	var b strings.Builder
	for _, l := range lines {
		if strings.ContainsRune(l.value, '\n') {
			fmt.Fprintf(&b, "%s:\n%s\n", l.label, l.value)
			continue
		}
		fmt.Fprintf(&b, "%-*s%s\n", width, l.label+":", l.value)
	}
	if showHistory {
		writeHumanRotationHistory(&b, fields.History, reveal)
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func humanFieldValue(f secret.Field, reveal bool) string {
	switch f.Kind {
	case secret.FieldSensitive:
		if !reveal {
			return maskedPasswordPlaceholder
		}
		return f.Reveal()
	case secret.FieldList:
		return strings.Join(f.List, ", ")
	case secret.FieldTime:
		if f.Expired {
			return f.Reveal() + " [EXPIRED]"
		}
		return f.Reveal()
	case secret.FieldText:
		return f.Text
	default:
		return f.Text
	}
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
