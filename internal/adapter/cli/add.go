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

type addFlags struct {
	secretFlags
	kind       string
	title      string
	username   string
	primaryURL string
	tags       []string
	asJSON     bool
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

			now := deps.Clock.Now()
			plan, err := prepareSecretInput(f, flags.secretFlags, now, false)
			if err != nil {
				return err
			}
			if err := plan.validateForKind(kind, now); err != nil {
				return err
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, plan.masterFromStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			secretIn, cleanup, err := plan.acquireAddSecret(kind, stdinBuf, deps.Prompter)
			if err != nil {
				return err
			}
			defer cleanup()

			out, err := sess.AddEntry(cmd.Context(), app.AddEntryInput{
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
	f.BoolVar(&flags.asJSON, "json", false, "Emit added Entry Metadata as structured JSON")
	bindSecretFlags(f, &flags.secretFlags, false)

	return cmd
}
