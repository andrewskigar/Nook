package cli

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

type keySlotSummaryJSON struct {
	ID        string         `json:"id"`
	ShortID   string         `json:"short_id"`
	VaultID   string         `json:"vault_id"`
	Kind      vault.SlotKind `json:"kind"`
	Label     string         `json:"label"`
	CreatedAt time.Time      `json:"created_at"`
}

func toKeySlotSummaryJSON(s vault.KeySlotSummary) keySlotSummaryJSON {
	return keySlotSummaryJSON{
		ID:        s.ID.String(),
		ShortID:   s.ShortID(),
		VaultID:   s.VaultID.String(),
		Kind:      s.Kind,
		Label:     s.Label,
		CreatedAt: s.CreatedAt,
	}
}

func newKeyCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	keyCmd := &cobra.Command{
		Use:   "key",
		Short: "Inspect and manage Vault Key Slots",
	}

	keyCmd.AddCommand(
		newKeyListCommand(deps, rootOpts),
		newKeyAddPasskeyCommand(deps, rootOpts),
		newKeyChangePasswordCommand(deps, rootOpts),
		newKeyRemoveCommand(deps, rootOpts),
	)
	return keyCmd
}

func newKeyListCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags transitionFlags

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all Key Slots enrolled on the Vault",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.Actions.ListKeySlots == nil {
				return errors.New("list key slots action is not configured")
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			out, err := deps.Actions.ListKeySlots.Execute(cmd.Context(), sess)
			if err != nil {
				return err
			}

			if flags.asJSON {
				rows := make([]keySlotSummaryJSON, 0, len(out.Slots))
				for _, s := range out.Slots {
					rows = append(rows, toKeySlotSummaryJSON(s))
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(rows)
			}

			return writeKeySlotsTable(cmd.OutOrStdout(), out.Slots)
		},
	}

	f := cmd.Flags()
	f.BoolVar(&flags.asJSON, "json", false, "Emit Key Slot summaries as a JSON array")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}

type addPasskeyFlags struct {
	label               string
	asJSON              bool
	passwordStdin       bool
	masterPasswordStdin bool
}

func newKeyAddPasskeyCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags addPasskeyFlags

	cmd := &cobra.Command{
		Use:   "add-passkey",
		Short: "Enroll a hardware or platform Passkey Key Slot (FIDO2 PRF / hmac-secret)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.Actions.AddPasskeySlot == nil {
				return errors.New("add passkey slot action is not configured")
			}

			vaultPath, err := resolveVaultPath(rootOpts.vaultPath, deps.Getenv)
			if err != nil {
				return err
			}

			masterFromStdin := flags.passwordStdin || flags.masterPasswordStdin
			usePasskey, passkeySelector, err := resolveUnlockPreference(rootOpts, deps.Getenv, masterFromStdin)
			if err != nil {
				return err
			}

			var masterPw *secret.Bytes
			if !usePasskey {
				if masterFromStdin {
					masterPw, err = readSecretLine(deps.In)
				} else {
					if deps.Prompter == nil {
						return errors.New("interactive secret prompter is not configured; use --password-stdin or --passkey")
					}
					masterPw, err = deps.Prompter.PromptSecret("Enter Master Password: ")
				}
				if err != nil {
					return err
				}
				defer masterPw.Zero()
			}

			out, err := deps.Actions.AddPasskeySlot.Execute(cmd.Context(), app.AddPasskeySlotInput{
				Path:                vaultPath,
				MasterPassword:      masterPw,
				UsePasskey:          usePasskey,
				PasskeySlotSelector: passkeySelector,
				Label:               flags.label,
			})
			if err != nil {
				return err
			}

			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toKeySlotSummaryJSON(out.KeySlot))
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Enrolled Passkey Key Slot %q (ID: %s)\n",
				out.KeySlot.Label,
				out.KeySlot.ShortID(),
			)
			return err
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.label, "label", vault.DefaultPasskeySlotLabel, "Human-readable label for the Passkey Key Slot")
	f.BoolVar(&flags.asJSON, "json", false, "Emit enrolled Key Slot summary as structured JSON")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}

type changePasswordFlags struct {
	label         string
	passwordStdin bool
	asJSON        bool
}

func newKeyChangePasswordCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags changePasswordFlags

	cmd := &cobra.Command{
		Use:   "change-password",
		Short: "Rotate the Vault's Master Password without re-encrypting Entries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.Actions.ChangeMasterPassword == nil {
				return errors.New("change master password action is not configured")
			}

			vaultPath, err := resolveVaultPath(rootOpts.vaultPath, deps.Getenv)
			if err != nil {
				return err
			}

			usePasskey, passkeySelector, err := resolveUnlockPreference(rootOpts, deps.Getenv, false)
			if err != nil {
				return err
			}

			var (
				currentPw *secret.Bytes
				newPw     *secret.Bytes
			)
			if usePasskey {
				newPw, err = acquireNewMasterPassword(deps, flags.passwordStdin)
				if err != nil {
					return err
				}
			} else {
				currentPw, newPw, err = acquireRotatedMasterPasswords(deps, flags.passwordStdin)
				if err != nil {
					return err
				}
				defer currentPw.Zero()
			}
			defer newPw.Zero()

			out, err := deps.Actions.ChangeMasterPassword.Execute(cmd.Context(), app.ChangeMasterPasswordInput{
				Path:                  vaultPath,
				CurrentMasterPassword: currentPw,
				UsePasskey:            usePasskey,
				PasskeySlotSelector:   passkeySelector,
				NewMasterPassword:     newPw,
				Label:                 flags.label,
			})
			if err != nil {
				return err
			}

			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toKeySlotSummaryJSON(out.KeySlot))
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Rotated Master Password Key Slot %q (ID: %s)\n",
				out.KeySlot.Label,
				out.KeySlot.ShortID(),
			)
			return err
		},
	}

	f := cmd.Flags()
	f.StringVar(&flags.label, "label", "", "Optional new label for the rotated Master Password Key Slot")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password(s) from standard input")
	f.BoolVar(&flags.asJSON, "json", false, "Emit rotated Key Slot summary as structured JSON")

	return cmd
}

type keyRemoveFlags struct {
	force               bool
	asJSON              bool
	passwordStdin       bool
	masterPasswordStdin bool
}

func newKeyRemoveCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags keyRemoveFlags

	cmd := &cobra.Command{
		Use:   "remove <selector>",
		Short: "Revoke a Key Slot by UUIDv7, unique ID prefix, or label",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if deps.Actions.RemoveKeySlot == nil {
				return errors.New("remove key slot action is not configured")
			}

			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			var confirmFn func(target vault.KeySlotSummary) (bool, error)
			if !flags.force {
				confirmFn = func(target vault.KeySlotSummary) (bool, error) {
					prompt := fmt.Sprintf(
						"Revoke Key Slot %q (%s, kind: %s)? [y/N]: ",
						target.Label,
						target.ShortID(),
						target.Kind,
					)
					return promptYesNo(cmd.ErrOrStderr(), stdinBuf, prompt)
				}
			}

			out, err := deps.Actions.RemoveKeySlot.Execute(cmd.Context(), sess, app.RemoveKeySlotInput{
				Selector: args[0],
				Confirm:  confirmFn,
			})
			if err != nil {
				return err
			}

			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(toKeySlotSummaryJSON(out.Removed))
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Revoked Key Slot %q (ID: %s)\n",
				out.Removed.Label,
				out.Removed.ShortID(),
			)
			return err
		},
	}

	f := cmd.Flags()
	f.BoolVarP(&flags.force, "force", "f", false, "Skip interactive confirmation prompt")
	f.BoolVar(&flags.asJSON, "json", false, "Emit revoked Key Slot summary as structured JSON")
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.BoolVar(&flags.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input")

	return cmd
}

func acquireRotatedMasterPasswords(deps Dependencies, fromStdin bool) (*secret.Bytes, *secret.Bytes, error) {
	if fromStdin {
		br := bufio.NewReader(deps.In)
		cur, err := readSecretLineBuffered(br)
		if err != nil {
			return nil, nil, err
		}
		if err := vault.ValidateMasterPassword(cur); err != nil {
			cur.Zero()
			return nil, nil, err
		}
		next, err := readSecretLineBuffered(br)
		if err != nil {
			cur.Zero()
			return nil, nil, err
		}
		if err := vault.ValidateMasterPassword(next); err != nil {
			cur.Zero()
			next.Zero()
			return nil, nil, err
		}
		return cur, next, nil
	}

	if deps.Prompter == nil {
		return nil, nil, errors.New("interactive secret prompter is not configured; use --password-stdin")
	}

	cur, err := deps.Prompter.PromptSecret("Enter Current Master Password: ")
	if err != nil {
		return nil, nil, err
	}
	if err := vault.ValidateMasterPassword(cur); err != nil {
		cur.Zero()
		return nil, nil, err
	}

	next, err := deps.Prompter.PromptSecret("Enter New Master Password: ")
	if err != nil {
		cur.Zero()
		return nil, nil, err
	}
	if err := vault.ValidateMasterPassword(next); err != nil {
		cur.Zero()
		next.Zero()
		return nil, nil, err
	}

	confirm, err := deps.Prompter.PromptSecret("Confirm New Master Password: ")
	if err != nil {
		cur.Zero()
		next.Zero()
		return nil, nil, err
	}
	defer confirm.Zero()

	b1 := next.CloneBytes()
	b2 := confirm.CloneBytes()
	match := subtle.ConstantTimeCompare(b1, b2) == 1
	clear(b1)
	clear(b2)

	if !match {
		cur.Zero()
		next.Zero()
		return nil, nil, vault.ErrPasswordMismatch
	}

	return cur, next, nil
}

func writeKeySlotsTable(w io.Writer, slots []vault.KeySlotSummary) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tKIND\tLABEL\tCREATED"); err != nil {
		return err
	}
	for _, s := range slots {
		_, err := fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%s\n",
			s.ShortID(),
			s.Kind,
			s.Label,
			s.CreatedAt.UTC().Format(time.RFC3339),
		)
		if err != nil {
			return err
		}
	}
	return tw.Flush()
}
