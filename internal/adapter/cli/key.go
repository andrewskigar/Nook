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
		Long: "Manage the Key Slots that wrap your Vault's 256-bit Vault Key: list enrolled Master Password and\n" +
			"Passkey slots, enroll new FIDO2 Passkeys, rotate your Master Password in O(1) without re-encrypting\n" +
			"Entries, or revoke unused Key Slots.",
		Example: `  # List enrolled Key Slots
  nook key list

  # Enroll a hardware/platform Passkey and later rotate the Master Password
  nook key add-passkey --label "YubiKey 5C"
  nook key change-password`,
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
		Long: "Display public summaries (ID, kind, label, created timestamp) for every Key Slot enrolled on the Vault.\n" +
			"Never prints KDF salts, credential secrets, or wrapped Vault Keys.",
		Example: `  # List Key Slots as a table
  nook key list

  # List Key Slots as JSON using a Passkey to unlock
  nook --passkey key list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			stdinBuf := bufio.NewReader(deps.In)
			sess, err := unlockVaultSession(cmd.Context(), deps, rootOpts, stdinBuf, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}
			defer func() { _ = sess.Close() }()

			slots, err := sess.ListKeySlots(cmd.Context())
			if err != nil {
				return err
			}

			if flags.asJSON {
				rows := make([]keySlotSummaryJSON, 0, len(slots))
				for _, s := range slots {
					rows = append(rows, toKeySlotSummaryJSON(s))
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(rows)
			}

			return writeKeySlotsTable(cmd.OutOrStdout(), slots)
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
		Long: "Authenticate with an existing Master Password or Passkey, register a FIDO2 authenticator supporting\n" +
			"the PRF / hmac-secret extension, and store a new Passkey Key Slot wrapping the Vault Key.",
		Example: `  # Enroll a platform Passkey (e.g. Windows Hello)
  nook key add-passkey --label "Windows Hello"

  # Enroll a backup hardware key while authenticating with an existing Passkey
  nook --passkey key add-passkey --label "YubiKey 5C"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.App == nil {
				return errors.New("nook application is not configured")
			}

			vaultPath, err := resolveVaultPath(rootOpts.vaultPath, deps.Getenv)
			if err != nil {
				return err
			}

			cred, err := resolveUnlockCredential(deps, rootOpts, deps.In, flags.passwordStdin || flags.masterPasswordStdin)
			if err != nil {
				return err
			}

			out, err := deps.App.AddPasskeySlot(cmd.Context(), app.AddPasskeySlotInput{
				Path:       vaultPath,
				Credential: cred,
				Label:      flags.label,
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
		Long: "Re-wrap the Vault's existing 256-bit Vault Key under a new Master Password and fresh Argon2id salt in O(1).\n" +
			"Existing Entries are untouched and enrolled Passkey Key Slots remain valid.\n\n" +
			"With --password-stdin: pass line 1 = current Master Password and line 2 = new Master Password\n" +
			"(or, when authenticating with --passkey, line 1 = new Master Password only).",
		Example: `  # Rotate Master Password interactively (prompts for current, new, and confirmation)
  nook key change-password

  # Rotate Master Password while authenticating with an enrolled Passkey
  nook --passkey key change-password --label "Laptop Password"

  # Non-interactive rotation reading current and new passwords from stdin
  printf '%s\n%s\n' "$OLD_PW" "$NEW_PW" | nook key change-password --password-stdin`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.App == nil {
				return errors.New("nook application is not configured")
			}

			vaultPath, err := resolveVaultPath(rootOpts.vaultPath, deps.Getenv)
			if err != nil {
				return err
			}

			// Here --password-stdin also carries the new Master Password, so unlike other commands it may be combined with --passkey.
			usePasskey, passkeySelector, err := resolveUnlockPreference(rootOpts, deps.Getenv, false)
			if err != nil {
				return err
			}

			var (
				cred  app.UnlockCredential
				newPw *secret.Bytes
			)
			if usePasskey {
				cred = app.PasskeyCredential{Selector: passkeySelector}
				newPw, err = acquireNewMasterPassword(deps, flags.passwordStdin)
			} else {
				var currentPw *secret.Bytes
				currentPw, newPw, err = acquireRotatedMasterPasswords(deps, flags.passwordStdin)
				cred = app.MasterPasswordCredential{Password: currentPw}
			}
			if err != nil {
				return err
			}

			shortNewPw := vault.IsShortMasterPassword(newPw)

			out, err := deps.App.ChangeMasterPassword(cmd.Context(), app.ChangeMasterPasswordInput{
				Path:              vaultPath,
				Credential:        cred,
				NewMasterPassword: newPw,
				Label:             flags.label,
			})
			if err != nil {
				return err
			}
			if shortNewPw {
				_, _ = fmt.Fprintf(
					cmd.ErrOrStderr(),
					"Warning: Master Password is shorter than %d characters; consider using a longer password or passphrase.\n",
					vault.RecommendedMinMasterPasswordLength,
				)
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
		Long: "Permanently revoke an enrolled Key Slot identified by UUIDv7, unique ID prefix, or label.\n" +
			"Nook enforces a lockout guard and always refuses to remove the Vault's final remaining Key Slot.",
		Example: `  # Revoke a Passkey Key Slot by label (prompts for confirmation)
  nook key remove "Old YubiKey"

  # Revoke a Key Slot by Short ID without prompting
  nook key remove 0193a6e2-5c00 --force`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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

			out, err := sess.RemoveKeySlot(cmd.Context(), app.RemoveKeySlotInput{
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
