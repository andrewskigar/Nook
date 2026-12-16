package cli

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

type initFlags struct {
	passwordStdin bool
	slotLabel     string
	withPasskey   bool
	passkeyLabel  string
	asJSON        bool
}

type initJSONOutput struct {
	VaultID       string    `json:"vault_id"`
	KeySlotID     string    `json:"key_slot_id"`
	PasskeySlotID string    `json:"passkey_slot_id,omitempty"`
	Path          string    `json:"path"`
	CreatedAt     time.Time `json:"created_at"`
}

func newInitCommand(deps Dependencies, rootOpts *rootOptions) *cobra.Command {
	var flags initFlags

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize a new encrypted Nook Vault protected by a Master Password (and optional Passkey)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.Actions.InitVault == nil {
				return errors.New("init vault action is not configured")
			}

			vaultPath, err := resolveVaultPath(rootOpts.vaultPath, deps.Getenv)
			if err != nil {
				return err
			}

			masterPw, err := acquireNewMasterPassword(deps, flags.passwordStdin)
			if err != nil {
				return err
			}
			defer masterPw.Zero()
			shortMasterPw := vault.IsShortMasterPassword(masterPw)

			out, err := deps.Actions.InitVault.Execute(cmd.Context(), app.InitVaultInput{
				Path:           vaultPath,
				MasterPassword: masterPw,
				SlotLabel:      flags.slotLabel,
				EnrollPasskey:  flags.withPasskey,
				PasskeyLabel:   flags.passkeyLabel,
			})
			if err != nil {
				return err
			}
			if shortMasterPw {
				_, _ = fmt.Fprintf(
					cmd.ErrOrStderr(),
					"Warning: Master Password is shorter than %d characters; consider using a longer password or passphrase.\n",
					vault.RecommendedMinMasterPasswordLength,
				)
			}

			var pkIDStr string
			if out.PasskeySlotID != nil {
				pkIDStr = out.PasskeySlotID.String()
			}

			if flags.asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(initJSONOutput{
					VaultID:       out.VaultID.String(),
					KeySlotID:     out.KeySlotID.String(),
					PasskeySlotID: pkIDStr,
					Path:          out.Path,
					CreatedAt:     out.CreatedAt,
				})
			}

			if pkIDStr != "" {
				_, err = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Initialized Nook Vault at %s (Vault ID: %s, Passkey Slot: %s)\n",
					out.Path,
					out.VaultID.String(),
					pkIDStr[:18],
				)
				return err
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Initialized Nook Vault at %s (Vault ID: %s)\n",
				out.Path,
				out.VaultID.String(),
			)
			return err
		},
	}

	f := cmd.Flags()
	f.BoolVar(&flags.passwordStdin, "password-stdin", false, "Read Master Password from standard input")
	f.StringVar(&flags.slotLabel, "label", vault.DefaultPasswordSlotLabel, "Label for the initial Master Password Key Slot")
	f.BoolVar(&flags.withPasskey, "with-passkey", false, "Enroll a Passkey Key Slot immediately after creating the Master Password Key Slot")
	f.StringVar(&flags.passkeyLabel, "passkey-label", vault.DefaultPasskeySlotLabel, "Label for the initial Passkey Key Slot when using --with-passkey")
	f.BoolVar(&flags.asJSON, "json", false, "Emit initialization metadata as structured JSON")

	return cmd
}

func acquireNewMasterPassword(deps Dependencies, fromStdin bool) (*secret.Bytes, error) {
	if fromStdin {
		pw, err := readSecretLine(deps.In)
		if err != nil {
			return nil, err
		}
		if err := vault.ValidateMasterPassword(pw); err != nil {
			pw.Zero()
			return nil, err
		}
		return pw, nil
	}

	if deps.Prompter == nil {
		return nil, errors.New("interactive secret prompter is not configured; use --password-stdin")
	}

	first, err := deps.Prompter.PromptSecret("Enter Master Password: ")
	if err != nil {
		return nil, err
	}
	if err := vault.ValidateMasterPassword(first); err != nil {
		first.Zero()
		return nil, err
	}

	confirm, err := deps.Prompter.PromptSecret("Confirm Master Password: ")
	if err != nil {
		first.Zero()
		return nil, err
	}
	defer confirm.Zero()

	b1 := first.CloneBytes()
	b2 := confirm.CloneBytes()
	match := subtle.ConstantTimeCompare(b1, b2) == 1
	clear(b1)
	clear(b2)

	if !match {
		first.Zero()
		return nil, vault.ErrPasswordMismatch
	}
	return first, nil
}
