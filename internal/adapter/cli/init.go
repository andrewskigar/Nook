package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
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
		Long: "Create a new owner-only encrypted Vault file initialized with a random 256-bit Vault Key wrapped in a\n" +
			"Master Password Key Slot (Argon2id + XChaCha20-Poly1305) and an optional Passkey Key Slot (--with-passkey).\n" +
			"Refuses to overwrite an existing Vault file.",
		Example: `  # Initialize at the default OS Vault path with interactive Master Password prompts
  nook init

  # Initialize a Vault at a custom path and immediately enroll a Passkey Key Slot
  nook --vault ./work.nook init --label "Work Password" --with-passkey --passkey-label "YubiKey 5C"

  # Non-interactive initialization reading the Master Password from stdin
  printf '%s\n' "$MASTER_PW" | nook --vault ./ci.nook init --password-stdin --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.App == nil {
				return errors.New("nook application is not configured")
			}
			if cmd.Flags().Changed("passkey-label") && !flags.withPasskey {
				return errors.New("flag --passkey-label requires --with-passkey")
			}

			vaultPath, err := resolveVaultPath(deps, rootOpts.vaultPath)
			if err != nil {
				return err
			}

			masterPw, err := acquireNewMasterPassword(cmd.Context(), deps, cmd.InOrStdin(), flags.passwordStdin)
			if err != nil {
				return err
			}
			defer masterPw.Zero()
			shortMasterPw := vault.IsShortMasterPassword(masterPw)

			out, err := deps.App.InitVault(cmd.Context(), app.InitVaultInput{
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
				warnShortMasterPassword(cmd.ErrOrStderr())
			}

			var pkIDStr string
			if out.PasskeySlotID != nil {
				pkIDStr = out.PasskeySlotID.String()
			}

			if flags.asJSON {
				return writeJSON(cmd.OutOrStdout(), initJSONOutput{
					VaultID:       out.VaultID.String(),
					KeySlotID:     out.KeySlotID.String(),
					PasskeySlotID: pkIDStr,
					Path:          out.Path,
					CreatedAt:     out.CreatedAt,
				})
			}

			if out.PasskeySlotID != nil {
				_, err = fmt.Fprintf(
					cmd.OutOrStdout(),
					"Initialized Nook Vault at %s (Vault ID: %s, Passkey Slot: %s)\n",
					out.Path,
					out.VaultID.String(),
					out.PasskeySlotID.Short(),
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
	f.StringVar(&flags.passkeyLabel, "passkey-label", vault.DefaultPasskeySlotLabel, "Label for the initial Passkey Key Slot (requires --with-passkey)")
	f.BoolVar(&flags.asJSON, "json", false, "Emit initialization metadata as structured JSON")

	return cmd
}

func acquireNewMasterPassword(ctx context.Context, deps Dependencies, stdin io.Reader, fromStdin bool) (*secret.Bytes, error) {
	if fromStdin {
		pw, err := readSecretLine(stdin)
		if err != nil {
			return nil, err
		}
		if err := vault.ValidateMasterPassword(pw); err != nil {
			pw.Zero()
			return nil, err
		}
		return pw, nil
	}
	return promptConfirmedMasterPassword(ctx, deps.Prompter, "Enter Master Password: ", "Confirm Master Password: ")
}
