package cli

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

type policyFlags struct {
	length           int
	noUpper          bool
	noLower          bool
	noDigits         bool
	noSymbols        bool
	excludeAmbiguous bool

	passphrase bool
	words      int
	separator  string
}

type generateFlags struct {
	policyFlags
	clip      bool
	asJSON    bool
	noNewline bool
}

type generateJSONOutput struct {
	Kind   secret.PolicyKind `json:"kind"`
	Secret string            `json:"secret"`
}

func bindPolicyFlags(f *pflag.FlagSet, pf *policyFlags) {
	f.IntVarP(&pf.length, "length", "l", secret.DefaultCharacterLength, "Character password length (8-512)")
	f.BoolVar(&pf.noUpper, "no-upper", false, "Exclude uppercase letters")
	f.BoolVar(&pf.noLower, "no-lower", false, "Exclude lowercase letters")
	f.BoolVar(&pf.noDigits, "no-digits", false, "Exclude digits")
	f.BoolVar(&pf.noSymbols, "no-symbols", false, "Exclude symbols")
	f.BoolVar(&pf.excludeAmbiguous, "exclude-ambiguous", false, "Exclude visually ambiguous characters (0Oo1lI|)")

	f.BoolVarP(&pf.passphrase, "passphrase", "p", false, "Generate a multi-word Passphrase instead of a character password")
	f.IntVarP(&pf.words, "words", "w", secret.DefaultPassphraseWords, "Number of words in generated Passphrase (3-32)")
	f.StringVarP(&pf.separator, "separator", "s", secret.DefaultPassphraseSeparator, "Separator between Passphrase words")
}

func anyPolicyFlagChanged(f *pflag.FlagSet) bool {
	for _, name := range []string{
		"length", "no-upper", "no-lower", "no-digits", "no-symbols", "exclude-ambiguous",
		"passphrase", "words", "separator",
	} {
		if f.Changed(name) {
			return true
		}
	}
	return false
}

func buildPasswordPolicy(f *pflag.FlagSet, pf policyFlags) (secret.PasswordPolicy, error) {
	if pf.passphrase {
		for _, charFlag := range []string{"length", "no-upper", "no-lower", "no-digits", "no-symbols", "exclude-ambiguous"} {
			if f.Changed(charFlag) {
				return secret.PasswordPolicy{}, fmt.Errorf("flag --%s cannot be used with --passphrase", charFlag)
			}
		}
		return secret.NewPassphrasePolicy(secret.PassphrasePolicy{
			Words:     pf.words,
			Separator: pf.separator,
		})
	}

	for _, passFlag := range []string{"words", "separator"} {
		if f.Changed(passFlag) {
			return secret.PasswordPolicy{}, fmt.Errorf("flag --%s requires --passphrase", passFlag)
		}
	}
	return secret.NewCharacterPolicy(secret.CharacterPolicy{
		Length:           pf.length,
		Uppercase:        !pf.noUpper,
		Lowercase:        !pf.noLower,
		Digits:           !pf.noDigits,
		Symbols:          !pf.noSymbols,
		ExcludeAmbiguous: pf.excludeAmbiguous,
	})
}

func newGenerateCommand(deps Dependencies) *cobra.Command {
	var flags generateFlags

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a random password or multi-word Passphrase without unlocking a Vault",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.Actions.GeneratePassword == nil {
				return errors.New("generate password action is not configured")
			}
			if flags.clip && flags.asJSON {
				return errors.New("cannot combine --clip and --json")
			}

			policy, err := buildPasswordPolicy(cmd.Flags(), flags.policyFlags)
			if err != nil {
				return err
			}

			out, err := deps.Actions.GeneratePassword.Execute(cmd.Context(), app.GeneratePasswordInput{
				Policy: policy,
			})
			if err != nil {
				return err
			}
			defer out.Secret.Zero()

			if flags.clip {
				if deps.Clipboard == nil {
					return errors.New("clipboard is not available")
				}
				if err := deps.Clipboard.WriteAll(out.Secret.UnsafeString()); err != nil {
					return fmt.Errorf("copy secret to clipboard: %w", err)
				}
				_, err := fmt.Fprintln(cmd.ErrOrStderr(), "Copied generated secret to clipboard.")
				return err
			}

			if flags.asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				return enc.Encode(generateJSONOutput{
					Kind:   out.Kind,
					Secret: out.Secret.UnsafeString(),
				})
			}

			if flags.noNewline {
				_, err := cmd.OutOrStdout().Write(out.Secret.CloneBytes())
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), out.Secret.UnsafeString())
			return err
		},
	}

	f := cmd.Flags()
	bindPolicyFlags(f, &flags.policyFlags)
	f.BoolVarP(&flags.clip, "clip", "c", false, "Copy generated secret directly to the OS clipboard")
	f.BoolVar(&flags.asJSON, "json", false, "Emit generated secret as structured JSON")
	f.BoolVarP(&flags.noNewline, "no-newline", "n", false, "Omit trailing newline on raw output")

	return cmd
}
