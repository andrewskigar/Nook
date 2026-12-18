package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

type policyFlags struct {
	length           int
	noUpper          bool
	noLower          bool
	noDigits         bool
	noSymbols        bool
	excludeAmbiguous bool

	passphrase    bool
	words         int
	separator     string
	capitalize    bool
	includeNumber bool
}

type generateFlags struct {
	policyFlags
	clip       bool
	clearAfter time.Duration
	asJSON     bool
	noNewline  bool
	entropy    bool
}

type generateJSONOutput struct {
	Kind        secret.PolicyKind `json:"kind"`
	Secret      string            `json:"secret"`
	EntropyBits float64           `json:"entropy_bits"`
}

func bindPolicyFlags(f *pflag.FlagSet, pf *policyFlags) {
	f.IntVarP(&pf.length, "length", "l", secret.DefaultCharacterLength, fmt.Sprintf("Character password length (%d-%d)", secret.MinCharacterLength, secret.MaxCharacterLength))
	f.BoolVar(&pf.noUpper, "no-upper", false, "Exclude uppercase letters")
	f.BoolVar(&pf.noLower, "no-lower", false, "Exclude lowercase letters")
	f.BoolVar(&pf.noDigits, "no-digits", false, "Exclude digits")
	f.BoolVar(&pf.noSymbols, "no-symbols", false, "Exclude symbols")
	f.BoolVar(&pf.excludeAmbiguous, "exclude-ambiguous", false, "Exclude visually ambiguous characters (0Oo1lI|)")

	f.BoolVarP(&pf.passphrase, "passphrase", "p", false, "Generate a multi-word Passphrase instead of a character password")
	f.IntVarP(&pf.words, "words", "w", secret.DefaultPassphraseWords, fmt.Sprintf("Number of words in generated Passphrase (%d-%d)", secret.MinPassphraseWords, secret.MaxPassphraseWords))
	f.StringVarP(&pf.separator, "separator", "s", secret.DefaultPassphraseSeparator, fmt.Sprintf("Separator between Passphrase words (max %d bytes, no newlines)", secret.MaxPassphraseSeparatorLength))
	f.BoolVar(&pf.capitalize, "capitalize", false, "Capitalize the first letter of each Passphrase word")
	f.BoolVar(&pf.includeNumber, "include-number", false, "Append a random digit (0-9) to one randomly chosen Passphrase word")
}

func anyPolicyFlagChanged(f *pflag.FlagSet) bool {
	return slices.ContainsFunc([]string{
		"length", "no-upper", "no-lower", "no-digits", "no-symbols", "exclude-ambiguous",
		"passphrase", "words", "separator", "capitalize", "include-number",
	}, f.Changed)
}

func buildPasswordPolicy(f *pflag.FlagSet, pf policyFlags) (secret.PasswordPolicy, error) {
	if pf.passphrase {
		for _, charFlag := range []string{"length", "no-upper", "no-lower", "no-digits", "no-symbols", "exclude-ambiguous"} {
			if f.Changed(charFlag) {
				return secret.PasswordPolicy{}, fmt.Errorf("flag --%s cannot be used with --passphrase", charFlag)
			}
		}
		return secret.NewPassphrasePolicy(secret.PassphrasePolicy{
			Words:         pf.words,
			Separator:     pf.separator,
			Capitalize:    pf.capitalize,
			IncludeNumber: pf.includeNumber,
		})
	}

	for _, passFlag := range []string{"words", "separator", "capitalize", "include-number"} {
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
		Long: "Generate a cryptographically random character password (default: 24 chars) or EFF wordlist Passphrase\n" +
			"using an unbiased Password Policy. Works standalone without initializing or unlocking any Vault.",
		Example: `  # Default 24-character password with entropy printed to stderr
  nook generate --entropy

  # 32-character alphanumeric password without ambiguous characters (0Oo1lI|)
  nook generate -l 32 --no-symbols --exclude-ambiguous

  # Site-compliant 5-word Passphrase copied to clipboard and auto-cleared after 30s
  nook generate --passphrase --capitalize --include-number --clip --clear-after 30s

  # Machine-readable JSON output
  nook generate --passphrase -w 6 -s "." --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deps.App == nil {
				return errors.New("nook application is not configured")
			}
			if flags.clip && flags.asJSON {
				return errors.New("cannot combine --clip and --json")
			}
			if flags.entropy && flags.asJSON {
				return errors.New("cannot combine --entropy and --json")
			}
			if flags.noNewline && (flags.clip || flags.asJSON) {
				return errors.New("flag --no-newline cannot be combined with --clip or --json")
			}
			if err := validateClearAfterFlag(cmd.Flags().Changed("clear-after"), flags.clip, flags.clearAfter); err != nil {
				return err
			}

			policy, err := buildPasswordPolicy(cmd.Flags(), flags.policyFlags)
			if err != nil {
				return err
			}

			out, err := deps.App.GeneratePassword(cmd.Context(), policy)
			if err != nil {
				return err
			}
			defer out.Secret.Zero()

			roundedEntropy := math.Round(out.EntropyBits*10) / 10

			if flags.clip {
				return copyToClipboard(cmd.Context(), deps.Clipboard, deps.Sleep, cmd.ErrOrStderr(), clipboardCopyOptions{
					Value:         out.Secret.CloneBytes(),
					Sensitive:     true,
					ErrSubject:    "secret",
					StatusMessage: fmt.Sprintf("Copied generated secret to clipboard (~%.1f bits of entropy).", roundedEntropy),
					ClearAfter:    flags.clearAfter,
					AfterWrite:    out.Secret.Zero,
				})
			}

			if flags.asJSON {
				raw, err := json.Marshal(generateJSONOutput{
					Kind:        out.Kind,
					Secret:      out.Secret.UnsafeString(),
					EntropyBits: roundedEntropy,
				})
				if err != nil {
					return err
				}
				defer wipeBytes(raw)
				if _, err := cmd.OutOrStdout().Write(raw); err != nil {
					return err
				}
				_, err = cmd.OutOrStdout().Write([]byte{'\n'})
				return err
			}

			raw := out.Secret.CloneBytes()
			defer wipeBytes(raw)
			if _, err := cmd.OutOrStdout().Write(raw); err != nil {
				return err
			}
			if !flags.noNewline {
				if _, err := cmd.OutOrStdout().Write([]byte{'\n'}); err != nil {
					return err
				}
			}

			if flags.entropy {
				_, err := fmt.Fprintf(cmd.ErrOrStderr(), "Generated secret entropy: ~%.1f bits\n", roundedEntropy)
				return err
			}
			return nil
		},
	}

	f := cmd.Flags()
	bindPolicyFlags(f, &flags.policyFlags)
	f.BoolVarP(&flags.clip, "clip", "c", false, "Copy generated secret directly to the OS clipboard")
	f.DurationVar(&flags.clearAfter, "clear-after", 0, "Clear clipboard after duration if unchanged (requires --clip, e.g. 30s)")
	f.BoolVar(&flags.asJSON, "json", false, "Emit generated secret as structured JSON")
	f.BoolVarP(&flags.noNewline, "no-newline", "n", false, "Omit trailing newline on raw output (cannot be combined with --clip or --json)")
	f.BoolVar(&flags.entropy, "entropy", false, "Print generated secret entropy in bits to stderr")

	return cmd
}
