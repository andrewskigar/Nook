package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/pflag"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/secretio"
)

const (
	multiLineNotePrompt   = "Enter Secure Note (input hidden; finish with EOF: Ctrl+Z then Enter on Windows, Ctrl+D on Unix):\n"
	multiLineSSHKeyPrompt = "Paste OpenSSH/PEM Private Key (input hidden; finish with EOF: Ctrl+Z then Enter on Windows, Ctrl+D on Unix):\n"
	sshPassphrasePrompt   = "Enter SSH Key Passphrase: "
)

// secretFlags holds the Secret options that `nook add` and `nook update` have in common.
type secretFlags struct {
	policyFlags
	scopes              []string
	expiresAt           string
	comment             string
	notes               string
	fromFile            string
	generate            bool
	promptPassphrase    bool
	passphraseStdin     bool
	secretStdin         bool
	passwordStdin       bool
	masterPasswordStdin bool
}

// bindCommonSecretFlags binds the options that mean the same in both commands. Each command binds the others itself,
// because their help differs.
func bindCommonSecretFlags(f *pflag.FlagSet, sf *secretFlags) {
	f.BoolVar(&sf.promptPassphrase, "prompt-passphrase", false, "Prompt interactively (hidden) for an SSH Key passphrase")
	f.BoolVar(&sf.passphraseStdin, "passphrase-stdin", false, "Read SSH Key passphrase from standard input")
	f.BoolVar(&sf.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input (line 1 when also piping --secret-stdin)")
	bindPolicyFlags(f, &sf.policyFlags)
}

// secretSource says where a Secret's value comes from.
type secretSource int

const (
	sourceUnset secretSource = iota // no option names a source
	sourcePrompt
	sourceStdin
	sourceFile
	sourceGenerate
)

// chooseSource returns the one source the options name, or sourceUnset. prompt and stdin report whether the command's
// own options ask for those two.
func (sf secretFlags) chooseSource(f *pflag.FlagSet, prompt, stdin bool) (secretSource, error) {
	if sf.promptPassphrase && sf.passphraseStdin {
		return sourceUnset, errors.New("flags --prompt-passphrase and --passphrase-stdin are mutually exclusive")
	}
	if f.Changed("from-file") && strings.TrimSpace(sf.fromFile) == "" {
		return sourceUnset, errors.New("flag --from-file cannot be empty")
	}

	var named []secretSource
	if prompt {
		named = append(named, sourcePrompt)
	}
	if stdin {
		named = append(named, sourceStdin)
	}
	if sf.fromFile != "" {
		named = append(named, sourceFile)
	}
	if sf.generate {
		named = append(named, sourceGenerate)
	}
	switch {
	case len(named) == 0:
		return sourceUnset, nil
	case len(named) == 1:
		return named[0], nil
	case slices.Contains(named, sourceFile) && slices.Contains(named, sourceStdin):
		return sourceUnset, errors.New("flags --from-file and --secret-stdin are mutually exclusive")
	case slices.Contains(named, sourceFile) && slices.Contains(named, sourceGenerate):
		return sourceUnset, errors.New("flags --from-file and --generate are mutually exclusive")
	default:
		return sourceUnset, errors.New("flags --prompt-secret/--prompt-password, --from-file, --secret-stdin, and --generate are mutually exclusive")
	}
}

// checkGenerateOptions rejects options that only shape a generated Secret when none is generated.
func (sf secretFlags) checkGenerateOptions(f *pflag.FlagSet) error {
	if sf.generate {
		return nil
	}
	if f.Changed("comment") {
		return errors.New("--comment requires --generate")
	}
	if anyPolicyFlagChanged(f) {
		return errors.New("password generation policy flags require --generate")
	}
	return nil
}

// secretPlan says how to acquire a Secret's value. Only planForKind makes one, so its options are known to suit the Kind.
type secretPlan struct {
	source           secretSource
	fromFile         string
	policy           secret.PasswordPolicy // what to generate for a Login
	comment          string
	promptPassphrase bool
	passphraseStdin  bool
}

// planForKind checks the options against kind. hasAPITokenOptions reports whether any option was given that only an API
// Token has.
func (sf secretFlags) planForKind(f *pflag.FlagSet, kind secret.Kind, source secretSource, hasAPITokenOptions bool) (secretPlan, error) {
	unsupported := func(option string) error {
		return fmt.Errorf("%w: %s is not supported for %q entries", entry.ErrKindMismatch, option, kind)
	}
	if hasAPITokenOptions && kind != secret.KindAPIToken {
		return secretPlan{}, fmt.Errorf("%w: --scope/--clear-scopes and --expires-at/--clear-expires are only supported for %q entries", entry.ErrKindMismatch, secret.KindAPIToken)
	}
	if (f.Changed("comment") || sf.promptPassphrase || sf.passphraseStdin) && kind != secret.KindSSHKey {
		return secretPlan{}, fmt.Errorf("%w: --comment, --prompt-passphrase, and --passphrase-stdin are only supported for %q entries", entry.ErrKindMismatch, secret.KindSSHKey)
	}
	if anyPolicyFlagChanged(f) && kind != secret.KindLogin {
		return secretPlan{}, fmt.Errorf("%w: password policy flags are not supported for %q entries", entry.ErrKindMismatch, kind)
	}

	plan := secretPlan{
		source:           source,
		fromFile:         sf.fromFile,
		comment:          sf.comment,
		promptPassphrase: sf.promptPassphrase,
		passphraseStdin:  sf.passphraseStdin,
	}
	switch kind {
	case secret.KindLogin:
		if source == sourceFile {
			return secretPlan{}, unsupported("--from-file")
		}
		if source == sourceGenerate {
			policy, err := buildPasswordPolicy(f, sf.policyFlags)
			if err != nil {
				return secretPlan{}, err
			}
			plan.policy = policy
		}
	case secret.KindSecureNote:
		if f.Changed("notes") {
			return secretPlan{}, unsupported("--notes")
		}
		if source == sourceGenerate {
			return secretPlan{}, unsupported("--generate")
		}
	case secret.KindAPIToken:
		if source == sourceFile {
			return secretPlan{}, unsupported("--from-file")
		}
		if source == sourceGenerate {
			return secretPlan{}, unsupported("--generate")
		}
	case secret.KindSSHKey: // every source suits an SSH Key
	}
	return plan, nil
}

func (p secretPlan) acquireAPIToken(ctx context.Context, stdin io.Reader, prompter SecretPrompter, promptLabel string) (*secret.Bytes, error) {
	return p.acquireSingleLineValue(
		ctx,
		stdin,
		prompter,
		promptLabel,
		"interactive secret prompter is not configured; use --secret-stdin",
	)
}

func (p secretPlan) acquireLoginPassword(ctx context.Context, stdin io.Reader, prompter SecretPrompter, promptLabel string) (app.LoginPasswordSource, error) {
	if p.source == sourceGenerate {
		return app.GeneratedPassword{Policy: p.policy}, nil
	}
	pw, err := p.acquireSingleLineValue(
		ctx,
		stdin,
		prompter,
		promptLabel,
		"interactive secret prompter is not configured; use --secret-stdin or --generate",
	)
	if err != nil {
		return nil, err
	}
	return app.ExplicitPassword{Value: pw}, nil
}

func (p secretPlan) acquireSingleLineValue(ctx context.Context, stdin io.Reader, prompter SecretPrompter, promptLabel, missingPrompterMsg string) (*secret.Bytes, error) {
	if p.source == sourceStdin {
		return secretio.ReadLine(stdin)
	}
	if prompter == nil {
		return nil, errors.New(missingPrompterMsg)
	}
	return prompter.PromptSecret(ctx, promptLabel)
}

func (p secretPlan) acquireMultiLineValue(ctx context.Context, stdin io.Reader, prompter SecretPrompter, promptLabel string) (*secret.Bytes, error) {
	if p.source == sourceFile {
		return secretio.ReadFile(p.fromFile)
	}
	if p.source == sourceStdin {
		return secretio.ReadAll(stdin, secret.TextLimit, "multi-line secret from stdin")
	}
	return promptMultiLineSecret(ctx, prompter, promptLabel)
}

func (p secretPlan) acquireSSHKeySource(ctx context.Context, stdin io.Reader, prompter SecretPrompter) (app.SSHKeySource, error) {
	var (
		sshPass *secret.Bytes
		err     error
	)
	if p.passphraseStdin {
		sshPass, err = secretio.ReadLine(stdin)
	} else if p.promptPassphrase {
		if prompter == nil {
			return nil, errors.New("interactive secret prompter is not configured; use --passphrase-stdin")
		}
		sshPass, err = prompter.PromptSecret(ctx, sshPassphrasePrompt)
	}
	if err != nil {
		return nil, err
	}

	if p.source == sourceGenerate {
		// Generating from an empty answer would silently leave the key unencrypted.
		if (p.passphraseStdin || p.promptPassphrase) && sshPass.Len() == 0 {
			return nil, errors.New("SSH key passphrase cannot be empty; omit --prompt-passphrase/--passphrase-stdin to generate a key without one")
		}
		return app.GenerateSSHKey{Comment: p.comment, Passphrase: sshPass}, nil
	}

	pemBytes, err := p.acquireMultiLineValue(ctx, stdin, prompter, multiLineSSHKeyPrompt)
	if err != nil {
		sshPass.Zero()
		return nil, err
	}

	var requestPass func() (*secret.Bytes, error)
	if !p.passphraseStdin && !p.promptPassphrase && prompter != nil {
		requestPass = func() (*secret.Bytes, error) {
			return prompter.PromptSecret(ctx, sshPassphrasePrompt)
		}
	}

	return app.ImportSSHKey{
		PrivateKey:        pemBytes,
		Passphrase:        sshPass,
		RequestPassphrase: requestPass,
	}, nil
}
