package cli

import (
	"bufio"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/pflag"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const (
	multiLineNotePrompt   = "Enter Secure Note (input hidden; finish with EOF: Ctrl+Z then Enter on Windows, Ctrl+D on Unix):\n"
	multiLineSSHKeyPrompt = "Paste OpenSSH/PEM Private Key (input hidden; finish with EOF: Ctrl+Z then Enter on Windows, Ctrl+D on Unix):\n"
	sshPassphrasePrompt   = "Enter SSH Key Passphrase: "
)

// secretFlags holds the Secret-level CLI flags shared by `nook add` and `nook update`.
type secretFlags struct {
	policyFlags
	scopes              []string
	clearScopes         bool
	expiresAt           string
	clearExpires        bool
	comment             string
	notes               string
	fromFile            string
	generate            bool
	promptPassword      bool
	promptSecret        bool
	promptPassphrase    bool
	passphraseStdin     bool
	secretStdin         bool
	passwordStdin       bool
	masterPasswordStdin bool
}

func bindSecretFlags(f *pflag.FlagSet, sf *secretFlags, isUpdate bool) {
	if isUpdate {
		f.StringSliceVar(&sf.scopes, "scope", nil, "Replace API Token scopes with the provided scope(s) (repeatable)")
		f.BoolVar(&sf.clearScopes, "clear-scopes", false, "Remove all scopes from an API Token Entry")
		f.StringVar(&sf.expiresAt, "expires-at", "", "Set API Token expiration (RFC3339, YYYY-MM-DD, or positive duration like 24h / 30d)")
		f.BoolVar(&sf.clearExpires, "clear-expires", false, "Clear API Token expiration timestamp")
		f.StringVar(&sf.comment, "comment", "", "Optional OpenSSH key comment when generating a replacement SSH Key (--generate)")
		f.StringVar(&sf.notes, "notes", "", "New encrypted notes stored inside the Entry Secret (note: CLI flags appear in shell history; use a Secure Note for sensitive text)")
		f.StringVar(&sf.fromFile, "from-file", "", "Read replacement multi-line Secret content from a local file (secure-note or ssh-key)")
		f.BoolVarP(&sf.promptPassword, "prompt-password", "P", false, "Prompt interactively (hidden) for a replacement Entry Secret (alias for --prompt-secret)")
		f.BoolVar(&sf.promptSecret, "prompt-secret", false, "Prompt interactively (hidden) for a replacement Entry Secret")
		f.BoolVarP(&sf.generate, "generate", "g", false, "Generate a replacement Entry Secret inline (login or ssh-key)")
		f.BoolVar(&sf.secretStdin, "secret-stdin", false, "Read replacement Entry Secret from standard input")
	} else {
		f.StringSliceVar(&sf.scopes, "scope", nil, "API Token permission scope (repeatable, case-preserving)")
		f.StringVar(&sf.expiresAt, "expires-at", "", "API Token expiration (RFC3339, YYYY-MM-DD, or positive duration like 24h / 30d)")
		f.StringVar(&sf.comment, "comment", "", "Optional OpenSSH key comment when generating an SSH Key (--generate)")
		f.StringVar(&sf.notes, "notes", "", "Encrypted notes stored inside the Entry Secret (note: CLI flags appear in shell history; use a Secure Note for sensitive text)")
		f.StringVar(&sf.fromFile, "from-file", "", "Read multi-line Secret content from a local file (secure-note or ssh-key)")
		f.BoolVarP(&sf.generate, "generate", "g", false, "Generate the Entry Secret inline (login or ssh-key)")
		f.BoolVar(&sf.secretStdin, "secret-stdin", false, "Read Entry Secret from standard input")
	}
	f.BoolVar(&sf.promptPassphrase, "prompt-passphrase", false, "Prompt interactively (hidden) for an SSH Key passphrase")
	f.BoolVar(&sf.passphraseStdin, "passphrase-stdin", false, "Read SSH Key passphrase from standard input")
	f.BoolVar(&sf.passwordStdin, "password-stdin", false, "Read Entry Secret from stdin (or Master Password when combined with --generate or --from-file)")
	f.BoolVar(&sf.masterPasswordStdin, "master-password-stdin", false, "Read Master Password from standard input (line 1 when also piping --secret-stdin)")
	bindPolicyFlags(f, &sf.policyFlags)
}

// secretInputPlan captures validated Secret input options ready to validate against a concrete Secret Kind
// and acquire Secret values from files, stdin, interactive prompts, or inline generators.
type secretInputPlan struct {
	flags                  secretFlags
	f                      *pflag.FlagSet
	isUpdate               bool
	wantsInteractivePrompt bool
	wantsStdinSecret       bool
	hasSecretValueSource   bool
	hasNotesChange         bool
	hasAPITokenMetaChange  bool
	hasSSHMetaChange       bool
	hasSecretChange        bool
	masterFromStdin        bool
	parsedExpiresAt        *time.Time
	genPolicy              *secret.PasswordPolicy
}

// prepareSecretInput validates kind-independent Secret flags before unlocking the Vault.
func prepareSecretInput(f *pflag.FlagSet, sf secretFlags, now time.Time, isUpdate bool) (secretInputPlan, error) {
	if isUpdate {
		if f.Changed("scope") && sf.clearScopes {
			return secretInputPlan{}, errors.New("cannot combine --scope and --clear-scopes")
		}
		if f.Changed("expires-at") && sf.clearExpires {
			return secretInputPlan{}, errors.New("cannot combine --expires-at and --clear-expires")
		}
	}
	if sf.promptPassphrase && sf.passphraseStdin {
		return secretInputPlan{}, errors.New("flags --prompt-passphrase and --passphrase-stdin are mutually exclusive")
	}

	wantsInteractivePrompt := sf.promptPassword || sf.promptSecret
	wantsStdinSecret := sf.secretStdin || (sf.passwordStdin && !sf.generate && sf.fromFile == "")

	sourceModes := 0
	if wantsInteractivePrompt {
		sourceModes++
	}
	if sf.fromFile != "" {
		sourceModes++
	}
	if sf.generate {
		sourceModes++
	}
	if wantsStdinSecret {
		sourceModes++
	}
	if sourceModes > 1 {
		if sf.fromFile != "" && sf.secretStdin {
			return secretInputPlan{}, errors.New("flags --from-file and --secret-stdin are mutually exclusive")
		}
		if sf.fromFile != "" && sf.generate {
			return secretInputPlan{}, errors.New("flags --from-file and --generate are mutually exclusive")
		}
		return secretInputPlan{}, errors.New("flags --prompt-secret/--prompt-password, --from-file, --secret-stdin/--password-stdin, and --generate are mutually exclusive")
	}

	if isUpdate {
		if f.Changed("comment") && !sf.generate {
			return secretInputPlan{}, errors.New("--comment requires --generate")
		}
		if !sf.generate && anyPolicyFlagChanged(f) {
			return secretInputPlan{}, errors.New("password generation policy flags require --generate")
		}
		if (sf.promptPassphrase || sf.passphraseStdin) && sourceModes == 0 {
			return secretInputPlan{}, errors.New("updating an SSH key passphrase requires supplying or generating a private key")
		}
	}

	var parsedExpAt *time.Time
	if isUpdate && f.Changed("expires-at") {
		exp, err := parseExpiresAt(sf.expiresAt, now)
		if err != nil {
			return secretInputPlan{}, err
		}
		parsedExpAt = &exp
	}

	hasNotesChange := f.Changed("notes")
	hasAPITokenMetaChange := f.Changed("scope") || sf.clearScopes || f.Changed("expires-at") || sf.clearExpires
	hasSSHMetaChange := f.Changed("comment") || sf.promptPassphrase || sf.passphraseStdin
	hasSecretChange := sourceModes > 0 || hasNotesChange || hasAPITokenMetaChange || hasSSHMetaChange

	return secretInputPlan{
		flags:                  sf,
		f:                      f,
		isUpdate:               isUpdate,
		wantsInteractivePrompt: wantsInteractivePrompt,
		wantsStdinSecret:       wantsStdinSecret,
		hasSecretValueSource:   sourceModes > 0,
		hasNotesChange:         hasNotesChange,
		hasAPITokenMetaChange:  hasAPITokenMetaChange,
		hasSSHMetaChange:       hasSSHMetaChange,
		hasSecretChange:        hasSecretChange,
		masterFromStdin:        sf.masterPasswordStdin || ((sf.generate || sf.fromFile != "") && sf.passwordStdin),
		parsedExpiresAt:        parsedExpAt,
	}, nil
}

// validateForKind enforces the unified 4-kind flag compatibility matrix and parses kind-specific policy/expiry options.
func (p *secretInputPlan) validateForKind(kind secret.Kind, now time.Time) error {
	if p.hasAPITokenMetaChange && kind != secret.KindAPIToken {
		return fmt.Errorf("%w: --scope/--clear-scopes and --expires-at/--clear-expires are only supported for %q entries", entry.ErrKindMismatch, secret.KindAPIToken)
	}
	if p.hasSSHMetaChange && kind != secret.KindSSHKey {
		return fmt.Errorf("%w: --comment, --prompt-passphrase, and --passphrase-stdin are only supported for %q entries", entry.ErrKindMismatch, secret.KindSSHKey)
	}
	if kind != secret.KindLogin && anyPolicyFlagChanged(p.f) {
		return fmt.Errorf("%w: password policy flags are not supported for %q entries", entry.ErrKindMismatch, kind)
	}

	switch kind {
	case secret.KindLogin:
		if p.f.Changed("from-file") {
			return fmt.Errorf("%w: --from-file is not supported for %q entries", entry.ErrKindMismatch, kind)
		}
		if p.flags.generate {
			pol, err := buildPasswordPolicy(p.f, p.flags.policyFlags)
			if err != nil {
				return err
			}
			p.genPolicy = &pol
		} else if anyPolicyFlagChanged(p.f) {
			return errors.New("password generation policy flags require --generate")
		}

	case secret.KindSecureNote:
		if p.hasNotesChange {
			return fmt.Errorf("%w: --notes is not supported for %q entries", entry.ErrKindMismatch, kind)
		}
		if p.flags.generate {
			return fmt.Errorf("%w: --generate is not supported for %q entries", entry.ErrKindMismatch, kind)
		}

	case secret.KindAPIToken:
		if p.f.Changed("from-file") {
			return fmt.Errorf("%w: --from-file is not supported for %q entries", entry.ErrKindMismatch, kind)
		}
		if p.flags.generate {
			return fmt.Errorf("%w: --generate is not supported for %q entries", entry.ErrKindMismatch, kind)
		}
		if p.parsedExpiresAt == nil && p.f.Changed("expires-at") {
			exp, err := parseExpiresAt(p.flags.expiresAt, now)
			if err != nil {
				return err
			}
			p.parsedExpiresAt = &exp
		}

	case secret.KindSSHKey:
		if p.f.Changed("comment") && !p.flags.generate {
			return errors.New("--comment requires --generate")
		}
	}
	return nil
}

// acquireAddSecret acquires the required Secret input for `nook add` across all four Secret kinds.
// Callers must invoke the returned cleanup function to zero temporary buffers.
func (p *secretInputPlan) acquireAddSecret(kind secret.Kind, stdinBuf *bufio.Reader, prompter SecretPrompter) (app.AddSecretInput, func(), error) {
	var cleanups []func()
	cleanup := func() {
		for _, fn := range cleanups {
			fn()
		}
	}
	onErr := func(err error) (app.AddSecretInput, func(), error) {
		cleanup()
		return nil, func() {}, err
	}

	switch kind {
	case secret.KindLogin:
		pwSource, pwCleanup, err := p.acquireLoginPassword(stdinBuf, prompter, "Enter Login Password: ")
		if err != nil {
			return onErr(err)
		}
		cleanups = append(cleanups, pwCleanup)
		return &app.AddLoginInput{
			Notes:    p.flags.notes,
			Password: pwSource,
		}, cleanup, nil

	case secret.KindSecureNote:
		content, err := p.acquireMultiLineValue(stdinBuf, prompter, multiLineNotePrompt)
		if err != nil {
			return onErr(err)
		}
		cleanups = append(cleanups, content.Zero)
		return &app.AddSecureNoteInput{
			Content: content,
		}, cleanup, nil

	case secret.KindAPIToken:
		tok, err := p.acquireSingleLineValue(
			stdinBuf,
			prompter,
			"Enter API Token: ",
			"interactive secret prompter is not configured; use --secret-stdin or --password-stdin",
		)
		if err != nil {
			return onErr(err)
		}
		cleanups = append(cleanups, tok.Zero)
		return &app.AddAPITokenInput{
			Token:     tok,
			Scopes:    p.flags.scopes,
			ExpiresAt: p.parsedExpiresAt,
			Notes:     p.flags.notes,
		}, cleanup, nil

	case secret.KindSSHKey:
		src, srcCleanup, err := p.acquireSSHKeySource(stdinBuf, prompter)
		if err != nil {
			return onErr(err)
		}
		cleanups = append(cleanups, srcCleanup)
		return &app.AddSSHKeyInput{
			Source: src,
			Notes:  p.flags.notes,
		}, cleanup, nil

	default:
		return onErr(fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, kind))
	}
}

// acquireUpdateSecret acquires optional partial Secret modifications for `nook update` across all four Secret kinds.
// Returns (nil, noop, nil) when only Entry Metadata is being updated.
func (p *secretInputPlan) acquireUpdateSecret(kind secret.Kind, stdinBuf *bufio.Reader, prompter SecretPrompter) (app.UpdateSecretInput, func(), error) {
	if !p.hasSecretChange {
		return nil, func() {}, nil
	}

	var cleanups []func()
	cleanup := func() {
		for _, fn := range cleanups {
			fn()
		}
	}
	onErr := func(err error) (app.UpdateSecretInput, func(), error) {
		cleanup()
		return nil, func() {}, err
	}

	switch kind {
	case secret.KindLogin:
		loginIn := &app.UpdateLoginInput{}
		if p.hasNotesChange {
			loginIn.Notes = new(p.flags.notes)
		}
		if p.hasSecretValueSource {
			pwSource, pwCleanup, err := p.acquireLoginPassword(stdinBuf, prompter, "Enter New Login Password: ")
			if err != nil {
				return onErr(err)
			}
			cleanups = append(cleanups, pwCleanup)
			loginIn.NewPassword = pwSource
		}
		return loginIn, cleanup, nil

	case secret.KindSecureNote:
		if !p.hasSecretValueSource {
			return nil, cleanup, nil
		}
		content, err := p.acquireMultiLineValue(stdinBuf, prompter, multiLineNotePrompt)
		if err != nil {
			return onErr(err)
		}
		cleanups = append(cleanups, content.Zero)
		return &app.UpdateSecureNoteInput{
			NewContent: content,
		}, cleanup, nil

	case secret.KindAPIToken:
		tokIn := &app.UpdateAPITokenInput{}
		if p.f.Changed("scope") {
			tokIn.Scopes = new(append([]string(nil), p.flags.scopes...))
		} else if p.flags.clearScopes {
			tokIn.Scopes = new([]string{})
		}
		if p.parsedExpiresAt != nil {
			tokIn.ExpiresAt = p.parsedExpiresAt
		} else if p.flags.clearExpires {
			tokIn.ClearExpiresAt = true
		}
		if p.hasNotesChange {
			tokIn.Notes = new(p.flags.notes)
		}
		if p.hasSecretValueSource {
			tok, err := p.acquireSingleLineValue(
				stdinBuf,
				prompter,
				"Enter New API Token: ",
				"interactive secret prompter is not configured; use --secret-stdin or --password-stdin",
			)
			if err != nil {
				return onErr(err)
			}
			cleanups = append(cleanups, tok.Zero)
			tokIn.NewToken = tok
		}
		return tokIn, cleanup, nil

	case secret.KindSSHKey:
		sshIn := &app.UpdateSSHKeyInput{}
		if p.hasNotesChange {
			sshIn.Notes = new(p.flags.notes)
		}
		if p.hasSecretValueSource {
			src, srcCleanup, err := p.acquireSSHKeySource(stdinBuf, prompter)
			if err != nil {
				return onErr(err)
			}
			cleanups = append(cleanups, srcCleanup)
			sshIn.NewKey = src
		}
		return sshIn, cleanup, nil

	default:
		return onErr(fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, kind))
	}
}

func (p *secretInputPlan) acquireLoginPassword(stdinBuf *bufio.Reader, prompter SecretPrompter, promptLabel string) (app.LoginPasswordSource, func(), error) {
	if p.flags.generate {
		return app.GeneratedPassword{Policy: *p.genPolicy}, func() {}, nil
	}
	pw, err := p.acquireSingleLineValue(
		stdinBuf,
		prompter,
		promptLabel,
		"interactive secret prompter is not configured; use --password-stdin, --secret-stdin, or --generate",
	)
	if err != nil {
		return nil, func() {}, err
	}
	return app.ExplicitPassword{Value: pw}, pw.Zero, nil
}

func (p *secretInputPlan) acquireSingleLineValue(stdinBuf *bufio.Reader, prompter SecretPrompter, promptLabel, missingPrompterMsg string) (*secret.Bytes, error) {
	if p.wantsStdinSecret {
		return readSecretLineBuffered(stdinBuf)
	}
	if prompter == nil {
		return nil, errors.New(missingPrompterMsg)
	}
	return prompter.PromptSecret(promptLabel)
}

func (p *secretInputPlan) acquireMultiLineValue(stdinBuf *bufio.Reader, prompter SecretPrompter, promptLabel string) (*secret.Bytes, error) {
	switch {
	case p.flags.fromFile != "":
		return readSecretFile(p.flags.fromFile)
	case p.wantsStdinSecret:
		return readSecretUntilEOFBuffered(stdinBuf)
	default:
		return promptMultiLineSecret(prompter, promptLabel)
	}
}

func (p *secretInputPlan) acquireSSHKeySource(stdinBuf *bufio.Reader, prompter SecretPrompter) (app.SSHKeySource, func(), error) {
	var (
		sshPass *secret.Bytes
		err     error
	)
	if p.flags.passphraseStdin {
		sshPass, err = readSecretLineBuffered(stdinBuf)
	} else if p.flags.promptPassphrase {
		if prompter == nil {
			return nil, func() {}, errors.New("interactive secret prompter is not configured; use --passphrase-stdin")
		}
		sshPass, err = prompter.PromptSecret(sshPassphrasePrompt)
	}
	if err != nil {
		return nil, func() {}, err
	}

	if p.flags.generate {
		return app.GenerateSSHKey{Comment: p.flags.comment, Passphrase: sshPass}, sshPass.Zero, nil
	}

	pemBytes, err := p.acquireMultiLineValue(stdinBuf, prompter, multiLineSSHKeyPrompt)
	if err != nil {
		sshPass.Zero()
		return nil, func() {}, err
	}

	var requestPass func() (*secret.Bytes, error)
	if sshPass == nil && !p.flags.passphraseStdin && !p.flags.promptPassphrase && prompter != nil {
		requestPass = func() (*secret.Bytes, error) {
			return prompter.PromptSecret(sshPassphrasePrompt)
		}
	}

	cleanup := func() {
		sshPass.Zero()
		pemBytes.Zero()
	}
	return app.ImportSSHKey{
		PrivateKey:        pemBytes,
		Passphrase:        sshPass,
		RequestPassphrase: requestPass,
	}, cleanup, nil
}
