package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/spf13/pflag"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func bindAddSecretFlags(f *pflag.FlagSet, sf *secretFlags) {
	f.StringSliceVar(&sf.scopes, "scope", nil, "API Token permission scope (repeatable, case-preserving)")
	f.StringVar(&sf.expiresAt, "expires-at", "", "API Token expiration (RFC3339, YYYY-MM-DD, or positive duration like 24h / 30d)")
	f.StringVar(&sf.comment, "comment", "", "Optional OpenSSH key comment when generating an SSH Key (--generate)")
	f.StringVar(&sf.notes, "notes", "", "Encrypted notes stored inside the Entry Secret (note: CLI flags appear in shell history; use a Secure Note for sensitive text)")
	f.StringVar(&sf.fromFile, "from-file", "", "Read multi-line Secret content from a local file (secure-note or ssh-key)")
	f.BoolVarP(&sf.generate, "generate", "g", false, "Generate the Entry Secret inline (login or ssh-key)")
	f.BoolVar(&sf.secretStdin, "secret-stdin", false, "Read Entry Secret from standard input")
	f.BoolVar(&sf.passwordStdin, "password-stdin", false, "Read Entry Secret from stdin (or Master Password when combined with --generate or --from-file)")
	bindCommonSecretFlags(f, sf)
}

// addSecretPlan is the checked Secret input of `nook add`.
type addSecretPlan struct {
	secretPlan
	kind            secret.Kind
	scopes          []string
	expiresAt       *time.Time
	notes           string
	masterFromStdin bool
}

// planAddSecret checks every Secret option of `nook add`, so that a mistake is reported before the Vault is unlocked.
func planAddSecret(f *pflag.FlagSet, sf secretFlags, kind secret.Kind, now time.Time) (addSecretPlan, error) {
	// --password-stdin is the Entry's own Secret, unless that comes from somewhere else.
	passwordStdinIsSecret := sf.passwordStdin && !sf.generate && sf.fromFile == ""
	source, err := sf.chooseSource(f, false, sf.secretStdin || passwordStdinIsSecret)
	if err != nil {
		return addSecretPlan{}, err
	}
	hasAPITokenOptions := f.Changed("scope") || f.Changed("expires-at")
	base, err := sf.planForKind(f, kind, source, hasAPITokenOptions)
	if err != nil {
		return addSecretPlan{}, err
	}
	if err := sf.checkGenerateOptions(f); err != nil {
		return addSecretPlan{}, err
	}

	plan := addSecretPlan{
		secretPlan:      base,
		kind:            kind,
		scopes:          sf.scopes,
		notes:           sf.notes,
		masterFromStdin: sf.masterPasswordStdin || (sf.passwordStdin && !passwordStdinIsSecret),
	}
	if f.Changed("expires-at") {
		expiresAt, err := parseExpiresAt(sf.expiresAt, now)
		if err != nil {
			return addSecretPlan{}, err
		}
		plan.expiresAt = &expiresAt
	}
	return plan, nil
}

// acquire reads, prompts for, or arranges to generate the Secret. AddEntry wipes the returned input's buffers.
func (p addSecretPlan) acquire(ctx context.Context, stdin io.Reader, prompter SecretPrompter) (app.AddSecretInput, error) {
	switch p.kind {
	case secret.KindLogin:
		pwSource, err := p.acquireLoginPassword(ctx, stdin, prompter, "Enter Login Password: ")
		if err != nil {
			return nil, err
		}
		return &app.AddLoginInput{Notes: p.notes, Password: pwSource}, nil

	case secret.KindSecureNote:
		content, err := p.acquireMultiLineValue(ctx, stdin, prompter, multiLineNotePrompt)
		if err != nil {
			return nil, err
		}
		return &app.AddSecureNoteInput{Content: content}, nil

	case secret.KindAPIToken:
		tok, err := p.acquireAPIToken(ctx, stdin, prompter, "Enter API Token: ")
		if err != nil {
			return nil, err
		}
		return &app.AddAPITokenInput{Token: tok, Scopes: p.scopes, ExpiresAt: p.expiresAt, Notes: p.notes}, nil

	case secret.KindSSHKey:
		src, err := p.acquireSSHKeySource(ctx, stdin, prompter)
		if err != nil {
			return nil, err
		}
		return &app.AddSSHKeyInput{Source: src, Notes: p.notes}, nil

	default:
		return nil, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, p.kind)
	}
}
