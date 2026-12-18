package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/spf13/pflag"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// updateSecretFlags adds the options that only make sense for a Secret that already exists.
type updateSecretFlags struct {
	secretFlags
	clearScopes    bool
	clearExpires   bool
	promptPassword bool
	promptSecret   bool
}

func bindUpdateSecretFlags(f *pflag.FlagSet, uf *updateSecretFlags) {
	f.StringSliceVar(&uf.scopes, "scope", nil, "Replace API Token scopes with the provided scope(s) (repeatable)")
	f.BoolVar(&uf.clearScopes, "clear-scopes", false, "Remove all scopes from an API Token Entry")
	f.StringVar(&uf.expiresAt, "expires-at", "", "Set API Token expiration (RFC3339, YYYY-MM-DD, or positive duration like 24h / 30d)")
	f.BoolVar(&uf.clearExpires, "clear-expires", false, "Clear API Token expiration timestamp")
	f.StringVar(&uf.comment, "comment", "", "Optional OpenSSH key comment when generating a replacement SSH Key (--generate)")
	f.StringVar(&uf.notes, "notes", "", "New encrypted notes stored inside the Entry Secret (note: CLI flags appear in shell history; use a Secure Note for sensitive text)")
	f.StringVar(&uf.fromFile, "from-file", "", "Read replacement multi-line Secret content from a local file (secure-note or ssh-key)")
	f.BoolVarP(&uf.promptPassword, "prompt-password", "P", false, "Prompt interactively (hidden) for a replacement Entry Secret (alias for --prompt-secret)")
	f.BoolVar(&uf.promptSecret, "prompt-secret", false, "Prompt interactively (hidden) for a replacement Entry Secret")
	f.BoolVarP(&uf.generate, "generate", "g", false, "Generate a replacement Entry Secret inline (login or ssh-key)")
	f.BoolVar(&uf.secretStdin, "secret-stdin", false, "Read replacement Entry Secret from standard input")
	f.BoolVar(&uf.passwordStdin, "password-stdin", false, "Read Master Password from standard input (use --secret-stdin for a replacement Entry Secret)")
	bindCommonSecretFlags(f, &uf.secretFlags)
}

// updateSecretPlan is the Secret input of `nook update`, checked as far as it can be before the Entry's Kind is known.
type updateSecretPlan struct {
	f               *pflag.FlagSet
	flags           updateSecretFlags
	source          secretSource // sourceUnset keeps the current value
	expiresAt       *time.Time
	masterFromStdin bool
}

// planUpdateSecret checks the Secret options that do not depend on the Entry's Kind, before the Vault is unlocked.
func planUpdateSecret(f *pflag.FlagSet, uf updateSecretFlags, now time.Time) (updateSecretPlan, error) {
	if f.Changed("scope") && uf.clearScopes {
		return updateSecretPlan{}, errors.New("cannot combine --scope and --clear-scopes")
	}
	if f.Changed("expires-at") && uf.clearExpires {
		return updateSecretPlan{}, errors.New("cannot combine --expires-at and --clear-expires")
	}
	// For an existing Entry, --password-stdin is the Master Password, as in every other command that takes a selector.
	if uf.passwordStdin && uf.masterPasswordStdin {
		return updateSecretPlan{}, errors.New("--password-stdin and --master-password-stdin both read the Master Password; use --secret-stdin for a replacement Entry Secret")
	}
	source, err := uf.chooseSource(f, uf.promptPassword || uf.promptSecret, uf.secretStdin)
	if err != nil {
		return updateSecretPlan{}, err
	}
	if err := uf.checkGenerateOptions(f); err != nil {
		return updateSecretPlan{}, err
	}
	if (uf.promptPassphrase || uf.passphraseStdin) && source == sourceUnset {
		return updateSecretPlan{}, errors.New("updating an SSH key passphrase requires supplying or generating a private key")
	}

	plan := updateSecretPlan{
		f:               f,
		flags:           uf,
		source:          source,
		masterFromStdin: uf.passwordStdin || uf.masterPasswordStdin,
	}
	if f.Changed("expires-at") {
		expiresAt, err := parseExpiresAt(uf.expiresAt, now)
		if err != nil {
			return updateSecretPlan{}, err
		}
		plan.expiresAt = &expiresAt
	}
	return plan, nil
}

// changesSecret reports whether the options ask for any change to the Secret.
func (p updateSecretPlan) changesSecret() bool {
	return p.source != sourceUnset || p.f.Changed("notes") || p.hasAPITokenOptions()
}

func (p updateSecretPlan) hasAPITokenOptions() bool {
	return p.f.Changed("scope") || p.flags.clearScopes || p.f.Changed("expires-at") || p.flags.clearExpires
}

// acquire checks the options against the Entry's kind, then reads, prompts for, or arranges to generate what changes.
// UpdateEntry wipes the returned input's buffers.
func (p updateSecretPlan) acquire(ctx context.Context, kind secret.Kind, stdin io.Reader, prompter SecretPrompter) (app.UpdateSecretInput, error) {
	plan, err := p.flags.planForKind(p.f, kind, p.source, p.hasAPITokenOptions())
	if err != nil {
		return nil, err
	}
	var notes *string
	if p.f.Changed("notes") {
		notes = new(p.flags.notes)
	}

	switch kind {
	case secret.KindLogin:
		loginIn := &app.UpdateLoginInput{Notes: notes}
		if p.source != sourceUnset {
			loginIn.NewPassword, err = plan.acquireLoginPassword(ctx, stdin, prompter, "Enter New Login Password: ")
			if err != nil {
				return nil, err
			}
		}
		return loginIn, nil

	case secret.KindSecureNote:
		content, err := plan.acquireMultiLineValue(ctx, stdin, prompter, multiLineNotePrompt)
		if err != nil {
			return nil, err
		}
		return app.SecretChange{Change: secret.SecureNoteChange{NewContent: content}}, nil

	case secret.KindAPIToken:
		tokChange := secret.APITokenChange{Notes: notes, ExpiresAt: p.expiresAt, ClearExpiresAt: p.flags.clearExpires}
		if p.f.Changed("scope") {
			tokChange.Scopes = new(slices.Clone(p.flags.scopes))
		} else if p.flags.clearScopes {
			tokChange.Scopes = new([]string{})
		}
		if p.source != sourceUnset {
			tokChange.NewToken, err = plan.acquireAPIToken(ctx, stdin, prompter, "Enter New API Token: ")
			if err != nil {
				return nil, err
			}
		}
		return app.SecretChange{Change: tokChange}, nil

	case secret.KindSSHKey:
		sshIn := &app.UpdateSSHKeyInput{Notes: notes}
		if p.source != sourceUnset {
			sshIn.NewKey, err = plan.acquireSSHKeySource(ctx, stdin, prompter)
			if err != nil {
				return nil, err
			}
		}
		return sshIn, nil

	default:
		return nil, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, kind)
	}
}
