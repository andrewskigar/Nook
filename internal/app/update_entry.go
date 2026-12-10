package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// ErrNoUpdateFields reports that an UpdateEntry request did not specify any field to modify.
var ErrNoUpdateFields = errors.New("at least one field must be specified to update an entry")

// UpdateEntry is the Usecase Action that partially modifies an Active Entry's Metadata and/or typed Secret.
type UpdateEntry struct {
	entropy  EntropySource
	clock    Clock
	sshCodec SSHKeyCodec
}

// UpdateEntryOption configures optional ports on UpdateEntry.
type UpdateEntryOption func(*UpdateEntry)

// WithUpdateEntrySSHCodec wires an SSHKeyCodec into UpdateEntry for generating and validating replacement SSH keys.
func WithUpdateEntrySSHCodec(codec SSHKeyCodec) UpdateEntryOption {
	return func(u *UpdateEntry) {
		u.sshCodec = codec
	}
}

// UpdateLoginInput carries optional partial modifications for a Login Secret.
type UpdateLoginInput struct {
	Notes       *string
	NewPassword LoginPasswordSource
}

func (in *UpdateLoginInput) hasChanges() bool {
	return in != nil && (in.Notes != nil || in.NewPassword != nil)
}

func (in *UpdateLoginInput) zeroSecrets() {
	if in == nil || in.NewPassword == nil {
		return
	}
	in.NewPassword.zero()
}

// UpdateSecureNoteInput carries optional replacement content for a Secure Note Secret.
type UpdateSecureNoteInput struct {
	NewContent *secret.Bytes
}

func (in *UpdateSecureNoteInput) hasChanges() bool {
	return in != nil && in.NewContent != nil
}

func (in *UpdateSecureNoteInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.NewContent.Zero()
}

// UpdateAPITokenInput carries optional partial modifications for an API Token Secret.
type UpdateAPITokenInput struct {
	NewToken       *secret.Bytes
	Scopes         *[]string
	ExpiresAt      *time.Time
	ClearExpiresAt bool
	Notes          *string
}

func (in *UpdateAPITokenInput) hasChanges() bool {
	return in != nil && (in.NewToken != nil || in.Scopes != nil || in.ExpiresAt != nil || in.ClearExpiresAt || in.Notes != nil)
}

func (in *UpdateAPITokenInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.NewToken.Zero()
}

// UpdateSSHKeyInput carries optional notes and an optional replacement key source for an SSH Key Secret.
type UpdateSSHKeyInput struct {
	NewKey SSHKeySource
	Notes  *string
}

func (in *UpdateSSHKeyInput) hasChanges() bool {
	return in != nil && (in.NewKey != nil || in.Notes != nil)
}

func (in *UpdateSSHKeyInput) zeroSecrets() {
	if in == nil || in.NewKey == nil {
		return
	}
	in.NewKey.zero()
}

// UpdateEntryInput specifies the selector and optional partial updates for an Active Entry.
type UpdateEntryInput struct {
	Selector   string
	Title      *string
	Username   *string
	PrimaryURL *string
	Tags       *[]string
	Login      *UpdateLoginInput
	SecureNote *UpdateSecureNoteInput
	APIToken   *UpdateAPITokenInput
	SSHKey     *UpdateSSHKeyInput
}

func (in UpdateEntryInput) hasChanges() bool {
	return in.Title != nil ||
		in.Username != nil ||
		in.PrimaryURL != nil ||
		in.Tags != nil ||
		in.Login.hasChanges() ||
		in.SecureNote.hasChanges() ||
		in.APIToken.hasChanges() ||
		in.SSHKey.hasChanges()
}

func (in *UpdateEntryInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.Login.zeroSecrets()
	in.SecureNote.zeroSecrets()
	in.APIToken.zeroSecrets()
	in.SSHKey.zeroSecrets()
}

func (in UpdateEntryInput) validateForKind(kind secret.Kind) error {
	if in.Login.hasChanges() && kind != secret.KindLogin {
		return fmt.Errorf("%w: login update fields are not valid for %q entry", entry.ErrKindMismatch, kind)
	}
	if in.SecureNote.hasChanges() && kind != secret.KindSecureNote {
		return fmt.Errorf("%w: secure note update fields are not valid for %q entry", entry.ErrKindMismatch, kind)
	}
	if in.APIToken.hasChanges() && kind != secret.KindAPIToken {
		return fmt.Errorf("%w: api token update fields are not valid for %q entry", entry.ErrKindMismatch, kind)
	}
	if in.SSHKey.hasChanges() && kind != secret.KindSSHKey {
		return fmt.Errorf("%w: ssh key update fields are not valid for %q entry", entry.ErrKindMismatch, kind)
	}
	if kind == secret.KindSecureNote && (in.Username != nil || in.PrimaryURL != nil) {
		return entry.ErrSecureNoteDisallowsCredentialMetadata
	}
	return nil
}

// UpdateEntryOutput reports the updated Entry Metadata without retaining raw Secret buffers in memory.
type UpdateEntryOutput struct {
	Metadata entry.Metadata
}

// NewUpdateEntry constructs an UpdateEntry Action bound to an EntropySource, Clock, and optional ports.
func NewUpdateEntry(entropy EntropySource, clock Clock, opts ...UpdateEntryOption) *UpdateEntry {
	if clock == nil {
		clock = SystemClock{}
	}
	u := &UpdateEntry{
		entropy: entropy,
		clock:   clock,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(u)
		}
	}
	return u
}

// Execute resolves the target Active Entry, validates kind compatibility, applies partial updates (including Rotation History), and persists the Entry.
func (a *UpdateEntry) Execute(ctx context.Context, session VaultSession, in UpdateEntryInput) (UpdateEntryOutput, error) {
	defer in.zeroSecrets()

	if err := ctx.Err(); err != nil {
		return UpdateEntryOutput{}, err
	}
	if session == nil {
		return UpdateEntryOutput{}, errors.New("unlocked vault session is required")
	}
	if !in.hasChanges() {
		return UpdateEntryOutput{}, ErrNoUpdateFields
	}

	metas, err := session.ListMetadata(ctx)
	if err != nil {
		return UpdateEntryOutput{}, err
	}

	matchedMeta, err := entry.ResolveMetadataSelector(metas, in.Selector)
	if err != nil {
		return UpdateEntryOutput{}, err
	}
	if matchedMeta.Status != entry.StatusActive {
		return UpdateEntryOutput{}, fmt.Errorf("%w: current status is %q", entry.ErrEntryNotActive, matchedMeta.Status)
	}
	if err := in.validateForKind(matchedMeta.Kind); err != nil {
		return UpdateEntryOutput{}, err
	}

	params := entry.UpdateParams{
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Now:        a.clock.Now().UTC(),
	}

	if in.Login.hasChanges() {
		var nextPw *secret.Bytes
		if in.Login.NewPassword != nil {
			nextPw, err = acquireLoginPassword(a.entropy, in.Login.NewPassword)
			if err != nil {
				return UpdateEntryOutput{}, err
			}
		}
		params.Login = &entry.LoginUpdate{
			Notes:       in.Login.Notes,
			NewPassword: nextPw,
		}
	}
	if in.SecureNote.hasChanges() {
		params.SecureNote = &entry.SecureNoteUpdate{
			NewContent: secret.TakeBytes(in.SecureNote.NewContent.CloneBytes()),
		}
	}
	if in.APIToken.hasChanges() {
		if in.APIToken.ExpiresAt != nil && in.APIToken.ClearExpiresAt {
			return UpdateEntryOutput{}, errors.New("cannot specify both expires_at and clear_expires_at")
		}
		var nextTok *secret.Bytes
		if in.APIToken.NewToken != nil {
			if in.APIToken.NewToken.Len() == 0 {
				return UpdateEntryOutput{}, secret.ErrEmptyAPIToken
			}
			nextTok = secret.TakeBytes(in.APIToken.NewToken.CloneBytes())
		}
		params.APIToken = &entry.APITokenUpdate{
			NewToken:       nextTok,
			Scopes:         in.APIToken.Scopes,
			ExpiresAt:      in.APIToken.ExpiresAt,
			ClearExpiresAt: in.APIToken.ClearExpiresAt,
			Notes:          in.APIToken.Notes,
		}
	}
	if in.SSHKey.hasChanges() {
		params.SSHKey = &entry.SSHKeyUpdate{Notes: in.SSHKey.Notes}
		if in.SSHKey.NewKey != nil {
			material, err := acquireSSHKeyMaterial(a.sshCodec, in.SSHKey.NewKey)
			if err != nil {
				return UpdateEntryOutput{}, err
			}
			params.SSHKey.Replacement = &material
		}
	}

	sec, err := session.LoadSecret(ctx, matchedMeta.ID)
	if err != nil {
		params.Zero()
		return UpdateEntryOutput{}, err
	}

	rehydrated, err := entry.Rehydrate(matchedMeta, sec)
	if err != nil {
		sec.Zero()
		params.Zero()
		return UpdateEntryOutput{}, err
	}
	defer rehydrated.Zero()

	if err := rehydrated.Update(params); err != nil {
		return UpdateEntryOutput{}, err
	}

	if err := session.SaveEntry(ctx, rehydrated); err != nil {
		return UpdateEntryOutput{}, err
	}

	return UpdateEntryOutput{
		Metadata: rehydrated.Metadata,
	}, nil
}
