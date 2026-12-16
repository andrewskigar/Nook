package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// ErrNoUpdateFields reports that an UpdateEntry request did not specify any field to modify.
var ErrNoUpdateFields = errors.New("at least one field must be specified to update an entry")

// UpdateSecretInput is a partial modification of an Entry's typed Secret: exactly one of *UpdateLoginInput,
// *UpdateSecureNoteInput, *UpdateAPITokenInput, or *UpdateSSHKeyInput. One that sets nothing counts as absent.
type UpdateSecretInput interface {
	kind() secret.Kind
	hasChanges() bool
	buildChange(acq acquirers) (secret.Change, error)
	zeroSecrets()
}

// UpdateLoginInput carries optional partial modifications for a Login Secret.
type UpdateLoginInput struct {
	Notes       *string
	NewPassword LoginPasswordSource
}

func (*UpdateLoginInput) kind() secret.Kind { return secret.KindLogin }

func (in *UpdateLoginInput) hasChanges() bool {
	return in != nil && (in.Notes != nil || in.NewPassword != nil)
}

func (in *UpdateLoginInput) buildChange(acq acquirers) (secret.Change, error) {
	change := secret.LoginChange{Notes: in.Notes}
	if in.NewPassword != nil {
		pw, err := acquireLoginPassword(acq.entropy, in.NewPassword)
		if err != nil {
			return nil, err
		}
		change.NewPassword = pw
	}
	return change, nil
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

func (*UpdateSecureNoteInput) kind() secret.Kind { return secret.KindSecureNote }

func (in *UpdateSecureNoteInput) hasChanges() bool {
	return in != nil && in.NewContent != nil
}

func (in *UpdateSecureNoteInput) buildChange(acquirers) (secret.Change, error) {
	return secret.SecureNoteChange{NewContent: cloneSecret(in.NewContent)}, nil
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

func (*UpdateAPITokenInput) kind() secret.Kind { return secret.KindAPIToken }

func (in *UpdateAPITokenInput) hasChanges() bool {
	return in != nil && (in.NewToken != nil || in.Scopes != nil || in.ExpiresAt != nil || in.ClearExpiresAt || in.Notes != nil)
}

func (in *UpdateAPITokenInput) buildChange(acquirers) (secret.Change, error) {
	return secret.APITokenChange{
		NewToken:       cloneSecret(in.NewToken),
		Scopes:         in.Scopes,
		ExpiresAt:      in.ExpiresAt,
		ClearExpiresAt: in.ClearExpiresAt,
		Notes:          in.Notes,
	}, nil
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

func (*UpdateSSHKeyInput) kind() secret.Kind { return secret.KindSSHKey }

func (in *UpdateSSHKeyInput) hasChanges() bool {
	return in != nil && (in.NewKey != nil || in.Notes != nil)
}

func (in *UpdateSSHKeyInput) buildChange(acq acquirers) (secret.Change, error) {
	change := secret.SSHKeyChange{Notes: in.Notes}
	if in.NewKey != nil {
		material, err := acquireSSHKeyMaterial(acq.sshCodec, in.NewKey)
		if err != nil {
			return nil, err
		}
		change.NewMaterial = &material
	}
	return change, nil
}

func (in *UpdateSSHKeyInput) zeroSecrets() {
	if in == nil || in.NewKey == nil {
		return
	}
	in.NewKey.zero()
}

// UpdateEntryInput specifies the target Entry (by Selector, or by pre-resolved EntryID from ResolveActiveEntry)
// and optional partial updates for an Active Entry.
type UpdateEntryInput struct {
	EntryID    id.UUID
	Selector   string
	Title      *string
	Username   *string
	PrimaryURL *string
	Tags       *[]string
	Secret     UpdateSecretInput
}

// secretChange returns the Secret input when it modifies something, or nil.
func (in UpdateEntryInput) secretChange() UpdateSecretInput {
	if in.Secret == nil || !in.Secret.hasChanges() {
		return nil
	}
	return in.Secret
}

func (in UpdateEntryInput) hasChanges() bool {
	return in.Title != nil || in.Username != nil || in.PrimaryURL != nil || in.Tags != nil || in.secretChange() != nil
}

func (in *UpdateEntryInput) zeroSecrets() {
	if in == nil || in.Secret == nil {
		return
	}
	in.Secret.zeroSecrets()
}

// UpdateEntryOutput reports the updated Entry Metadata without retaining raw Secret buffers in memory.
type UpdateEntryOutput struct {
	Metadata entry.Metadata
}

// UpdateEntry resolves the target Active Entry (using an O(1) LoadMetadata read when EntryID is set),
// rejects a Secret change of the wrong Kind before decrypting anything, applies the partial update,
// and persists the Entry.
func (s *VaultSession) UpdateEntry(ctx context.Context, in UpdateEntryInput) (UpdateEntryOutput, error) {
	defer in.zeroSecrets()

	if err := ctx.Err(); err != nil {
		return UpdateEntryOutput{}, err
	}
	if s == nil || s.store == nil {
		return UpdateEntryOutput{}, errNilSession
	}
	if !in.hasChanges() {
		return UpdateEntryOutput{}, ErrNoUpdateFields
	}

	var (
		matchedMeta entry.Metadata
		err         error
	)
	if !in.EntryID.IsZero() {
		matchedMeta, err = s.store.LoadMetadata(ctx, in.EntryID)
		if err != nil {
			return UpdateEntryOutput{}, err
		}
	} else {
		metas, err := s.store.ListMetadata(ctx)
		if err != nil {
			return UpdateEntryOutput{}, err
		}
		matchedMeta, err = entry.ResolveMetadataSelector(metas, in.Selector)
		if err != nil {
			return UpdateEntryOutput{}, err
		}
	}
	if matchedMeta.Status != entry.StatusActive {
		return UpdateEntryOutput{}, fmt.Errorf("%w: current status is %q", entry.ErrEntryNotActive, matchedMeta.Status)
	}

	now := s.clock.Now().UTC()
	secretIn := in.secretChange()
	if secretIn == nil {
		if err := matchedMeta.Update(entry.MetadataUpdateParams{
			Title:      in.Title,
			Username:   in.Username,
			PrimaryURL: in.PrimaryURL,
			Tags:       in.Tags,
			Now:        now,
		}); err != nil {
			return UpdateEntryOutput{}, err
		}
		if err := s.store.SaveMetadata(ctx, matchedMeta); err != nil {
			return UpdateEntryOutput{}, err
		}
		return UpdateEntryOutput{
			Metadata: matchedMeta,
		}, nil
	}

	if secretIn.kind() != matchedMeta.Kind {
		return UpdateEntryOutput{}, fmt.Errorf("%w: %s update cannot apply to a %s entry", entry.ErrKindMismatch, secretIn.kind(), matchedMeta.Kind)
	}
	change, err := secretIn.buildChange(acquirers{entropy: s.entropy, sshCodec: s.sshCodec})
	if err != nil {
		return UpdateEntryOutput{}, err
	}

	params := entry.UpdateParams{
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Secret:     change,
		Now:        now,
	}

	sec, err := s.store.LoadSecret(ctx, matchedMeta.ID)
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
	if err := s.store.SaveEntry(ctx, rehydrated); err != nil {
		return UpdateEntryOutput{}, err
	}

	return UpdateEntryOutput{
		Metadata: rehydrated.Metadata,
	}, nil
}
