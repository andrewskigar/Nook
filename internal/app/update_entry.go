package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// ErrNoUpdateFields reports that an UpdateEntry request did not specify any field to modify.
var ErrNoUpdateFields = errors.New("at least one field must be specified to update an entry")

// UpdateSecretInput is a partial modification of an Entry's typed Secret: either a port-backed source input
// (*UpdateLoginInput, *UpdateSSHKeyInput) or a pure-domain SecretChange (e.g., secret.SecureNoteChange or
// secret.APITokenChange). One that sets nothing counts as absent.
type UpdateSecretInput interface {
	kind() secret.Kind
	hasChanges() bool
	buildChange(acq acquirers) (secret.Change, error)
	zeroSecrets()
}

// SecretChange adapts any pure-domain secret.Change (such as secret.SecureNoteChange or secret.APITokenChange)
// as an UpdateSecretInput. UpdateEntry owns and zeroes Change's buffers.
type SecretChange struct {
	Change secret.Change
}

func (c SecretChange) kind() secret.Kind {
	if c.Change == nil {
		return ""
	}
	return c.Change.Kind()
}

func (c SecretChange) hasChanges() bool {
	return c.Change != nil && !c.Change.IsEmpty()
}

func (c SecretChange) buildChange(acquirers) (secret.Change, error) {
	return c.Change, nil
}

func (c SecretChange) zeroSecrets() {
	if c.Change != nil {
		c.Change.Zero()
	}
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

// UpdateEntryInput names an Active Entry and the changes wanted. Nil Metadata fields stay as they are.
type UpdateEntryInput struct {
	Selector   string
	Title      *string
	Username   *string
	PrimaryURL *string
	Tags       *[]string
	// RequestSecret, when set, supplies the Secret modification. UpdateEntry calls it at most once, after it has found
	// the target and checked that the update is allowed, so it may prompt the user. It may return nil for no Secret
	// change. UpdateEntry owns and wipes what it returns, even alongside an error.
	RequestSecret func(ctx context.Context, target entry.Metadata) (UpdateSecretInput, error)
}

// Validate reports whether the request names an Entry and asks for a change, before any Vault access.
func (in UpdateEntryInput) Validate() error {
	if !in.hasMetadataChanges() && in.RequestSecret == nil {
		return ErrNoUpdateFields
	}
	if strings.TrimSpace(in.Selector) == "" {
		return entry.ErrEmptySelector
	}
	return nil
}

func (in UpdateEntryInput) hasMetadataChanges() bool {
	return in.Title != nil || in.Username != nil || in.PrimaryURL != nil || in.Tags != nil
}

func (in UpdateEntryInput) metadataParams(now time.Time) entry.MetadataUpdateParams {
	return entry.MetadataUpdateParams{
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Now:        now,
	}
}

// UpdateEntry applies a partial update to an Active Entry. It finds the target and checks everything it can before
// asking for a new Secret, then re-checks the target and saves inside one write transaction, so it never resurrects a
// Purged Entry or overwrites a concurrent change. Metadata-only updates do not decrypt the Secret.
func (s *VaultSession) UpdateEntry(ctx context.Context, in UpdateEntryInput) (entry.Metadata, error) {
	if err := in.Validate(); err != nil {
		return entry.Metadata{}, err
	}
	target, err := s.read(ctx, func(r VaultReader) (entry.Metadata, error) {
		return s.findUpdateTarget(ctx, r, in)
	})
	if err != nil {
		return entry.Metadata{}, err
	}

	var secretIn UpdateSecretInput
	if in.RequestSecret != nil {
		secretIn, err = in.RequestSecret(ctx, target)
		if secretIn != nil {
			defer secretIn.zeroSecrets()
		}
		if err != nil {
			return entry.Metadata{}, err
		}
	}
	if secretIn == nil || !secretIn.hasChanges() {
		if !in.hasMetadataChanges() {
			return entry.Metadata{}, ErrNoUpdateFields
		}
		return s.write(ctx, func(w VaultWriter) (entry.Metadata, error) {
			return s.commitMetadataUpdate(ctx, w, target.ID, in)
		})
	}

	if secretIn.kind() != target.Kind {
		return entry.Metadata{}, fmt.Errorf("%w: %s update cannot apply to a %s entry", entry.ErrKindMismatch, secretIn.kind(), target.Kind)
	}
	// Building the change may ask the user for an SSH key passphrase, so it runs outside any scope.
	change, err := secretIn.buildChange(acquirers{entropy: s.entropy, sshCodec: s.sshCodec})
	if err != nil {
		return entry.Metadata{}, err
	}
	defer change.Zero()
	return s.write(ctx, func(w VaultWriter) (entry.Metadata, error) {
		return s.commitSecretUpdate(ctx, w, target.ID, in, change)
	})
}

// findUpdateTarget resolves the Entry to update and tries the Metadata changes on a copy, so that an inactive Entry
// or a rejected change is reported before the user is asked for a Secret.
func (s *VaultSession) findUpdateTarget(ctx context.Context, r VaultReader, in UpdateEntryInput) (entry.Metadata, error) {
	metas, err := r.ListMetadata(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	target, err := entry.ResolveMetadataSelector(metas, in.Selector, entry.Metadata.EnsureActive)
	if err != nil {
		return entry.Metadata{}, err
	}
	trial := target
	if err := trial.Update(in.metadataParams(s.clock.Now().UTC())); err != nil {
		return entry.Metadata{}, err
	}
	return target, nil
}

func (s *VaultSession) commitMetadataUpdate(ctx context.Context, w VaultWriter, entryID id.UUID, in UpdateEntryInput) (entry.Metadata, error) {
	meta, err := w.LoadMetadata(ctx, entryID)
	if err != nil {
		return entry.Metadata{}, err
	}
	if err := meta.Update(in.metadataParams(s.clock.Now().UTC())); err != nil {
		return entry.Metadata{}, err
	}
	return meta, w.SaveMetadata(ctx, meta)
}

func (s *VaultSession) commitSecretUpdate(
	ctx context.Context,
	w VaultWriter,
	entryID id.UUID,
	in UpdateEntryInput,
	change secret.Change,
) (entry.Metadata, error) {
	meta, err := w.LoadMetadata(ctx, entryID)
	if err != nil {
		return entry.Metadata{}, err
	}
	// The Entry may have been Archived or Trashed while the user was typing: check before decrypting its Secret.
	if err := meta.EnsureActive(); err != nil {
		return entry.Metadata{}, err
	}
	e, err := w.OpenEntry(ctx, meta)
	if err != nil {
		return entry.Metadata{}, err
	}
	defer e.Zero()
	if err := e.Update(entry.UpdateParams{
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Secret:     change,
		Now:        s.clock.Now().UTC(),
	}); err != nil {
		return entry.Metadata{}, err
	}
	return e.Metadata, w.SaveEntry(ctx, e)
}
