package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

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
// for use in UpdateEntryInput. UpdateEntry owns and zeroes Change's buffers.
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

// UpdateEntry resolves the target Active Entry (using an O(1) LoadMetadataCiphertext read when EntryID is set),
// rejects a Secret change of the wrong Kind before decrypting anything, applies the partial update inside an
// IMMEDIATE write transaction, and persists the Entry without resurrecting Purged Entries or clobbering concurrent changes.
func (s *VaultSession) UpdateEntry(ctx context.Context, in UpdateEntryInput) (entry.Metadata, error) {
	defer in.zeroSecrets()

	if err := s.rlockReady(ctx); err != nil {
		return entry.Metadata{}, err
	}
	if !in.hasChanges() {
		s.mu.RUnlock()
		return entry.Metadata{}, ErrNoUpdateFields
	}
	if in.EntryID.IsZero() && strings.TrimSpace(in.Selector) == "" {
		s.mu.RUnlock()
		return entry.Metadata{}, entry.ErrEmptySelector
	}

	secretIn := in.secretChange()
	if secretIn == nil {
		defer s.mu.RUnlock()
		var updatedMeta entry.Metadata
		err := s.store.InEntryWriteTx(ctx, func(tx EntryWriteTx) error {
			matchedMeta, err := s.resolveUpdateTargetTxLocked(ctx, tx, in.EntryID, in.Selector)
			if err != nil {
				return err
			}
			if err := matchedMeta.EnsureActive(); err != nil {
				return err
			}
			if err := matchedMeta.Update(entry.MetadataUpdateParams{
				Title:      in.Title,
				Username:   in.Username,
				PrimaryURL: in.PrimaryURL,
				Tags:       in.Tags,
				Now:        s.clock.Now().UTC(),
			}); err != nil {
				return err
			}
			metaBlob, err := s.cipher.SealMetadata(matchedMeta)
			if err != nil {
				return err
			}
			if err := tx.UpdateMetadataCiphertext(ctx, matchedMeta.ID, metaBlob); err != nil {
				return translateEntryNotFound(matchedMeta.ID, err)
			}
			updatedMeta = matchedMeta
			return nil
		})
		if err != nil {
			return entry.Metadata{}, err
		}
		return updatedMeta, nil
	}

	// Preflight check under read lock before building the Secret change (which may invoke an interactive
	// SSH passphrase callback and therefore must never hold s.mu or a SQLite write lock).
	preflightMeta, err := s.resolveUpdateTargetLocked(ctx, in.EntryID, in.Selector)
	entropy := s.entropy
	sshCodec := s.sshCodec
	clock := s.clock
	s.mu.RUnlock()
	if err != nil {
		return entry.Metadata{}, err
	}
	if err := preflightMeta.EnsureActive(); err != nil {
		return entry.Metadata{}, err
	}
	if secretIn.kind() != preflightMeta.Kind {
		return entry.Metadata{}, fmt.Errorf("%w: %s update cannot apply to a %s entry", entry.ErrKindMismatch, secretIn.kind(), preflightMeta.Kind)
	}

	change, err := secretIn.buildChange(acquirers{entropy: entropy, sshCodec: sshCodec})
	if err != nil {
		return entry.Metadata{}, err
	}
	params := entry.UpdateParams{
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Secret:     change,
	}
	paramsOwned := true
	defer func() {
		if paramsOwned {
			params.Zero()
		}
	}()

	if err := s.rlockReady(ctx); err != nil {
		return entry.Metadata{}, err
	}
	defer s.mu.RUnlock()

	var updatedMeta entry.Metadata
	err = s.store.InEntryWriteTx(ctx, func(tx EntryWriteTx) error {
		freshMeta, err := s.loadMetadataTxLocked(ctx, tx, preflightMeta.ID)
		if err != nil {
			return err
		}
		if err := freshMeta.EnsureActive(); err != nil {
			return err
		}
		if secretIn.kind() != freshMeta.Kind {
			return fmt.Errorf("%w: %s update cannot apply to a %s entry", entry.ErrKindMismatch, secretIn.kind(), freshMeta.Kind)
		}

		sec, err := s.loadSecretTxLocked(ctx, tx, freshMeta.ID)
		if err != nil {
			return err
		}
		rehydrated, err := entry.Rehydrate(freshMeta, sec)
		if err != nil {
			return err
		}
		defer rehydrated.Zero()

		params.Now = clock.Now().UTC()
		paramsOwned = false
		if err := rehydrated.Update(params); err != nil {
			return err
		}

		metaBlob, err := s.cipher.SealMetadata(rehydrated.Metadata)
		if err != nil {
			return err
		}
		secretBlob, err := s.cipher.SealSecret(rehydrated.Metadata.ID, rehydrated.Secret)
		if err != nil {
			return err
		}
		if err := tx.UpdateEntryCiphertexts(ctx, rehydrated.Metadata.ID, metaBlob, secretBlob); err != nil {
			return translateEntryNotFound(rehydrated.Metadata.ID, err)
		}
		updatedMeta = rehydrated.Metadata
		return nil
	})
	if err != nil {
		return entry.Metadata{}, err
	}

	return updatedMeta, nil
}

func (s *VaultSession) resolveUpdateTargetLocked(ctx context.Context, entryID id.UUID, selector string) (entry.Metadata, error) {
	if !entryID.IsZero() {
		return s.loadMetadataByIDLocked(ctx, entryID)
	}
	metas, err := s.listMetadataLocked(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	return entry.ResolveMetadataSelector(metas, selector)
}

func (s *VaultSession) resolveUpdateTargetTxLocked(ctx context.Context, tx EntryWriteTx, entryID id.UUID, selector string) (entry.Metadata, error) {
	if !entryID.IsZero() {
		return s.loadMetadataTxLocked(ctx, tx, entryID)
	}
	metas, err := s.listMetadataTxLocked(ctx, tx)
	if err != nil {
		return entry.Metadata{}, err
	}
	return entry.ResolveMetadataSelector(metas, selector)
}
