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

var (
	// ErrNoUpdateFields reports that an UpdateEntry request did not specify any field to modify.
	ErrNoUpdateFields = errors.New("at least one field must be specified to update an entry")

	// ErrPurgeAborted reports that the user declined interactive Purge confirmation.
	ErrPurgeAborted = errors.New("purge aborted by user")
)

// AddSecretInput is the typed Secret of a new Entry: exactly one of *AddLoginInput, *AddSecureNoteInput,
// *AddAPITokenInput, or *AddSSHKeyInput. Its type decides the Entry's Kind.
type AddSecretInput interface {
	buildSecret(acq acquirers) (secret.Value, error)
	zeroSecrets()
}

// AddLoginInput carries the password source and notes for a new Login Entry.
type AddLoginInput struct {
	Notes    string
	Password LoginPasswordSource
}

func (in *AddLoginInput) buildSecret(acq acquirers) (secret.Value, error) {
	var (
		src   LoginPasswordSource
		notes string
	)
	if in != nil {
		src, notes = in.Password, in.Notes
	}
	pw, err := acquireLoginPassword(acq.entropy, src)
	if err != nil {
		return nil, err
	}
	return secret.NewLogin(pw, notes)
}

func (in *AddLoginInput) zeroSecrets() {
	if in == nil || in.Password == nil {
		return
	}
	in.Password.zero()
}

// AddSecureNoteInput carries the multi-line content for a new Secure Note Entry.
type AddSecureNoteInput struct {
	Content *secret.Bytes
}

func (in *AddSecureNoteInput) buildSecret(acquirers) (secret.Value, error) {
	if in == nil {
		return secret.NewSecureNote(nil)
	}
	return secret.NewSecureNote(in.Content.Take())
}

func (in *AddSecureNoteInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.Content.Zero()
}

// AddAPITokenInput carries the token value, optional scopes, expiration timestamp, and notes for a new API Token Entry.
type AddAPITokenInput struct {
	Token     *secret.Bytes
	Scopes    []string
	ExpiresAt *time.Time
	Notes     string
}

func (in *AddAPITokenInput) buildSecret(acquirers) (secret.Value, error) {
	if in == nil {
		return secret.NewAPIToken(nil, nil, nil, "")
	}
	return secret.NewAPIToken(in.Token.Take(), in.Scopes, in.ExpiresAt, in.Notes)
}

func (in *AddAPITokenInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.Token.Zero()
}

// AddSSHKeyInput carries the SSH key source (generate or import) and notes for a new SSH Key Entry.
type AddSSHKeyInput struct {
	Source SSHKeySource
	Notes  string
}

func (in *AddSSHKeyInput) buildSecret(acq acquirers) (secret.Value, error) {
	var (
		src   SSHKeySource
		notes string
	)
	if in != nil {
		src, notes = in.Source, in.Notes
	}
	material, err := acquireSSHKeyMaterial(acq.sshCodec, src)
	if err != nil {
		return nil, err
	}
	return secret.NewSSHKey(material, notes)
}

func (in *AddSSHKeyInput) zeroSecrets() {
	if in == nil || in.Source == nil {
		return
	}
	in.Source.zero()
}

// AddEntryInput describes the Metadata and typed Secret of a new Entry.
type AddEntryInput struct {
	Title      string
	Username   string
	PrimaryURL string
	Tags       []string
	Secret     AddSecretInput
}

func (in *AddEntryInput) zeroSecrets() {
	if in == nil || in.Secret == nil {
		return
	}
	in.Secret.zeroSecrets()
}

// AddEntry constructs a validated Active Entry from the typed Secret input, encrypts and persists it,
// zeroes raw Secret buffers, and returns the persisted Entry Metadata.
func (s *VaultSession) AddEntry(ctx context.Context, in AddEntryInput) (entry.Metadata, error) {
	defer in.zeroSecrets()

	// Check readiness up front (without holding s.mu across interactive SSH passphrase prompts in buildSecret).
	if err := s.rlockReady(ctx); err != nil {
		return entry.Metadata{}, err
	}
	entropy := s.entropy
	sshCodec := s.sshCodec
	clock := s.clock
	s.mu.RUnlock()

	if in.Secret == nil {
		return entry.Metadata{}, entry.ErrMissingSecret
	}
	sec, err := in.Secret.buildSecret(acquirers{entropy: entropy, sshCodec: sshCodec})
	if err != nil {
		return entry.Metadata{}, err
	}

	now := clock.Now().UTC()
	eid, err := id.NewV7(now, entropy)
	if err != nil {
		sec.Zero()
		return entry.Metadata{}, err
	}

	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Secret:     sec,
		Now:        now,
	})
	if err != nil {
		return entry.Metadata{}, err
	}
	defer e.Zero()

	if err := s.rlockReady(ctx); err != nil {
		return entry.Metadata{}, err
	}
	defer s.mu.RUnlock()

	metaBlob, err := s.cipher.SealMetadata(e.Metadata)
	if err != nil {
		return entry.Metadata{}, err
	}
	secretBlob, err := s.cipher.SealSecret(e.Metadata.ID, e.Secret)
	if err != nil {
		return entry.Metadata{}, err
	}

	if err := s.store.InEntryWriteTx(ctx, func(tx EntryWriteTx) error {
		return tx.InsertEntryCiphertexts(ctx, e.Metadata.ID, metaBlob, secretBlob)
	}); err != nil {
		return entry.Metadata{}, err
	}

	return e.Metadata, nil
}

// GetEntry resolves a single Entry by UUIDv7, prefix, or Title against Entry Metadata only,
// then decrypts only that matched Entry's Secret. Callers must invoke Entry.Zero() when finished.
func (s *VaultSession) GetEntry(ctx context.Context, selector string) (*entry.Entry, error) {
	if err := s.rlockReady(ctx); err != nil {
		return nil, err
	}
	defer s.mu.RUnlock()

	matchedMeta, err := s.resolveReadableMetadataLocked(ctx, selector)
	if err != nil {
		return nil, err
	}

	return s.loadEntryLocked(ctx, matchedMeta)
}

// ListEntries loads Entry Metadata without decrypting any Secret ciphertexts and returns summaries matching filter.
func (s *VaultSession) ListEntries(ctx context.Context, filter entry.Filter) ([]entry.Metadata, error) {
	if err := s.rlockReady(ctx); err != nil {
		return nil, err
	}
	defer s.mu.RUnlock()

	if err := filter.Validate(); err != nil {
		return nil, err
	}

	metas, err := s.listMetadataLocked(ctx)
	if err != nil {
		return nil, err
	}

	return entry.FilterMetadata(metas, filter), nil
}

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

// ArchiveEntry transitions an Active Entry to Archived without decrypting its Secret.
func (s *VaultSession) ArchiveEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	return s.transitionEntry(ctx, selector, (*entry.Metadata).Archive)
}

// TrashEntry transitions an Active or Archived Entry to Trashed without decrypting its Secret.
func (s *VaultSession) TrashEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	return s.transitionEntry(ctx, selector, (*entry.Metadata).Trash)
}

// RestoreEntry transitions an Archived or Trashed Entry back to Active without decrypting its Secret.
func (s *VaultSession) RestoreEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	return s.transitionEntry(ctx, selector, (*entry.Metadata).Restore)
}

func (s *VaultSession) transitionEntry(
	ctx context.Context,
	selector string,
	transition func(meta *entry.Metadata, now time.Time) error,
) (entry.Metadata, error) {
	if err := s.rlockReady(ctx); err != nil {
		return entry.Metadata{}, err
	}
	defer s.mu.RUnlock()

	if strings.TrimSpace(selector) == "" {
		return entry.Metadata{}, entry.ErrEmptySelector
	}

	var matched entry.Metadata
	err := s.store.InEntryWriteTx(ctx, func(tx EntryWriteTx) error {
		metas, err := s.listMetadataTxLocked(ctx, tx)
		if err != nil {
			return err
		}
		candidate, err := entry.ResolveMetadataSelector(metas, selector)
		if err != nil {
			return err
		}
		if err := transition(&candidate, s.clock.Now().UTC()); err != nil {
			return err
		}
		metaBlob, err := s.cipher.SealMetadata(candidate)
		if err != nil {
			return err
		}
		if err := tx.UpdateMetadataCiphertext(ctx, candidate.ID, metaBlob); err != nil {
			return translateEntryNotFound(candidate.ID, err)
		}
		matched = candidate
		return nil
	})
	if err != nil {
		return entry.Metadata{}, err
	}
	return matched, nil
}

// PurgeEntriesInput targets either a single Trashed Entry via Selector or all Trashed Entries via AllTrashed.
type PurgeEntriesInput struct {
	Selector   string
	AllTrashed bool
	Confirm    func(targets []entry.Metadata) (bool, error)
}

// PurgeEntries validates that target Entries are in the Trashed state, optionally seeks confirmation,
// then re-verifies inside an IMMEDIATE write transaction before permanently removing them from the Vault.
func (s *VaultSession) PurgeEntries(ctx context.Context, in PurgeEntriesInput) ([]entry.Metadata, error) {
	if err := s.rlockReady(ctx); err != nil {
		return nil, err
	}
	sel := strings.TrimSpace(in.Selector)
	if in.AllTrashed && sel != "" {
		s.mu.RUnlock()
		return nil, errors.New("cannot specify both an Entry selector and all-trashed mode")
	}
	if !in.AllTrashed && sel == "" {
		s.mu.RUnlock()
		return nil, entry.ErrEmptySelector
	}

	metas, err := s.listMetadataLocked(ctx)
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	var targets []entry.Metadata
	if in.AllTrashed {
		targets = entry.FilterMetadata(metas, entry.Filter{Status: entry.StatusTrashed})
		if len(targets) == 0 {
			return nil, nil
		}
	} else {
		matched, err := entry.ResolveMetadataSelector(metas, sel)
		if err != nil {
			return nil, err
		}
		if err := matched.EnsurePurgeable(); err != nil {
			return nil, err
		}
		targets = []entry.Metadata{matched}
	}

	if in.Confirm != nil {
		ok, err := in.Confirm(targets)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrPurgeAborted
		}
	}

	if err := s.rlockReady(ctx); err != nil {
		return nil, err
	}
	defer s.mu.RUnlock()

	var purged []entry.Metadata
	err = s.store.InEntryWriteTx(ctx, func(tx EntryWriteTx) error {
		ids := make([]id.UUID, 0, len(targets))
		freshTargets := make([]entry.Metadata, 0, len(targets))
		for _, target := range targets {
			metaBlob, err := tx.LoadMetadataCiphertext(ctx, target.ID)
			if errors.Is(err, ErrCiphertextNotFound) {
				if in.AllTrashed {
					continue
				}
				return fmt.Errorf("%w: %s", entry.ErrEntryNotFound, target.ID.String())
			}
			if err != nil {
				return err
			}
			freshMeta, err := s.cipher.OpenMetadata(target.ID, metaBlob)
			if err != nil {
				return err
			}
			if err := freshMeta.EnsurePurgeable(); err != nil {
				return err
			}
			freshTargets = append(freshTargets, freshMeta)
			ids = append(ids, freshMeta.ID)
		}
		if len(ids) > 0 {
			if err := tx.DeleteEntryCiphertexts(ctx, ids); err != nil {
				return err
			}
		}
		purged = freshTargets
		return nil
	})
	if err != nil {
		return nil, err
	}
	return purged, nil
}
