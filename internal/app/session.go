package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

var errNilSession = errors.New("unlocked vault session is required")

// VaultSession is the active, unlocked capability through which callers operate on a Vault's Entries
// and Key Slots without exposing raw key material, persistence mechanics, or unlock mechanics.
// It is safe for concurrent use, including concurrent Close() from an idle auto-lock timer.
type VaultSession struct {
	mu            sync.RWMutex
	closed        bool
	store         SessionStore
	cipher        EntryCipher
	sshCodec      SSHKeyCodec
	identityFiles IdentityFileWriter
	entropy       io.Reader
	clock         Clock
}

// Close zeroes in-memory HKDF subkeys and releases the underlying Vault persistence session.
func (s *VaultSession) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.cipher != nil {
		s.cipher.Zero()
	}
	if s.store != nil {
		return s.store.Close()
	}
	return nil
}

// rlockReady validates ctx and session configuration, then acquires a read lock ensuring the session is still open.
// When rlockReady returns nil, the caller holds s.mu.RLock() and must call s.mu.RUnlock().
func (s *VaultSession) rlockReady(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.store == nil || s.cipher == nil {
		return errNilSession
	}
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return ErrSessionClosed
	}
	return nil
}

// ResolveActiveEntry resolves selector against Entry Metadata only (no Secret is decrypted)
// and verifies the matched Entry is Active. Callers can pass the returned Metadata.ID to UpdateEntry
// to avoid a second full-Vault Metadata scan.
func (s *VaultSession) ResolveActiveEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	if err := s.rlockReady(ctx); err != nil {
		return entry.Metadata{}, err
	}
	defer s.mu.RUnlock()

	if strings.TrimSpace(selector) == "" {
		return entry.Metadata{}, entry.ErrEmptySelector
	}
	metas, err := s.listMetadataLocked(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	matched, err := entry.ResolveMetadataSelector(metas, selector)
	if err != nil {
		return entry.Metadata{}, err
	}
	if err := matched.EnsureActive(); err != nil {
		return entry.Metadata{}, err
	}
	return matched, nil
}

func (s *VaultSession) openMetadataRowsLocked(rows []MetadataCiphertext) ([]entry.Metadata, error) {
	items := make([]entry.Metadata, 0, len(rows))
	for _, row := range rows {
		meta, err := s.cipher.OpenMetadata(row.EntryID, row.Ciphertext)
		if err != nil {
			return nil, err
		}
		items = append(items, meta)
	}
	return items, nil
}

func (s *VaultSession) listMetadataLocked(ctx context.Context) ([]entry.Metadata, error) {
	rows, err := s.store.ListMetadataCiphertexts(ctx)
	if err != nil {
		return nil, err
	}
	return s.openMetadataRowsLocked(rows)
}

func (s *VaultSession) listMetadataTxLocked(ctx context.Context, tx EntryWriteTx) ([]entry.Metadata, error) {
	rows, err := tx.ListMetadataCiphertexts(ctx)
	if err != nil {
		return nil, err
	}
	return s.openMetadataRowsLocked(rows)
}

func (s *VaultSession) loadMetadataByIDLocked(ctx context.Context, entryID id.UUID) (entry.Metadata, error) {
	blob, err := s.store.LoadMetadataCiphertext(ctx, entryID)
	if err != nil {
		return entry.Metadata{}, translateEntryNotFound(entryID, err)
	}
	return s.cipher.OpenMetadata(entryID, blob)
}

func (s *VaultSession) loadMetadataTxLocked(ctx context.Context, tx EntryWriteTx, entryID id.UUID) (entry.Metadata, error) {
	blob, err := tx.LoadMetadataCiphertext(ctx, entryID)
	if err != nil {
		return entry.Metadata{}, translateEntryNotFound(entryID, err)
	}
	return s.cipher.OpenMetadata(entryID, blob)
}

func (s *VaultSession) loadSecretLocked(ctx context.Context, entryID id.UUID) (secret.Value, error) {
	blob, err := s.store.LoadSecretCiphertext(ctx, entryID)
	if err != nil {
		return nil, translateEntryNotFound(entryID, err)
	}
	return s.cipher.OpenSecret(entryID, blob)
}

func (s *VaultSession) loadSecretTxLocked(ctx context.Context, tx EntryWriteTx, entryID id.UUID) (secret.Value, error) {
	blob, err := tx.LoadSecretCiphertext(ctx, entryID)
	if err != nil {
		return nil, translateEntryNotFound(entryID, err)
	}
	return s.cipher.OpenSecret(entryID, blob)
}

// resolveReadableMetadataLocked resolves an Entry selector against Entry Metadata only (no Secret is decrypted)
// and enforces the secret-readability rule (Active and Archived allowed, Trashed rejected).
func (s *VaultSession) resolveReadableMetadataLocked(ctx context.Context, selector string) (entry.Metadata, error) {
	if strings.TrimSpace(selector) == "" {
		return entry.Metadata{}, entry.ErrEmptySelector
	}
	metas, err := s.listMetadataLocked(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	matchedMeta, err := entry.ResolveMetadataSelector(metas, selector)
	if err != nil {
		return entry.Metadata{}, err
	}
	if err := matchedMeta.EnsureSecretReadable(); err != nil {
		return entry.Metadata{}, err
	}
	return matchedMeta, nil
}

// loadEntryLocked decrypts the single Secret belonging to meta and rehydrates the Entry (callers must invoke Entry.Zero()).
func (s *VaultSession) loadEntryLocked(ctx context.Context, meta entry.Metadata) (*entry.Entry, error) {
	sec, err := s.loadSecretLocked(ctx, meta.ID)
	if err != nil {
		return nil, err
	}
	rehydrated, err := entry.Rehydrate(meta, sec)
	if err != nil {
		sec.Zero()
		return nil, err
	}
	return rehydrated, nil
}

func translateEntryNotFound(entryID id.UUID, err error) error {
	if errors.Is(err, ErrCiphertextNotFound) {
		return fmt.Errorf("%w: %s", entry.ErrEntryNotFound, entryID.String())
	}
	return err
}
