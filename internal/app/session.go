package app

import (
	"context"
	"io"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// VaultSession is the active, unlocked capability through which callers operate on a Vault's Entries
// and Key Slots without exposing raw key material, persistence mechanics, or unlock mechanics.
// It is safe for concurrent use, including concurrent Close() from an idle auto-lock timer.
type VaultSession struct {
	// Embedded so actions that still lock by hand share the one lock and closed flag with read scopes.
	*unlockedVault
	sshCodec      SSHKeyCodec
	identityFiles IdentityFileWriter
	entropy       io.Reader
	clock         Clock
}

// Close zeroes in-memory HKDF subkeys and releases the underlying Vault persistence session.
func (s *VaultSession) Close() error {
	return s.unlocked().close()
}

// unlocked returns the session's guarded Vault, or nil for a nil session.
func (s *VaultSession) unlocked() *unlockedVault {
	if s == nil {
		return nil
	}
	return s.unlockedVault
}

// read runs fn in a read scope on the session's Vault. A nil session reports an error without running fn.
func (s *VaultSession) read[T any](ctx context.Context, fn func(r vaultReader) (T, error)) (T, error) {
	return s.unlocked().read(ctx, fn)
}

// write runs fn in a write scope on the session's Vault. A nil session reports an error without running fn.
func (s *VaultSession) write[T any](ctx context.Context, fn func(w vaultWriter) (T, error)) (T, error) {
	return s.unlocked().write(ctx, fn)
}

// resolveReadable resolves selector against Entry Metadata only (no Secret is decrypted)
// and enforces the secret-readability rule (Active and Archived allowed, Trashed rejected).
func resolveReadable(ctx context.Context, r entryReader, selector string) (entry.Metadata, error) {
	metas, err := r.ListMetadata(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	matched, err := entry.ResolveMetadataSelector(metas, selector)
	if err != nil {
		return entry.Metadata{}, err
	}
	if err := matched.EnsureSecretReadable(); err != nil {
		return entry.Metadata{}, err
	}
	return matched, nil
}

// rlockReady acquires the session's read lock for an action that has not moved to a scope.
// When it returns nil, the caller must call s.mu.RUnlock().
func (s *VaultSession) rlockReady(ctx context.Context) error {
	return s.unlocked().acquire(ctx)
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

func (s *VaultSession) openerLocked(rows EntryCiphertextReader) entryOpener {
	return entryOpener{rows: rows, cipher: s.cipher}
}

func (s *VaultSession) listMetadataLocked(ctx context.Context) ([]entry.Metadata, error) {
	return s.openerLocked(s.store).ListMetadata(ctx)
}

func (s *VaultSession) listMetadataTxLocked(ctx context.Context, tx EntryWriteTx) ([]entry.Metadata, error) {
	return s.openerLocked(tx).ListMetadata(ctx)
}

func (s *VaultSession) loadMetadataByIDLocked(ctx context.Context, entryID id.UUID) (entry.Metadata, error) {
	return s.openerLocked(s.store).LoadMetadata(ctx, entryID)
}

func (s *VaultSession) loadMetadataTxLocked(ctx context.Context, tx EntryWriteTx, entryID id.UUID) (entry.Metadata, error) {
	return s.openerLocked(tx).LoadMetadata(ctx, entryID)
}

func (s *VaultSession) loadSecretTxLocked(ctx context.Context, tx EntryWriteTx, entryID id.UUID) (secret.Value, error) {
	return s.openerLocked(tx).loadSecret(ctx, entryID)
}
