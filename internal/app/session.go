package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

var errNilSession = errors.New("unlocked vault session is required")

// VaultSession is the active, unlocked capability through which callers operate on a Vault's Entries
// and Key Slots without exposing raw key material, persistence mechanics, or unlock mechanics.
type VaultSession struct {
	store         SessionStore
	sshCodec      SSHKeyCodec
	identityFiles IdentityFileWriter
	entropy       EntropySource
	clock         Clock
}

// Close zeroes in-memory HKDF subkeys and releases the underlying Vault persistence session.
func (s *VaultSession) Close() error {
	if s == nil || s.store == nil {
		return nil
	}
	return s.store.Close()
}

// ResolveActiveEntry resolves selector against Entry Metadata only (no Secret is decrypted)
// and verifies the matched Entry is Active. Callers can pass the returned Metadata.ID to UpdateEntry
// to avoid a second full-Vault Metadata scan.
func (s *VaultSession) ResolveActiveEntry(ctx context.Context, selector string) (entry.Metadata, error) {
	if err := ctx.Err(); err != nil {
		return entry.Metadata{}, err
	}
	if s == nil || s.store == nil {
		return entry.Metadata{}, errNilSession
	}

	metas, err := s.store.ListMetadata(ctx)
	if err != nil {
		return entry.Metadata{}, err
	}
	matched, err := entry.ResolveMetadataSelector(metas, selector)
	if err != nil {
		return entry.Metadata{}, err
	}
	if matched.Status != entry.StatusActive {
		return entry.Metadata{}, fmt.Errorf("%w: current status is %q", entry.ErrEntryNotActive, matched.Status)
	}
	return matched, nil
}

// resolveReadableMetadata resolves an Entry selector against Entry Metadata only (no Secret is decrypted)
// and enforces the secret-readability rule (Active and Archived allowed, Trashed rejected).
func (s *VaultSession) resolveReadableMetadata(ctx context.Context, selector string) (entry.Metadata, error) {
	metas, err := s.store.ListMetadata(ctx)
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

// loadEntry decrypts the single Secret belonging to meta and rehydrates the Entry (callers must invoke Entry.Zero()).
func (s *VaultSession) loadEntry(ctx context.Context, meta entry.Metadata) (*entry.Entry, error) {
	sec, err := s.store.LoadSecret(ctx, meta.ID)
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
