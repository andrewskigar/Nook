package app

import (
	"context"
	"io"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

// VaultSession is the active, unlocked capability through which callers operate on a Vault's Entries
// and Key Slots without exposing raw key material, persistence mechanics, or unlock mechanics.
// It is safe for concurrent use, including concurrent Close() from an idle auto-lock timer.
type VaultSession struct {
	vault         *unlockedVault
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
	return s.vault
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
