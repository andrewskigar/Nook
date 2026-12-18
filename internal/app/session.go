package app

import (
	"context"
	"errors"
	"io"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
)

var errNilSession = errors.New("unlocked vault session is required")

// VaultSession is the active, unlocked capability through which callers operate on a Vault's Entries
// and Key Slots without exposing raw key material, persistence mechanics, or unlock mechanics.
// It is safe for concurrent use, including concurrent Close() from an idle auto-lock timer.
type VaultSession struct {
	vault         UnlockedVault
	sshCodec      SSHKeyCodec
	identityFiles IdentityFileWriter
	entropy       io.Reader
	clock         Clock
}

// Close zeroes in-memory HKDF subkeys and releases the underlying Vault file.
func (s *VaultSession) Close() error {
	if s == nil || s.vault == nil {
		return nil
	}
	return s.vault.Close()
}

// unlocked returns the session's Vault, or errNilSession for a nil session.
func (s *VaultSession) unlocked(ctx context.Context) (UnlockedVault, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.vault == nil {
		return nil, errNilSession
	}
	return s.vault, nil
}

// read runs fn in a read scope on the session's Vault. A nil session reports an error without running fn.
func (s *VaultSession) read[T any](ctx context.Context, fn func(r VaultReader) (T, error)) (T, error) {
	var out T
	v, err := s.unlocked(ctx)
	if err != nil {
		return out, err
	}
	err = v.Read(ctx, func(r VaultReader) error {
		var err error
		out, err = fn(r)
		return err
	})
	return out, err
}

// write runs fn in a write scope on the session's Vault. A nil session reports an error without running fn.
// Nothing fn returns survives a rolled-back write.
func (s *VaultSession) write[T any](ctx context.Context, fn func(w VaultWriter) (T, error)) (T, error) {
	var out, zero T
	v, err := s.unlocked(ctx)
	if err != nil {
		return zero, err
	}
	if err := v.Write(ctx, func(w VaultWriter) error {
		var err error
		out, err = fn(w)
		return err
	}); err != nil {
		return zero, err
	}
	return out, nil
}

// check reports why a scope could not start now, so an action can fail before asking the user anything.
func (s *VaultSession) check(ctx context.Context) error {
	v, err := s.unlocked(ctx)
	if err != nil {
		return err
	}
	return v.Check(ctx)
}

// removeKeySlot revokes a Key Slot. The Vault re-checks the last-slot lockout rule in its own transaction.
func (s *VaultSession) removeKeySlot(ctx context.Context, slotID id.UUID) error {
	v, err := s.unlocked(ctx)
	if err != nil {
		return err
	}
	return v.RemoveKeySlot(ctx, slotID)
}

// resolveReadable resolves selector against Entry Metadata only (no Secret is decrypted)
// and enforces the secret-readability rule (Active and Archived allowed, Trashed rejected).
func resolveReadable(ctx context.Context, r EntryReader, selector string) (entry.Metadata, error) {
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
