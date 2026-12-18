package app

import (
	"context"
	"errors"
	"io"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

var (
	// ErrSessionClosed reports an operation attempted on a closed VaultSession or UnlockedVault.
	ErrSessionClosed = errors.New("vault session is closed")

	errNilSession = errors.New("unlocked vault session is required")
)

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

// EntryReader reads Entries inside any scope of an UnlockedVault.
type EntryReader interface {
	// ListMetadata decrypts every Entry's Metadata and no Secret.
	ListMetadata(ctx context.Context) ([]entry.Metadata, error)
	// LoadMetadata decrypts one Entry's Metadata, reporting entry.ErrEntryNotFound when it no longer exists.
	LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error)
	// OpenEntry decrypts the Secret belonging to meta. The caller must invoke Entry.Zero().
	OpenEntry(ctx context.Context, meta entry.Metadata) (*entry.Entry, error)
}

// VaultReader is what an action can do inside a read scope.
type VaultReader interface {
	EntryReader
	ListKeySlots(ctx context.Context) ([]vault.KeySlot, error)
}

// VaultWriter is what an action can do inside a write scope. Changes commit together when the scope succeeds.
// Saving an Entry that no longer exists reports entry.ErrEntryNotFound.
type VaultWriter interface {
	EntryReader
	InsertEntry(ctx context.Context, e *entry.Entry) error
	// SaveMetadata replaces an Entry's Metadata and leaves its Secret untouched.
	SaveMetadata(ctx context.Context, meta entry.Metadata) error
	// SaveEntry replaces both an Entry's Metadata and its Secret.
	SaveEntry(ctx context.Context, e *entry.Entry) error
	DeleteEntries(ctx context.Context, ids []id.UUID) error
}

// UnlockedVault is an open Vault with its Entry subkeys derived: the persistence seam behind a VaultSession.
// It speaks Entries, never ciphertext, and is safe for concurrent use, including a Close from an idle auto-lock timer.
//
// Scopes must not nest, because a pending Close would deadlock the inner one, and fn must not wait on the user.
// Once closed, every method reports ErrSessionClosed.
type UnlockedVault interface {
	// Read runs fn in a read scope: the Vault stays open until fn returns, and Close waits for it.
	Read(ctx context.Context, fn func(r VaultReader) error) error
	// Write runs fn in a scope whose reads and changes share one immediate write transaction.
	// An error or panic from fn rolls everything back.
	Write(ctx context.Context, fn func(w VaultWriter) error) error
	// RemoveKeySlot revokes a Key Slot, re-checking the last-slot lockout rule in its own transaction.
	RemoveKeySlot(ctx context.Context, slotID id.UUID) error
	// Check reports why a scope could not start now, so an action can fail before asking the user anything.
	Check(ctx context.Context) error
	// Close waits for running scopes, zeroes the Entry subkeys, and releases the Vault file.
	Close() error
}
