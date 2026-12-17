package app

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

var errNilSession = errors.New("unlocked vault session is required")

// unlockedVault owns what a VaultSession must guard while it is open: the lock, the closed flag, the Entry cipher,
// and the session store. Actions reach the Vault through a scope and only ever see Entries, Entry Metadata, and Key Slots.
type unlockedVault struct {
	mu     sync.RWMutex
	closed bool
	store  SessionStore
	cipher EntryCipher
}

// vaultReader is what an action can do inside a read scope.
type vaultReader interface {
	// ListMetadata decrypts every Entry's Metadata and no Secret.
	ListMetadata(ctx context.Context) ([]entry.Metadata, error)
	// LoadMetadata decrypts one Entry's Metadata, reporting entry.ErrEntryNotFound when it no longer exists.
	LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error)
	// OpenEntry decrypts the Secret belonging to meta. The caller must invoke Entry.Zero().
	OpenEntry(ctx context.Context, meta entry.Metadata) (*entry.Entry, error)
	ListKeySlots(ctx context.Context) ([]vault.KeySlot, error)
}

// read runs fn in a read scope: the Vault stays open until fn returns, and close waits for it.
// Scopes must not nest, because a pending close would deadlock the inner one, and fn must not wait on the user.
func (v *unlockedVault) read[T any](ctx context.Context, fn func(r vaultReader) (T, error)) (T, error) {
	if err := v.acquire(ctx); err != nil {
		var zero T
		return zero, err
	}
	defer v.mu.RUnlock()
	return fn(readScope{rows: v.store, cipher: v.cipher, store: v.store})
}

// acquire takes the read lock if ctx is live and the Vault is open. On success the caller must call v.mu.RUnlock().
func (v *unlockedVault) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if v == nil || v.store == nil || v.cipher == nil {
		return errNilSession
	}
	v.mu.RLock()
	if v.closed {
		v.mu.RUnlock()
		return ErrSessionClosed
	}
	return nil
}

// close waits for running scopes, zeroes the Entry subkeys, and closes the store. Later scopes report ErrSessionClosed.
func (v *unlockedVault) close() error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	if v.cipher != nil {
		v.cipher.Zero()
	}
	if v.store != nil {
		return v.store.Close()
	}
	return nil
}

type readScope struct {
	entryOpener
	store SessionStore
}

func (r readScope) ListKeySlots(ctx context.Context) ([]vault.KeySlot, error) {
	return r.store.ListKeySlots(ctx)
}

// entryOpener turns Entry ciphertexts into Entries, whether rows come from the session store or a write transaction.
type entryOpener struct {
	rows   EntryCiphertextReader
	cipher EntryCipher
}

func (o entryOpener) ListMetadata(ctx context.Context) ([]entry.Metadata, error) {
	rows, err := o.rows.ListMetadataCiphertexts(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]entry.Metadata, 0, len(rows))
	for _, row := range rows {
		meta, err := o.cipher.OpenMetadata(row.EntryID, row.Ciphertext)
		if err != nil {
			return nil, err
		}
		items = append(items, meta)
	}
	return items, nil
}

func (o entryOpener) LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error) {
	blob, err := o.rows.LoadMetadataCiphertext(ctx, entryID)
	if err != nil {
		return entry.Metadata{}, translateEntryNotFound(entryID, err)
	}
	return o.cipher.OpenMetadata(entryID, blob)
}

func (o entryOpener) OpenEntry(ctx context.Context, meta entry.Metadata) (*entry.Entry, error) {
	sec, err := o.loadSecret(ctx, meta.ID)
	if err != nil {
		return nil, err
	}
	return entry.Rehydrate(meta, sec)
}

func (o entryOpener) loadSecret(ctx context.Context, entryID id.UUID) (secret.Value, error) {
	blob, err := o.rows.LoadSecretCiphertext(ctx, entryID)
	if err != nil {
		return nil, translateEntryNotFound(entryID, err)
	}
	return o.cipher.OpenSecret(entryID, blob)
}

func translateEntryNotFound(entryID id.UUID, err error) error {
	if errors.Is(err, ErrCiphertextNotFound) {
		return fmt.Errorf("%w: %s", entry.ErrEntryNotFound, entryID.String())
	}
	return err
}
