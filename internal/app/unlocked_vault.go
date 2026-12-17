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

// entryReader reads Entries inside any scope.
type entryReader interface {
	// ListMetadata decrypts every Entry's Metadata and no Secret.
	ListMetadata(ctx context.Context) ([]entry.Metadata, error)
	// LoadMetadata decrypts one Entry's Metadata, reporting entry.ErrEntryNotFound when it no longer exists.
	LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error)
	// OpenEntry decrypts the Secret belonging to meta. The caller must invoke Entry.Zero().
	OpenEntry(ctx context.Context, meta entry.Metadata) (*entry.Entry, error)
}

// vaultReader is what an action can do inside a read scope.
type vaultReader interface {
	entryReader
	ListKeySlots(ctx context.Context) ([]vault.KeySlot, error)
}

// vaultWriter is what an action can do inside a write scope. Changes commit together when the scope succeeds.
// Saving an Entry that no longer exists reports entry.ErrEntryNotFound.
type vaultWriter interface {
	entryReader
	InsertEntry(ctx context.Context, e *entry.Entry) error
	// SaveMetadata replaces an Entry's Metadata and leaves its Secret ciphertext untouched.
	SaveMetadata(ctx context.Context, meta entry.Metadata) error
	// SaveEntry replaces both an Entry's Metadata and its Secret.
	SaveEntry(ctx context.Context, e *entry.Entry) error
	DeleteEntries(ctx context.Context, ids []id.UUID) error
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

// write runs fn in a write scope: a read scope whose reads and changes share one immediate write transaction.
// An error or panic from fn rolls everything back.
func (v *unlockedVault) write[T any](ctx context.Context, fn func(w vaultWriter) (T, error)) (T, error) {
	var out, zero T
	if err := v.acquire(ctx); err != nil {
		return zero, err
	}
	defer v.mu.RUnlock()
	if err := v.store.InEntryWriteTx(ctx, func(tx EntryWriteTx) error {
		var err error
		out, err = fn(writeScope{rows: tx, cipher: v.cipher, tx: tx})
		return err
	}); err != nil {
		return zero, err
	}
	return out, nil
}

// removeKeySlot revokes a Key Slot. The store re-checks the last-slot lockout rule in its own transaction.
func (v *unlockedVault) removeKeySlot(ctx context.Context, slotID id.UUID) error {
	if err := v.acquire(ctx); err != nil {
		return err
	}
	defer v.mu.RUnlock()
	return v.store.RemoveKeySlot(ctx, slotID)
}

// ensureOpen reports why a scope could not start now, so an action can fail before asking the user anything.
func (v *unlockedVault) ensureOpen(ctx context.Context) error {
	if err := v.acquire(ctx); err != nil {
		return err
	}
	v.mu.RUnlock()
	return nil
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

type writeScope struct {
	entryOpener
	tx EntryWriteTx
}

func (w writeScope) InsertEntry(ctx context.Context, e *entry.Entry) error {
	metaBlob, secretBlob, err := w.seal(e)
	if err != nil {
		return err
	}
	return w.tx.InsertEntryCiphertexts(ctx, e.Metadata.ID, metaBlob, secretBlob)
}

func (w writeScope) SaveMetadata(ctx context.Context, meta entry.Metadata) error {
	metaBlob, err := w.cipher.SealMetadata(meta)
	if err != nil {
		return err
	}
	return translateEntryNotFound(meta.ID, w.tx.UpdateMetadataCiphertext(ctx, meta.ID, metaBlob))
}

func (w writeScope) SaveEntry(ctx context.Context, e *entry.Entry) error {
	metaBlob, secretBlob, err := w.seal(e)
	if err != nil {
		return err
	}
	return translateEntryNotFound(e.Metadata.ID, w.tx.UpdateEntryCiphertexts(ctx, e.Metadata.ID, metaBlob, secretBlob))
}

func (w writeScope) DeleteEntries(ctx context.Context, ids []id.UUID) error {
	return w.tx.DeleteEntryCiphertexts(ctx, ids)
}

func (w writeScope) seal(e *entry.Entry) (metaBlob, secretBlob []byte, err error) {
	metaBlob, err = w.cipher.SealMetadata(e.Metadata)
	if err != nil {
		return nil, nil, err
	}
	secretBlob, err = w.cipher.SealSecret(e.Metadata.ID, e.Secret)
	if err != nil {
		return nil, nil, err
	}
	return metaBlob, secretBlob, nil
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
