package vaultfile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// Compile-time checks that UnlockedVault and its scopes satisfy app's ports.
var (
	_ app.UnlockedVault = (*UnlockedVault)(nil)
	_ app.VaultReader   = readScope{}
	_ app.VaultWriter   = (*writeScope)(nil)
)

// UnlockedVault is an open Vault file with its Entry subkeys derived. It seals Entries on the way in and opens them
// on the way out, so callers never handle ciphertext. It is safe for concurrent use, including a concurrent Close.
type UnlockedVault struct {
	mu     sync.RWMutex
	closed bool
	db     *sql.DB
	cipher *entryCipher
}

// OpenVault opens the Vault file at path and derives its Entry subkeys from vaultKey, which it does not keep.
func (s *Store) OpenVault(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (app.UnlockedVault, error) {
	return s.openVault(ctx, path, header, vaultKey)
}

func (s *Store) openVault(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (*UnlockedVault, error) {
	if s == nil {
		return nil, errors.New("vault store is required")
	}
	cipher, err := newEntryCipher(s.entropy, header, vaultKey)
	if err != nil {
		return nil, err
	}
	db, err := openExistingVaultDB(ctx, path, true)
	if err != nil {
		cipher.zero()
		return nil, err
	}
	return &UnlockedVault{db: db, cipher: cipher}, nil
}

// Read runs fn in a read scope: the Vault stays open until fn returns, and Close waits for it.
func (v *UnlockedVault) Read(ctx context.Context, fn func(r app.VaultReader) error) error {
	if err := v.acquire(ctx); err != nil {
		return err
	}
	defer v.mu.RUnlock()
	return fn(readScope{q: v.db, cipher: v.cipher, db: v.db})
}

// Write runs fn inside one SQLite BEGIN IMMEDIATE transaction. An error or panic from fn rolls everything back.
// When Entries were deleted, the WAL is truncated so purged ciphertext does not linger in the -wal file.
func (v *UnlockedVault) Write(ctx context.Context, fn func(w app.VaultWriter) error) error {
	if fn == nil {
		return errors.New("write scope callback is required")
	}
	if err := v.acquire(ctx); err != nil {
		return err
	}
	defer v.mu.RUnlock()

	var deleted bool
	err := withImmediateTx(ctx, v.db, func(tx *sql.Tx) error {
		w := &writeScope{q: tx, cipher: v.cipher, tx: tx}
		if err := fn(w); err != nil {
			return err
		}
		deleted = w.deleted
		return nil
	})
	if err != nil {
		return err
	}
	if deleted {
		checkpointWAL(ctx, v.db)
	}
	return nil
}

// RemoveKeySlot revokes slotID inside an IMMEDIATE ACID transaction while enforcing the last-slot lockout guard.
func (v *UnlockedVault) RemoveKeySlot(ctx context.Context, slotID id.UUID) error {
	if err := v.acquire(ctx); err != nil {
		return err
	}
	defer v.mu.RUnlock()

	err := withImmediateTx(ctx, v.db, func(tx *sql.Tx) error {
		slots, err := queryKeySlots(ctx, tx)
		if err != nil {
			return err
		}
		if err := vault.EnsureCanRemoveSlot(slots, slotID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM key_slots WHERE slot_id = ?`, slotID.String()); err != nil {
			return fmt.Errorf("delete key slot %s: %w", slotID.String(), err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	checkpointWAL(ctx, v.db)
	return nil
}

// Check reports why a scope could not start now: a cancelled ctx or a closed Vault.
func (v *UnlockedVault) Check(ctx context.Context) error {
	if err := v.acquire(ctx); err != nil {
		return err
	}
	v.mu.RUnlock()
	return nil
}

// Close waits for running scopes, zeroes the Entry subkeys, and closes the database. Later calls report
// app.ErrSessionClosed.
func (v *UnlockedVault) Close() error {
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
		v.cipher.zero()
	}
	if v.db != nil {
		return v.db.Close()
	}
	return nil
}

// acquire takes the read lock if ctx is live and the Vault is open. On success the caller must call v.mu.RUnlock().
func (v *UnlockedVault) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if v == nil {
		return app.ErrSessionClosed
	}
	v.mu.RLock()
	if v.closed {
		v.mu.RUnlock()
		return app.ErrSessionClosed
	}
	return nil
}

// entryRows turns Entry rows into Entries, whether they are read from the database or inside a write transaction.
type entryRows struct {
	q      sqlQueryer
	cipher *entryCipher
}

func (r entryRows) ListMetadata(ctx context.Context) ([]entry.Metadata, error) {
	rows, err := listMetadataRows(ctx, r.q)
	if err != nil {
		return nil, err
	}
	items := make([]entry.Metadata, 0, len(rows))
	for _, row := range rows {
		meta, err := r.cipher.openMetadata(row.entryID, row.ciphertext)
		if err != nil {
			return nil, err
		}
		items = append(items, meta)
	}
	return items, nil
}

func (r entryRows) LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error) {
	blob, err := loadCiphertext(ctx, r.q, selectMetaCiphertext, entryID)
	if err != nil {
		return entry.Metadata{}, err
	}
	return r.cipher.openMetadata(entryID, blob)
}

func (r entryRows) OpenEntry(ctx context.Context, meta entry.Metadata) (*entry.Entry, error) {
	blob, err := loadCiphertext(ctx, r.q, selectSecretCiphertext, meta.ID)
	if err != nil {
		return nil, err
	}
	sec, err := r.cipher.openSecret(meta.ID, blob)
	if err != nil {
		return nil, err
	}
	return entry.Rehydrate(meta, sec)
}

type readScope struct {
	entryRows
	db *sql.DB
}

func (r readScope) ListKeySlots(ctx context.Context) ([]vault.KeySlot, error) {
	return queryKeySlots(ctx, r.db)
}

type writeScope struct {
	entryRows
	tx      *sql.Tx
	deleted bool
}

func (w *writeScope) InsertEntry(ctx context.Context, e *entry.Entry) error {
	if e == nil {
		return errors.New("entry is required")
	}
	metaBlob, secretBlob, err := w.seal(e)
	if err != nil {
		return err
	}
	_, err = w.tx.ExecContext(
		ctx,
		`INSERT INTO entries (id, meta_ciphertext, secret_ciphertext) VALUES (?, ?, ?)`,
		e.Metadata.ID.String(),
		metaBlob,
		secretBlob,
	)
	if err != nil {
		return fmt.Errorf("insert encrypted entry: %w", err)
	}
	return nil
}

func (w *writeScope) SaveMetadata(ctx context.Context, meta entry.Metadata) error {
	metaBlob, err := w.cipher.sealMetadata(meta)
	if err != nil {
		return err
	}
	res, err := w.tx.ExecContext(ctx, `UPDATE entries SET meta_ciphertext = ? WHERE id = ?`, metaBlob, meta.ID.String())
	if err != nil {
		return fmt.Errorf("update encrypted entry metadata: %w", err)
	}
	return requireUpdatedRow(res, meta.ID)
}

func (w *writeScope) SaveEntry(ctx context.Context, e *entry.Entry) error {
	if e == nil {
		return errors.New("entry is required")
	}
	metaBlob, secretBlob, err := w.seal(e)
	if err != nil {
		return err
	}
	res, err := w.tx.ExecContext(
		ctx,
		`UPDATE entries SET meta_ciphertext = ?, secret_ciphertext = ? WHERE id = ?`,
		metaBlob,
		secretBlob,
		e.Metadata.ID.String(),
	)
	if err != nil {
		return fmt.Errorf("update encrypted entry: %w", err)
	}
	return requireUpdatedRow(res, e.Metadata.ID)
}

func (w *writeScope) DeleteEntries(ctx context.Context, ids []id.UUID) error {
	for _, eid := range ids {
		if _, err := w.tx.ExecContext(ctx, `DELETE FROM entries WHERE id = ?`, eid.String()); err != nil {
			return fmt.Errorf("purge entry %s: %w", eid.String(), err)
		}
		w.deleted = true
	}
	return nil
}

func (w *writeScope) seal(e *entry.Entry) (metaBlob, secretBlob []byte, err error) {
	metaBlob, err = w.cipher.sealMetadata(e.Metadata)
	if err != nil {
		return nil, nil, err
	}
	secretBlob, err = w.cipher.sealSecret(e.Metadata.ID, e.Secret)
	if err != nil {
		return nil, nil, err
	}
	return metaBlob, secretBlob, nil
}

type metadataRow struct {
	entryID    id.UUID
	ciphertext []byte
}

func listMetadataRows(ctx context.Context, q sqlQueryer) ([]metadataRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, meta_ciphertext FROM entries ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query entry metadata: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	var items []metadataRow
	for rows.Next() {
		var (
			idStr    string
			metaBlob []byte
		)
		if err := rows.Scan(&idStr, &metaBlob); err != nil {
			return nil, fmt.Errorf("scan entry metadata row: %w", err)
		}
		eid, err := id.Parse(idStr)
		if err != nil {
			return nil, fmt.Errorf("parse stored entry ID: %w", err)
		}
		items = append(items, metadataRow{entryID: eid, ciphertext: metaBlob})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate entry metadata rows: %w", err)
	}
	return items, nil
}

const (
	selectMetaCiphertext   = `SELECT meta_ciphertext FROM entries WHERE id = ?`
	selectSecretCiphertext = `SELECT secret_ciphertext FROM entries WHERE id = ?`
)

// loadCiphertext runs one of the select*Ciphertext queries, reporting entry.ErrEntryNotFound when the row is gone.
func loadCiphertext(ctx context.Context, q sqlQueryer, query string, entryID id.UUID) ([]byte, error) {
	var blob []byte
	err := q.QueryRowContext(ctx, query, entryID.String()).Scan(&blob)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, entryNotFound(entryID)
		}
		return nil, fmt.Errorf("read entry ciphertext: %w", err)
	}
	return blob, nil
}

func requireUpdatedRow(res sql.Result, entryID id.UUID) error {
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check updated entry rows: %w", err)
	}
	if rows == 0 {
		return entryNotFound(entryID)
	}
	return nil
}

func entryNotFound(entryID id.UUID) error {
	return fmt.Errorf("%w: %s", entry.ErrEntryNotFound, entryID.String())
}
