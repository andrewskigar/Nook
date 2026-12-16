package sqlite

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
)

var ErrSessionClosed = errors.New("vault session is closed")

// Compile-time checks that Store and Session satisfy app.VaultStore and app.SessionStore.
var (
	_ app.VaultStore   = (*Store)(nil)
	_ app.SessionStore = (*Session)(nil)
)

// Session represents an unlocked SQLite-backed Vault persistence session holding HKDF Entry subkeys in memory.
// It is safe for concurrent use, including concurrent Close() from an idle auto-lock timer.
type Session struct {
	mu     sync.RWMutex
	db     *sql.DB
	cipher app.EntryCipher
	closed bool
}

// OpenSession opens an unlocked Session on an existing Vault file bound to cipher.
func (s *Store) OpenSession(ctx context.Context, path string, cipher app.EntryCipher) (app.SessionStore, error) {
	if cipher == nil {
		return nil, errors.New("entry cipher is required")
	}
	db, err := openExistingVaultDB(ctx, path)
	if err != nil {
		cipher.Zero()
		return nil, err
	}

	return &Session{
		db:     db,
		cipher: cipher,
	}, nil
}

// SaveEntry encrypts Entry Metadata and Secret as independent AEAD ciphertexts and persists the Entry atomically.
func (s *Session) SaveEntry(ctx context.Context, e *entry.Entry) error {
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrSessionClosed
	}
	if e == nil {
		return errors.New("entry is required")
	}

	metaBlob, err := s.cipher.SealMetadata(e.Metadata)
	if err != nil {
		return err
	}
	secretBlob, err := s.cipher.SealSecret(e.Metadata.ID, e.Secret)
	if err != nil {
		return err
	}

	_, err = s.db.ExecContext(
		ctx,
		`INSERT INTO entries (id, meta_ciphertext, secret_ciphertext)
		 VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   meta_ciphertext = excluded.meta_ciphertext,
		   secret_ciphertext = excluded.secret_ciphertext`,
		e.Metadata.ID.String(),
		metaBlob,
		secretBlob,
	)
	if err != nil {
		return fmt.Errorf("persist encrypted entry: %w", err)
	}
	return nil
}

// SaveMetadata re-encrypts and updates an existing Entry's Metadata ciphertext without reading or rewriting its Secret ciphertext.
func (s *Session) SaveMetadata(ctx context.Context, meta entry.Metadata) error {
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrSessionClosed
	}

	metaBlob, err := s.cipher.SealMetadata(meta)
	if err != nil {
		return err
	}

	res, err := s.db.ExecContext(
		ctx,
		`UPDATE entries SET meta_ciphertext = ? WHERE id = ?`,
		metaBlob,
		meta.ID.String(),
	)
	if err != nil {
		return fmt.Errorf("update encrypted entry metadata: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check updated entry rows: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("%w: %s", entry.ErrEntryNotFound, meta.ID.String())
	}
	return nil
}

// DeleteEntries permanently removes the specified Entry rows from SQLite inside a single ACID transaction.
func (s *Session) DeleteEntries(ctx context.Context, ids []id.UUID) error {
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrSessionClosed
	}
	if len(ids) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin purge transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	for _, eid := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM entries WHERE id = ?`, eid.String()); err != nil {
			return fmt.Errorf("purge entry %s: %w", eid.String(), err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit purge transaction: %w", err)
	}
	checkpointWAL(ctx, s.db)
	return nil
}

// LoadMetadata reads and decrypts the Entry Metadata ciphertext for a single Entry ID without touching its Secret.
func (s *Session) LoadMetadata(ctx context.Context, entryID id.UUID) (entry.Metadata, error) {
	if s == nil {
		return entry.Metadata{}, ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return entry.Metadata{}, ErrSessionClosed
	}

	var metaBlob []byte
	err := s.db.QueryRowContext(
		ctx,
		`SELECT meta_ciphertext FROM entries WHERE id = ?`,
		entryID.String(),
	).Scan(&metaBlob)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return entry.Metadata{}, fmt.Errorf("%w: %s", entry.ErrEntryNotFound, entryID.String())
		}
		return entry.Metadata{}, fmt.Errorf("read entry metadata ciphertext: %w", err)
	}

	return s.cipher.OpenMetadata(entryID, metaBlob)
}

// ListMetadata decrypts Entry Metadata across all stored Entries without reading or decrypting Secret ciphertexts.
func (s *Session) ListMetadata(ctx context.Context) ([]entry.Metadata, error) {
	if s == nil {
		return nil, ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrSessionClosed
	}

	rows, err := s.db.QueryContext(ctx, `SELECT id, meta_ciphertext FROM entries ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query entry metadata: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	var items []entry.Metadata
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
		meta, err := s.cipher.OpenMetadata(eid, metaBlob)
		if err != nil {
			return nil, err
		}
		items = append(items, meta)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate entry metadata rows: %w", err)
	}
	return items, nil
}

// LoadSecret reads and decrypts the Secret ciphertext for a single Entry ID.
func (s *Session) LoadSecret(ctx context.Context, entryID id.UUID) (secret.Value, error) {
	if s == nil {
		return nil, ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrSessionClosed
	}

	var secretBlob []byte
	err := s.db.QueryRowContext(
		ctx,
		`SELECT secret_ciphertext FROM entries WHERE id = ?`,
		entryID.String(),
	).Scan(&secretBlob)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", entry.ErrEntryNotFound, entryID.String())
		}
		return nil, fmt.Errorf("read entry secret ciphertext: %w", err)
	}

	return s.cipher.OpenSecret(entryID, secretBlob)
}

// Close zeroes in-memory HKDF subkeys and closes the SQLite connection.
func (s *Session) Close() error {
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
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
