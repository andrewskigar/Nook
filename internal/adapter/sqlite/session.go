package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/id"
)

// Compile-time checks that Store, Session, and entryWriteTx satisfy app's opaque persistence ports.
var (
	_ app.VaultStore   = (*Store)(nil)
	_ app.SessionStore = (*Session)(nil)
	_ app.EntryWriteTx = (*entryWriteTx)(nil)
)

// Session represents an open SQLite persistence session for opaque Entry ciphertexts and Key Slots.
// It is safe for concurrent use alongside Close().
type Session struct {
	mu     sync.RWMutex
	db     *sql.DB
	closed bool
}

// OpenSession opens an opaque-ciphertext persistence Session on an existing Vault file.
func (s *Store) OpenSession(ctx context.Context, path string) (app.SessionStore, error) {
	db, err := openExistingVaultDB(ctx, path, true)
	if err != nil {
		return nil, err
	}
	return &Session{db: db}, nil
}

// ListMetadataCiphertexts reads all stored Entry IDs and opaque Metadata ciphertexts without touching Secrets.
func (s *Session) ListMetadataCiphertexts(ctx context.Context) ([]app.MetadataCiphertext, error) {
	if s == nil {
		return nil, app.ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, app.ErrSessionClosed
	}
	return listMetadataCiphertexts(ctx, s.db)
}

// LoadMetadataCiphertext reads the opaque Metadata ciphertext for a single Entry ID without touching its Secret.
func (s *Session) LoadMetadataCiphertext(ctx context.Context, entryID id.UUID) ([]byte, error) {
	if s == nil {
		return nil, app.ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, app.ErrSessionClosed
	}
	return loadMetadataCiphertext(ctx, s.db, entryID)
}

// LoadSecretCiphertext reads the opaque Secret ciphertext for a single Entry ID.
func (s *Session) LoadSecretCiphertext(ctx context.Context, entryID id.UUID) ([]byte, error) {
	if s == nil {
		return nil, app.ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, app.ErrSessionClosed
	}
	return loadSecretCiphertext(ctx, s.db, entryID)
}

// InEntryWriteTx executes fn inside a SQLite BEGIN IMMEDIATE transaction and truncates the WAL if rows were deleted.
func (s *Session) InEntryWriteTx(ctx context.Context, fn func(tx app.EntryWriteTx) error) error {
	if s == nil {
		return app.ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return app.ErrSessionClosed
	}
	if fn == nil {
		return errors.New("write transaction callback is required")
	}

	var deleted bool
	err := withImmediateTx(ctx, s.db, func(sqlTx *sql.Tx) error {
		wtx := &entryWriteTx{tx: sqlTx}
		if err := fn(wtx); err != nil {
			return err
		}
		deleted = wtx.deleted
		return nil
	})
	if err != nil {
		return err
	}
	if deleted {
		checkpointWAL(ctx, s.db)
	}
	return nil
}

// Close releases the underlying SQLite database connection.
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
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

type entryWriteTx struct {
	tx      *sql.Tx
	deleted bool
}

func (t *entryWriteTx) ListMetadataCiphertexts(ctx context.Context) ([]app.MetadataCiphertext, error) {
	return listMetadataCiphertexts(ctx, t.tx)
}

func (t *entryWriteTx) LoadMetadataCiphertext(ctx context.Context, entryID id.UUID) ([]byte, error) {
	return loadMetadataCiphertext(ctx, t.tx, entryID)
}

func (t *entryWriteTx) LoadSecretCiphertext(ctx context.Context, entryID id.UUID) ([]byte, error) {
	return loadSecretCiphertext(ctx, t.tx, entryID)
}

func (t *entryWriteTx) InsertEntryCiphertexts(ctx context.Context, entryID id.UUID, metaCiphertext, secretCiphertext []byte) error {
	if entryID.IsZero() {
		return errors.New("entry ID is required")
	}
	if len(metaCiphertext) == 0 || len(secretCiphertext) == 0 {
		return errors.New("entry metadata and secret ciphertexts are required")
	}
	_, err := t.tx.ExecContext(
		ctx,
		`INSERT INTO entries (id, meta_ciphertext, secret_ciphertext) VALUES (?, ?, ?)`,
		entryID.String(),
		metaCiphertext,
		secretCiphertext,
	)
	if err != nil {
		return fmt.Errorf("insert encrypted entry: %w", err)
	}
	return nil
}

func (t *entryWriteTx) UpdateEntryCiphertexts(ctx context.Context, entryID id.UUID, metaCiphertext, secretCiphertext []byte) error {
	if len(metaCiphertext) == 0 || len(secretCiphertext) == 0 {
		return errors.New("entry metadata and secret ciphertexts are required")
	}
	res, err := t.tx.ExecContext(
		ctx,
		`UPDATE entries SET meta_ciphertext = ?, secret_ciphertext = ? WHERE id = ?`,
		metaCiphertext,
		secretCiphertext,
		entryID.String(),
	)
	if err != nil {
		return fmt.Errorf("update encrypted entry: %w", err)
	}
	return requireUpdatedRow(res, entryID)
}

func (t *entryWriteTx) UpdateMetadataCiphertext(ctx context.Context, entryID id.UUID, metaCiphertext []byte) error {
	if len(metaCiphertext) == 0 {
		return errors.New("entry metadata ciphertext is required")
	}
	res, err := t.tx.ExecContext(
		ctx,
		`UPDATE entries SET meta_ciphertext = ? WHERE id = ?`,
		metaCiphertext,
		entryID.String(),
	)
	if err != nil {
		return fmt.Errorf("update encrypted entry metadata: %w", err)
	}
	return requireUpdatedRow(res, entryID)
}

func (t *entryWriteTx) DeleteEntryCiphertexts(ctx context.Context, ids []id.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	for _, eid := range ids {
		if _, err := t.tx.ExecContext(ctx, `DELETE FROM entries WHERE id = ?`, eid.String()); err != nil {
			return fmt.Errorf("purge entry %s: %w", eid.String(), err)
		}
	}
	t.deleted = true
	return nil
}

func listMetadataCiphertexts(ctx context.Context, q sqlQueryer) ([]app.MetadataCiphertext, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, meta_ciphertext FROM entries ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query entry metadata: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	var items []app.MetadataCiphertext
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
		items = append(items, app.MetadataCiphertext{
			EntryID:    eid,
			Ciphertext: metaBlob,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate entry metadata rows: %w", err)
	}
	return items, nil
}

func loadMetadataCiphertext(ctx context.Context, q sqlQueryer, entryID id.UUID) ([]byte, error) {
	var metaBlob []byte
	err := q.QueryRowContext(
		ctx,
		`SELECT meta_ciphertext FROM entries WHERE id = ?`,
		entryID.String(),
	).Scan(&metaBlob)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", app.ErrCiphertextNotFound, entryID.String())
		}
		return nil, fmt.Errorf("read entry metadata ciphertext: %w", err)
	}
	return metaBlob, nil
}

func loadSecretCiphertext(ctx context.Context, q sqlQueryer, entryID id.UUID) ([]byte, error) {
	var secretBlob []byte
	err := q.QueryRowContext(
		ctx,
		`SELECT secret_ciphertext FROM entries WHERE id = ?`,
		entryID.String(),
	).Scan(&secretBlob)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", app.ErrCiphertextNotFound, entryID.String())
		}
		return nil, fmt.Errorf("read entry secret ciphertext: %w", err)
	}
	return secretBlob, nil
}

func requireUpdatedRow(res sql.Result, entryID id.UUID) error {
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check updated entry rows: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("%w: %s", app.ErrCiphertextNotFound, entryID.String())
	}
	return nil
}
