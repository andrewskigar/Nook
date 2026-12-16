package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

type sqlQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// AddKeySlot appends a newly enrolled Key Slot to an existing Vault inside an IMMEDIATE ACID transaction.
func (s *Store) AddKeySlot(ctx context.Context, path string, slot vault.KeySlot) error {
	if err := slot.Validate(); err != nil {
		return err
	}
	db, err := openExistingVaultDB(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	return execImmediateTx(ctx, db, func(conn *sql.Conn) error {
		vaultID, err := readHeaderVaultID(ctx, conn)
		if err != nil {
			return err
		}
		if slot.VaultID != vaultID {
			return fmt.Errorf("%w: slot vault ID mismatch", vault.ErrInvalidKeySlot)
		}
		return insertKeySlotTx(ctx, conn, slot)
	})
}

// ReplaceMasterPasswordSlot atomically replaces the Vault's Master Password Key Slot(s) with newSlot without rewriting Entry ciphertexts.
func (s *Store) ReplaceMasterPasswordSlot(ctx context.Context, path string, newSlot vault.KeySlot) error {
	if err := newSlot.Validate(); err != nil {
		return err
	}
	if newSlot.Kind != vault.SlotKindMasterPassword {
		return fmt.Errorf("%w: expected master-password slot, got %q", vault.ErrInvalidKeySlot, newSlot.Kind)
	}

	db, err := openExistingVaultDB(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	err = execImmediateTx(ctx, db, func(conn *sql.Conn) error {
		vaultID, err := readHeaderVaultID(ctx, conn)
		if err != nil {
			return err
		}
		if newSlot.VaultID != vaultID {
			return fmt.Errorf("%w: slot vault ID mismatch", vault.ErrInvalidKeySlot)
		}

		if _, err := conn.ExecContext(ctx, `DELETE FROM key_slots WHERE kind = ?`, string(vault.SlotKindMasterPassword)); err != nil {
			return fmt.Errorf("delete previous master password slot: %w", err)
		}
		return insertKeySlotTx(ctx, conn, newSlot)
	})
	if err != nil {
		return err
	}
	checkpointWAL(ctx, db)
	return nil
}

// ListKeySlots loads all enrolled Key Slots on the unlocked Session's Vault ordered by creation time.
func (s *Session) ListKeySlots(ctx context.Context) ([]vault.KeySlot, error) {
	if s == nil {
		return nil, ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrSessionClosed
	}
	return queryKeySlots(ctx, s.db)
}

// RemoveKeySlot revokes slotID inside an IMMEDIATE ACID transaction while enforcing the last-slot lockout guard.
func (s *Session) RemoveKeySlot(ctx context.Context, slotID id.UUID) error {
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrSessionClosed
	}

	err := execImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
		slots, err := queryKeySlots(ctx, conn)
		if err != nil {
			return err
		}
		if err := vault.EnsureCanRemoveSlot(slots, slotID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM key_slots WHERE slot_id = ?`, slotID.String()); err != nil {
			return fmt.Errorf("delete key slot %s: %w", slotID.String(), err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	checkpointWAL(ctx, s.db)
	return nil
}

// checkpointWAL performs a best-effort WAL truncate checkpoint after sensitive deletions so
// removed key slots and purged entries do not linger in the -wal file.
func checkpointWAL(ctx context.Context, db *sql.DB) {
	if db == nil {
		return
	}
	_, _ = db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE);")
}

// execImmediateTx runs fn inside a SQLite BEGIN IMMEDIATE transaction so write locks honor busy_timeout
// instead of failing immediately with SQLITE_BUSY on read-to-write transaction upgrades in WAL mode.
func execImmediateTx(ctx context.Context, db *sql.DB, fn func(conn *sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE;"); err != nil {
		return fmt.Errorf("begin immediate transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK;")
		}
	}()

	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT;"); err != nil {
		return fmt.Errorf("commit immediate transaction: %w", err)
	}
	committed = true
	return nil
}

func openExistingVaultDB(ctx context.Context, path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrVaultNotFound, path)
		}
		return nil, fmt.Errorf("stat vault file: %w", err)
	}
	db, err := openDB(ctx, path)
	if err != nil {
		return nil, err
	}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version;").Scan(&version); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("read schema version: %w", err)
	}
	if version != SchemaVersion {
		_ = db.Close()
		return nil, fmt.Errorf("%w: got %d, expected %d", ErrUnsupportedVersion, version, SchemaVersion)
	}
	return db, nil
}

func readHeaderVaultID(ctx context.Context, q sqlQueryer) (id.UUID, error) {
	var vaultIDStr string
	if err := q.QueryRowContext(ctx, `SELECT vault_id FROM vault_header WHERE singleton = 1`).Scan(&vaultIDStr); err != nil {
		return id.UUID{}, fmt.Errorf("read vault header ID: %w", err)
	}
	return id.Parse(vaultIDStr)
}

func queryKeySlots(ctx context.Context, q sqlQueryer) ([]vault.KeySlot, error) {
	rows, err := q.QueryContext(
		ctx,
		`SELECT slot_id, vault_id, kind, label, params_json, wrapped_key, created_at
		 FROM key_slots ORDER BY created_at ASC, slot_id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("query key slots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var slots []vault.KeySlot
	for rows.Next() {
		slot, err := scanKeySlot(rows)
		if err != nil {
			return nil, err
		}
		slots = append(slots, slot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate key slots: %w", err)
	}
	return slots, nil
}

func insertKeySlotTx(ctx context.Context, execer sqlExecer, slot vault.KeySlot) error {
	paramsBlob, err := encodeSlotParams(slot)
	if err != nil {
		return err
	}
	_, err = execer.ExecContext(
		ctx,
		`INSERT INTO key_slots (slot_id, vault_id, kind, label, params_json, wrapped_key, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		slot.ID.String(),
		slot.VaultID.String(),
		string(slot.Kind),
		slot.Label,
		paramsBlob,
		slot.WrappedKey,
		slot.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("insert key slot: %w", err)
	}
	return nil
}
