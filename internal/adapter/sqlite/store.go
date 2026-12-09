package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// SchemaVersion is the SQLite PRAGMA user_version for v1 Nook Vault files.
const SchemaVersion = 1

var (
	ErrVaultNotFound      = errors.New("vault file does not exist")
	ErrUnsupportedVersion = errors.New("unsupported vault schema version")
)

const schemaDDL = `
CREATE TABLE vault_header (
	singleton      INTEGER PRIMARY KEY CHECK (singleton = 1),
	vault_id       TEXT NOT NULL,
	format_version INTEGER NOT NULL,
	created_at     TEXT NOT NULL
);

CREATE TABLE key_slots (
	slot_id     TEXT PRIMARY KEY,
	vault_id    TEXT NOT NULL,
	kind        TEXT NOT NULL,
	label       TEXT NOT NULL,
	params_json BLOB NOT NULL,
	wrapped_key BLOB NOT NULL,
	created_at  TEXT NOT NULL
);

CREATE TABLE entries (
	id                TEXT PRIMARY KEY,
	meta_ciphertext   BLOB NOT NULL,
	secret_ciphertext BLOB NOT NULL
);
`

type argon2ParamsJSON struct {
	MemoryKiB   uint32 `json:"memory_kib"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
	Salt        []byte `json:"salt"`
}

type passkeyParamsJSON struct {
	RPID         string `json:"rp_id"`
	CredentialID []byte `json:"credential_id"`
	Salt         []byte `json:"salt"`
}

// Store persists Nook Vault headers, Key Slots, and opaque AEAD Entry ciphertexts in pure-Go SQLite.
type Store struct{}

// NewStore returns a new SQLite Vault persistence adapter.
func NewStore() *Store {
	return &Store{}
}

// CreateVault atomically creates and initializes a new WAL-mode SQLite Vault file, refusing to overwrite existing files.
func (s *Store) CreateVault(ctx context.Context, path string, header vault.Header, slots []vault.KeySlot) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("vault path is required")
	}
	if header.ID.IsZero() {
		return errors.New("vault header ID is required")
	}
	if len(slots) == 0 {
		return errors.New("at least one initial key slot is required")
	}

	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: %s", vault.ErrVaultAlreadyExists, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check vault path: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", vault.ErrVaultAlreadyExists, path)
		}
		return fmt.Errorf("create vault file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close newly created vault file: %w", err)
	}

	succeeded := false
	defer func() {
		if !succeeded {
			removeVaultFiles(path)
		}
	}()

	db, err := openDB(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		_ = db.Close()
	}()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin vault init transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(ctx, schemaDDL); err != nil {
		return fmt.Errorf("initialize vault schema: %w", err)
	}

	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO vault_header (singleton, vault_id, format_version, created_at) VALUES (1, ?, ?, ?)`,
		header.ID.String(),
		header.FormatVersion,
		header.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("insert vault header: %w", err)
	}

	for _, slot := range slots {
		if err := slot.Validate(); err != nil {
			return err
		}
		if slot.VaultID != header.ID {
			return fmt.Errorf("%w: slot vault ID mismatch", vault.ErrInvalidKeySlot)
		}
		paramsBlob, err := encodeSlotParams(slot)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(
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
	}

	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d;", SchemaVersion)); err != nil {
		return fmt.Errorf("set schema version: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit vault initialization: %w", err)
	}

	succeeded = true
	return nil
}

// ReadVaultMetadata loads the Vault Header and enrolled Key Slots without unlocking Entry ciphertexts.
func (s *Store) ReadVaultMetadata(ctx context.Context, path string) (vault.Header, []vault.KeySlot, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return vault.Header{}, nil, fmt.Errorf("%w: %s", ErrVaultNotFound, path)
		}
		return vault.Header{}, nil, fmt.Errorf("stat vault file: %w", err)
	}

	db, err := openDB(ctx, path)
	if err != nil {
		return vault.Header{}, nil, err
	}
	defer func() {
		_ = db.Close()
	}()

	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version;").Scan(&version); err != nil {
		return vault.Header{}, nil, fmt.Errorf("read schema version: %w", err)
	}
	if version != SchemaVersion {
		return vault.Header{}, nil, fmt.Errorf("%w: got %d, expected %d", ErrUnsupportedVersion, version, SchemaVersion)
	}

	var (
		vaultIDStr    string
		formatVersion uint32
		createdAtStr  string
	)
	err = db.QueryRowContext(
		ctx,
		`SELECT vault_id, format_version, created_at FROM vault_header WHERE singleton = 1`,
	).Scan(&vaultIDStr, &formatVersion, &createdAtStr)
	if err != nil {
		return vault.Header{}, nil, fmt.Errorf("read vault header: %w", err)
	}

	vid, err := id.Parse(vaultIDStr)
	if err != nil {
		return vault.Header{}, nil, fmt.Errorf("parse vault ID: %w", err)
	}
	createdAt, err := time.Parse(time.RFC3339Nano, createdAtStr)
	if err != nil {
		return vault.Header{}, nil, fmt.Errorf("parse vault created_at: %w", err)
	}
	header := vault.Header{
		ID:            vid,
		FormatVersion: formatVersion,
		CreatedAt:     createdAt,
	}

	rows, err := db.QueryContext(
		ctx,
		`SELECT slot_id, vault_id, kind, label, params_json, wrapped_key, created_at
		 FROM key_slots ORDER BY created_at ASC, slot_id ASC`,
	)
	if err != nil {
		return vault.Header{}, nil, fmt.Errorf("query key slots: %w", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	var slots []vault.KeySlot
	for rows.Next() {
		slot, err := scanKeySlot(rows)
		if err != nil {
			return vault.Header{}, nil, err
		}
		slots = append(slots, slot)
	}
	if err := rows.Err(); err != nil {
		return vault.Header{}, nil, fmt.Errorf("iterate key slots: %w", err)
	}

	return header, slots, nil
}

func openDB(ctx context.Context, path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite vault: %w", err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure sqlite (%s): %w", p, err)
		}
	}
	return db, nil
}

func encodeSlotParams(slot vault.KeySlot) ([]byte, error) {
	switch slot.Kind {
	case vault.SlotKindMasterPassword:
		return json.Marshal(argon2ParamsJSON{
			MemoryKiB:   slot.Argon2.MemoryKiB,
			Iterations:  slot.Argon2.Iterations,
			Parallelism: slot.Argon2.Parallelism,
			Salt:        slot.Argon2.Salt,
		})
	case vault.SlotKindPasskey:
		return json.Marshal(passkeyParamsJSON{
			RPID:         slot.Passkey.RPID,
			CredentialID: slot.Passkey.CredentialID,
			Salt:         slot.Passkey.Salt,
		})
	default:
		return nil, fmt.Errorf("%w: unsupported slot kind %q", vault.ErrInvalidKeySlot, slot.Kind)
	}
}

func scanKeySlot(rows *sql.Rows) (vault.KeySlot, error) {
	var (
		slotIDStr    string
		vaultIDStr   string
		kindStr      string
		label        string
		paramsBlob   []byte
		wrappedKey   []byte
		createdAtStr string
	)
	if err := rows.Scan(&slotIDStr, &vaultIDStr, &kindStr, &label, &paramsBlob, &wrappedKey, &createdAtStr); err != nil {
		return vault.KeySlot{}, fmt.Errorf("scan key slot: %w", err)
	}

	slotID, err := id.Parse(slotIDStr)
	if err != nil {
		return vault.KeySlot{}, fmt.Errorf("parse slot ID: %w", err)
	}
	vaultID, err := id.Parse(vaultIDStr)
	if err != nil {
		return vault.KeySlot{}, fmt.Errorf("parse slot vault ID: %w", err)
	}
	createdAt, err := time.Parse(time.RFC3339Nano, createdAtStr)
	if err != nil {
		return vault.KeySlot{}, fmt.Errorf("parse slot created_at: %w", err)
	}

	kind := vault.SlotKind(kindStr)
	switch kind {
	case vault.SlotKindMasterPassword:
		var p argon2ParamsJSON
		if err := json.Unmarshal(paramsBlob, &p); err != nil {
			return vault.KeySlot{}, fmt.Errorf("decode Argon2id slot params: %w", err)
		}
		return vault.NewMasterPasswordSlotWithID(slotID, vaultID, label, vault.Argon2Params{
			MemoryKiB:   p.MemoryKiB,
			Iterations:  p.Iterations,
			Parallelism: p.Parallelism,
			Salt:        p.Salt,
		}, wrappedKey, createdAt)
	case vault.SlotKindPasskey:
		var p passkeyParamsJSON
		if err := json.Unmarshal(paramsBlob, &p); err != nil {
			return vault.KeySlot{}, fmt.Errorf("decode Passkey slot params: %w", err)
		}
		return vault.NewPasskeySlotWithID(slotID, vaultID, label, vault.PasskeyParams{
			RPID:         p.RPID,
			CredentialID: p.CredentialID,
			Salt:         p.Salt,
		}, wrappedKey, createdAt)
	default:
		return vault.KeySlot{}, fmt.Errorf("%w: unsupported slot kind %q", vault.ErrInvalidKeySlot, kind)
	}
}

func removeVaultFiles(path string) {
	_ = os.Remove(path)
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
}
