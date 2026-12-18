package vaultfile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/ownerfs"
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

// Store owns the Nook Vault file format: a pure-Go SQLite file (ADR-0002) holding the Vault header, Key Slots,
// and each Entry's Metadata and Secret, sealed separately under HKDF subkeys of the Vault Key (ADR-0001).
type Store struct {
	entropy io.Reader
}

// NewStore returns a Vault file store that draws AEAD nonces from entropy.
func NewStore(entropy io.Reader) *Store {
	return &Store{entropy: entropy}
}

// VaultExists reports whether a file or directory already exists at path.
func (s *Store) VaultExists(_ context.Context, path string) (bool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return false, errors.New("vault path is required")
	}
	if _, err := os.Stat(path); err == nil {
		return true, nil
	} else if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else {
		return false, fmt.Errorf("check vault path: %w", err)
	}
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

	if err := createVaultFile(path); err != nil {
		return err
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
	dbClosed := false
	defer func() {
		if !dbClosed {
			_ = db.Close()
		}
	}()

	if err := enableWALMode(ctx, db, path); err != nil {
		return err
	}

	if err := withImmediateTx(ctx, db, func(tx *sql.Tx) error {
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
			if err := insertKeySlotTx(ctx, tx, slot); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d;", SchemaVersion)); err != nil {
			return fmt.Errorf("set schema version: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	dbClosed = true
	if err := db.Close(); err != nil {
		return fmt.Errorf("close initialized vault: %w", err)
	}

	succeeded = true
	return nil
}

// ReadVaultMetadata loads the Vault Header and enrolled Key Slots without unlocking Entry ciphertexts
// or mutating the underlying SQLite file.
func (s *Store) ReadVaultMetadata(ctx context.Context, path string) (vault.Header, []vault.KeySlot, error) {
	db, err := openExistingVaultDB(ctx, path, false)
	if err != nil {
		return vault.Header{}, nil, err
	}
	defer func() {
		_ = db.Close()
	}()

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
	if formatVersion != vault.CurrentFormatVersion {
		return vault.Header{}, nil, fmt.Errorf("%w: vault format version %d", ErrUnsupportedVersion, formatVersion)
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

	slots, err := queryKeySlots(ctx, db)
	if err != nil {
		return vault.Header{}, nil, err
	}
	for _, slot := range slots {
		if slot.VaultID != header.ID {
			return vault.Header{}, nil, fmt.Errorf("%w: slot vault ID mismatch", vault.ErrInvalidKeySlot)
		}
	}

	return header, slots, nil
}

func openDB(ctx context.Context, path string) (*sql.DB, error) {
	dsn, err := vaultFileURI(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite vault: %w", err)
	}
	db.SetMaxOpenConns(1)

	// Apply defensive and non-mutating PRAGMAs before any query or WAL switch so crafted or foreign
	// SQLite files are never mutated before schema-version validation.
	pragmas := []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA trusted_schema = OFF;",
		"PRAGMA cell_size_check = ON;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA secure_delete = ON;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure sqlite (%s): %w", p, err)
		}
	}
	return db, nil
}

func enableWALMode(ctx context.Context, db *sql.DB, path string) error {
	if err := prepareWALSidecars(ctx, db, path); err != nil {
		return err
	}
	for _, p := range []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = FULL;", // NORMAL can lose the latest commits in a power cut
	} {
		if _, err := db.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("configure sqlite (%s): %w", p, err)
		}
	}
	return nil
}

// vaultFileURI encodes path as a percent-escaped SQLite file: URI with _txlock=immediate,
// _defensive=1, _dqs=0, and mode=rw so special characters in path (?, #, %) cannot inject DSN
// parameters and opening an existing Vault never silently creates a missing file.
func vaultFileURI(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve vault path: %w", err)
	}
	slashed := filepath.ToSlash(absPath)
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(slashed)

	var uri string
	switch {
	case strings.HasPrefix(escaped, "//"):
		uri = "file:" + escaped
	case strings.HasPrefix(escaped, "/"):
		uri = "file://" + escaped
	default:
		uri = "file:///" + escaped
	}
	return uri + "?_txlock=immediate&_defensive=1&_dqs=0&mode=rw", nil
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
		return vault.NewMasterPasswordSlot(slotID, vaultID, label, vault.Argon2Params{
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
		return vault.NewPasskeySlot(slotID, vaultID, label, vault.PasskeyParams{
			RPID:         p.RPID,
			CredentialID: p.CredentialID,
			Salt:         p.Salt,
		}, wrappedKey, createdAt)
	default:
		return vault.KeySlot{}, fmt.Errorf("%w: unsupported slot kind %q", vault.ErrInvalidKeySlot, kind)
	}
}

// createVaultFile exclusively creates path with owner-only permissions (protected DACL on Windows; umask-pinned
// 0600 on Unix), creating missing parent directories first with an owner-only leaf directory.
func createVaultFile(path string) error {
	if _, err := ownerfs.EnsureDirAll(filepath.Dir(path)); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}
	f, err := ownerfs.CreateFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", vault.ErrVaultAlreadyExists, path)
		}
		return fmt.Errorf("create vault file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close newly created vault file: %w", err)
	}
	return nil
}

func removeVaultFiles(path string) {
	_ = os.Remove(path)
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
}
