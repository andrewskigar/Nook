package vaultfile_test

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
	"github.com/andrewskigar/nook/internal/keyslot"
	"github.com/andrewskigar/nook/internal/vaultfile"
)

func TestStore_CreatesWALVaultWithSchemaVersionAndPersistsHeaderAndKeySlot(t *testing.T) {
	now := time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC)
	vaultPath := filepath.Join(t.TempDir(), "nested", "dir", "vault.nook")

	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	header, err := vault.NewHeader(now, rand.Reader)
	if err != nil {
		t.Fatalf("new header: %v", err)
	}
	vaultKey, err := vault.NewVaultKey(rand.Reader)
	if err != nil {
		t.Fatalf("new vault key: %v", err)
	}
	defer vaultKey.Zero()
	masterPw := vaulttest.MasterPassword("correct-horse-battery-staple")
	defer masterPw.Zero()

	slot, err := env.WrapMasterPasswordSlot(header, vaultKey, masterPw, "Master Password", now)
	if err != nil {
		t.Fatalf("wrap slot: %v", err)
	}

	store := vaultfile.NewStore(rand.Reader)
	if err := store.CreateVault(t.Context(), vaultPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault failed: %v", err)
	}

	readHeader, readSlots, err := store.ReadVaultMetadata(t.Context(), vaultPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata failed: %v", err)
	}
	if readHeader.ID != header.ID || readHeader.FormatVersion != header.FormatVersion || !readHeader.CreatedAt.Equal(header.CreatedAt) {
		t.Fatalf("header mismatch: got %+v, want %+v", readHeader, header)
	}
	if len(readSlots) != 1 {
		t.Fatalf("expected 1 persisted KeySlot, got %d", len(readSlots))
	}
	gotSlot := readSlots[0]
	if gotSlot.ID != slot.ID || gotSlot.Kind != slot.Kind || gotSlot.Label != slot.Label {
		t.Fatalf("slot metadata mismatch: got %+v, want %+v", gotSlot, slot)
	}
	if !bytes.Equal(gotSlot.WrappedKey, slot.WrappedKey) || !bytes.Equal(gotSlot.Argon2.Salt, slot.Argon2.Salt) {
		t.Fatal("expected persisted wrapped key and Argon2 salt to round-trip losslessly")
	}

	unwrapped, err := env.UnwrapMasterPasswordSlot(readHeader, gotSlot, masterPw)
	if err != nil {
		t.Fatalf("unwrap persisted slot: %v", err)
	}
	defer unwrapped.Zero()
	if !bytes.Equal(unwrapped.CloneBytes(), vaultKey.CloneBytes()) {
		t.Fatal("expected persisted KeySlot to unwrap original 256-bit Vault Key")
	}

	db, err := sql.Open("sqlite", vaultPath)
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	defer func() {
		_ = db.Close()
	}()

	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q", journalMode)
	}

	var userVersion int
	if err := db.QueryRow("PRAGMA user_version;").Scan(&userVersion); err != nil {
		t.Fatalf("query user_version: %v", err)
	}
	if userVersion != vaultfile.SchemaVersion {
		t.Fatalf("expected PRAGMA user_version=%d, got %d", vaultfile.SchemaVersion, userVersion)
	}
}

func TestStore_RefusesToOverwriteExistingVaultFile(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "existing.nook")
	originalBytes := []byte("important-preexisting-file-contents")
	if err := os.WriteFile(vaultPath, originalBytes, 0o600); err != nil {
		t.Fatalf("seed existing file: %v", err)
	}

	now := time.Now().UTC()
	header, _ := vault.NewHeader(now, rand.Reader)
	params := vault.DefaultArgon2Params()
	params.Salt = make([]byte, vault.DefaultSaltLength)
	slotID, _ := id.NewV7(now, rand.Reader)
	slot, _ := vault.NewMasterPasswordSlot(slotID, header.ID, "Master Password", params, []byte("ciphertext"), now)

	store := vaultfile.NewStore(rand.Reader)
	err := store.CreateVault(t.Context(), vaultPath, header, []vault.KeySlot{slot})
	if !errors.Is(err, vault.ErrVaultAlreadyExists) {
		t.Fatalf("expected ErrVaultAlreadyExists, got %v", err)
	}

	afterBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read existing file: %v", err)
	}
	if !bytes.Equal(afterBytes, originalBytes) {
		t.Fatal("expected existing file contents to remain completely untouched")
	}
}

func TestStoreAndWriteScope_AddReplaceListAndDeleteKeySlots(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 8, 14, 15, 0, 0, time.UTC)
	vaultPath := filepath.Join(t.TempDir(), "slots.nook")

	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	pw1 := vaulttest.MasterPassword("master-pw-1")
	defer pw1.Zero()
	slot1, err := env.WrapMasterPasswordSlot(header, vaultKey, pw1, "Master Password", now)
	if err != nil {
		t.Fatalf("wrap slot1: %v", err)
	}

	store := vaultfile.NewStore(rand.Reader)
	if err := store.CreateVault(ctx, vaultPath, header, []vault.KeySlot{slot1}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}

	sess, err := store.OpenVault(ctx, vaultPath, header, vaultKey)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Replace Master Password slot with a new password; verify old slot is replaced cleanly.
	pw2 := vaulttest.MasterPassword("master-pw-2")
	defer pw2.Zero()
	rotatedSlot, err := env.WrapMasterPasswordSlot(header, vaultKey, pw2, "Master Password", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("wrap rotatedSlot: %v", err)
	}
	if err := store.ReplaceMasterPasswordSlot(ctx, vaultPath, rotatedSlot); err != nil {
		t.Fatalf("ReplaceMasterPasswordSlot: %v", err)
	}

	// Add a second backup slot, verify a read scope lists both, then remove the backup slot.
	pwBackup := vaulttest.MasterPassword("backup-pw")
	defer pwBackup.Zero()
	backupSlot, err := env.WrapMasterPasswordSlot(header, vaultKey, pwBackup, "Backup Slot", now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("wrap backupSlot: %v", err)
	}
	if err := store.AddKeySlot(ctx, vaultPath, backupSlot); err != nil {
		t.Fatalf("AddKeySlot: %v", err)
	}

	listed, err := listKeySlots(t, sess)
	if err != nil || len(listed) != 2 {
		t.Fatalf("expected 2 KeySlots, got len=%d err=%v", len(listed), err)
	}
	if listed[0].ID != rotatedSlot.ID || listed[1].ID != backupSlot.ID {
		t.Fatalf("unexpected listed KeySlots: %+v", listed)
	}

	if err := sess.Write(ctx, func(w app.VaultWriter) error { return w.DeleteKeySlot(ctx, backupSlot.ID) }); err != nil {
		t.Fatalf("DeleteKeySlot backupSlot failed: %v", err)
	}
	if wal, err := os.Stat(vaultPath + "-wal"); err == nil && wal.Size() != 0 {
		t.Fatalf("revoked Key Slot may linger in a %d byte WAL", wal.Size())
	}
	afterRemove, err := listKeySlots(t, sess)
	if err != nil || len(afterRemove) != 1 || afterRemove[0].ID != rotatedSlot.ID {
		t.Fatalf("expected only rotatedSlot remaining, got %+v err=%v", afterRemove, err)
	}
}

func TestStore_PersistsPasskeySlotAndPreservesItDuringPasswordRotation(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 8, 15, 10, 0, 0, time.UTC)
	vaultPath := filepath.Join(t.TempDir(), "passkey.nook")

	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	pwSlot, err := env.WrapMasterPasswordSlot(header, vaultKey, vaulttest.MasterPassword("pw-1"), "Master Password", now)
	if err != nil {
		t.Fatalf("wrap pwSlot: %v", err)
	}

	pkSlotID, _ := id.NewV7(now.Add(time.Millisecond), rand.Reader)
	salt := bytes.Repeat([]byte{0x42}, vault.PasskeySaltLength)
	prf := secret.NewBytes(bytes.Repeat([]byte{0x99}, vault.PasskeySaltLength))
	defer prf.Zero()

	pkSlot, err := env.WrapPasskeySlot(header, vaultKey, pkSlotID, "YubiKey 5C", vault.PasskeyParams{
		RPID:         vault.DefaultPasskeyRPID,
		CredentialID: []byte("yubi-cred-id-001"),
		Salt:         salt,
	}, prf, now.Add(time.Millisecond))
	if err != nil {
		t.Fatalf("wrap pkSlot: %v", err)
	}

	store := vaultfile.NewStore(rand.Reader)
	if err := store.CreateVault(ctx, vaultPath, header, []vault.KeySlot{pwSlot}); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	if err := store.AddKeySlot(ctx, vaultPath, pkSlot); err != nil {
		t.Fatalf("AddKeySlot Passkey: %v", err)
	}

	// Rotating Master Password must leave the Passkey KeySlot intact!
	rotatedPwSlot, _ := env.WrapMasterPasswordSlot(header, vaultKey, vaulttest.MasterPassword("pw-2"), "Master Password", now.Add(time.Minute))
	if err := store.ReplaceMasterPasswordSlot(ctx, vaultPath, rotatedPwSlot); err != nil {
		t.Fatalf("ReplaceMasterPasswordSlot: %v", err)
	}

	readHeader, readSlots, err := store.ReadVaultMetadata(ctx, vaultPath)
	if err != nil || len(readSlots) != 2 {
		t.Fatalf("expected 2 KeySlots (Passkey + rotated Master Password), got len=%d err=%v", len(readSlots), err)
	}

	var persistedPK vault.KeySlot
	for _, s := range readSlots {
		if s.Kind == vault.SlotKindPasskey {
			persistedPK = s
		}
	}
	unwrapped, err := env.UnwrapPasskeySlot(readHeader, persistedPK, prf)
	if err != nil {
		t.Fatalf("UnwrapPasskeySlot from SQLite failed: %v", err)
	}
	defer unwrapped.Zero()
	if !bytes.Equal(unwrapped.CloneBytes(), vaultKey.CloneBytes()) {
		t.Fatal("expected persisted Passkey KeySlot to unwrap exact 256-bit Vault Key")
	}

	// Replaced Master Password slot bytes must be scrubbed from both the Vault file and WAL.
	rawDB, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read raw vault file: %v", err)
	}
	if bytes.Contains(rawDB, pwSlot.WrappedKey) {
		t.Fatal("expected replaced Master Password wrapped_key to be zeroed by PRAGMA secure_delete")
	}
	if rawWAL, err := os.ReadFile(vaultPath + "-wal"); err == nil && bytes.Contains(rawWAL, pwSlot.WrappedKey) {
		t.Fatal("expected replaced Master Password wrapped_key to be checkpointed out of WAL")
	}
}

func TestStore_HardeningBlocksDSNInjectionForeignDBMutationAndMetadataTampering(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	store := vaultfile.NewStore(rand.Reader)

	// 1. Path containing URI special characters (% and #) works normally, while crafted ?_pragma= DSN
	// injection fails cleanly rather than opening the underlying Vault file.
	specialPath := filepath.Join(t.TempDir(), "my%20vault#1.nook")
	header, _ := vault.NewHeader(now, rand.Reader)
	params := vault.DefaultArgon2Params()
	params.Salt = bytes.Repeat([]byte{0x33}, vault.DefaultSaltLength)
	slotID, _ := id.NewV7(now, rand.Reader)
	slot, err := vault.NewMasterPasswordSlot(slotID, header.ID, "Master", params, []byte("wrapped"), now)
	if err != nil {
		t.Fatalf("NewMasterPasswordSlot: %v", err)
	}
	if err := store.CreateVault(ctx, specialPath, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault with special URI chars: %v", err)
	}
	if _, _, err := store.ReadVaultMetadata(ctx, specialPath); err != nil {
		t.Fatalf("ReadVaultMetadata with special URI chars: %v", err)
	}
	injectedPath := specialPath + "?_pragma=foreign_keys(0)"
	if _, err := store.OpenVault(ctx, injectedPath, header, testVaultKey(t)); err == nil {
		t.Fatal("expected DSN-injected vault path to fail")
	}

	// 2. Foreign non-WAL SQLite database with incompatible user_version must fail BEFORE WAL mutation.
	foreignPath := filepath.Join(t.TempDir(), "foreign.sqlite")
	rawForeign, err := sql.Open("sqlite", foreignPath)
	if err != nil {
		t.Fatalf("open foreign sqlite: %v", err)
	}
	if _, err := rawForeign.ExecContext(ctx, `PRAGMA journal_mode = DELETE; CREATE TABLE t (x INT); PRAGMA user_version = 42;`); err != nil {
		_ = rawForeign.Close()
		t.Fatalf("seed foreign sqlite: %v", err)
	}
	_ = rawForeign.Close()

	if _, err := store.OpenVault(ctx, foreignPath, header, testVaultKey(t)); !errors.Is(err, vaultfile.ErrUnsupportedVersion) {
		t.Fatalf("OpenVault foreign DB: err = %v, want ErrUnsupportedVersion", err)
	}
	if _, err := os.Stat(foreignPath + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no -wal sidecar created for foreign DB (stat err=%v)", err)
	}
	checkForeign, err := sql.Open("sqlite", foreignPath)
	if err != nil {
		t.Fatalf("reopen foreign sqlite: %v", err)
	}
	var mode string
	if err := checkForeign.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&mode); err != nil {
		_ = checkForeign.Close()
		t.Fatalf("query foreign journal_mode: %v", err)
	}
	_ = checkForeign.Close()
	if mode != "delete" {
		t.Fatalf("foreign SQLite journal_mode mutated to %q, want \"delete\"", mode)
	}

	// 3. ReadVaultMetadata rejects tampered format_version or mismatched key_slots.vault_id.
	tamperDB, err := sql.Open("sqlite", specialPath)
	if err != nil {
		t.Fatalf("open tamper sqlite: %v", err)
	}
	otherVaultID, _ := id.NewV7(now.Add(time.Minute), rand.Reader)
	if _, err := tamperDB.ExecContext(ctx, `UPDATE key_slots SET vault_id = ?`, otherVaultID.String()); err != nil {
		_ = tamperDB.Close()
		t.Fatalf("tamper slot vault_id: %v", err)
	}
	_ = tamperDB.Close()
	if _, _, err := store.ReadVaultMetadata(ctx, specialPath); !errors.Is(err, vault.ErrInvalidKeySlot) {
		t.Fatalf("ReadVaultMetadata tampered slot vault_id: err = %v, want ErrInvalidKeySlot", err)
	}

	tamperDB2, err := sql.Open("sqlite", specialPath)
	if err != nil {
		t.Fatalf("open tamper sqlite 2: %v", err)
	}
	if _, err := tamperDB2.ExecContext(ctx, `UPDATE vault_header SET format_version = 99`); err != nil {
		_ = tamperDB2.Close()
		t.Fatalf("tamper format_version: %v", err)
	}
	_ = tamperDB2.Close()
	if _, _, err := store.ReadVaultMetadata(ctx, specialPath); !errors.Is(err, vaultfile.ErrUnsupportedVersion) {
		t.Fatalf("ReadVaultMetadata tampered format_version: err = %v, want ErrUnsupportedVersion", err)
	}
}
