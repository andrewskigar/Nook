//go:build windows

package sqlite_test

import (
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs/ownerfstest"
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestStore_WindowsVaultFileAndNewDirGetProtectedOwnerOnlyDACL(t *testing.T) {
	now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	header, _ := vault.NewHeader(now, rand.Reader)
	params := vault.DefaultArgon2Params()
	params.Salt = make([]byte, vault.DefaultSaltLength)
	slotID, _ := id.NewV7(now, rand.Reader)
	slot, err := vault.NewMasterPasswordSlot(slotID, header.ID, "Master Password", params, []byte("wrapped-ciphertext"), now)
	if err != nil {
		t.Fatalf("NewMasterPasswordSlot: %v", err)
	}
	store := sqlite.NewStore()

	// 1. Vault created inside an existing loose (Everyone-readable) directory gets protected owner-only DACLs
	// on vault.nook AND its -wal/-shm sidecars across open sessions and closes.
	loose := ownerfstest.LooseDir(t)
	directVault := filepath.Join(loose, "vault.nook")
	if err := store.CreateVault(t.Context(), directVault, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault (direct): %v", err)
	}
	ownerfstest.AssertOwnerOnly(t, directVault, 0)
	ownerfstest.AssertOwnerOnly(t, directVault+"-wal", 0)
	ownerfstest.AssertOwnerOnly(t, directVault+"-shm", 0)

	sess, err := store.OpenSession(t.Context(), directVault)
	if err != nil {
		t.Fatalf("OpenSession (direct): %v", err)
	}
	eid, _ := id.NewV7(now, rand.Reader)
	if err := sess.InEntryWriteTx(t.Context(), func(tx app.EntryWriteTx) error {
		return tx.InsertEntryCiphertexts(t.Context(), eid, []byte("meta-ct"), []byte("secret-ct"))
	}); err != nil {
		t.Fatalf("InsertEntryCiphertexts: %v", err)
	}
	// Sidecars must stay owner-only while the write session is actively open AND after Close().
	ownerfstest.AssertOwnerOnly(t, directVault+"-wal", 0)
	ownerfstest.AssertOwnerOnly(t, directVault+"-shm", 0)
	if err := sess.Close(); err != nil {
		t.Fatalf("Close session: %v", err)
	}
	ownerfstest.AssertOwnerOnly(t, directVault+"-wal", 0)
	ownerfstest.AssertOwnerOnly(t, directVault+"-shm", 0)

	// 2. Vault created inside a newly created subdirectory also gives the directory an inheritable owner-only DACL.
	newSubDir := filepath.Join(loose, "nook-dir")
	nestedVault := filepath.Join(newSubDir, "vault.nook")
	if err := store.CreateVault(t.Context(), nestedVault, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault (nested): %v", err)
	}
	ownerfstest.AssertOwnerOnly(t, newSubDir, ownerfstest.ObjectAndContainerInherit)
	ownerfstest.AssertOwnerOnly(t, nestedVault, 0)
	ownerfstest.AssertOwnerOnly(t, nestedVault+"-wal", 0)
	ownerfstest.AssertOwnerOnly(t, nestedVault+"-shm", 0)
}
