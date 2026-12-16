//go:build windows

package sqlite_test

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

const (
	sidLocalSystem            = "S-1-5-18"
	sidAdministrators         = "S-1-5-32-544"
	objectAndContainerInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
)

func currentUserSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

func looseDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	sd, err := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;" + currentUserSID(t) + ")(A;OICI;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatalf("loosen temp dir ACL: %v", err)
	}
	return dir
}

func assertProtectedOwnerOnlyDACL(t *testing.T, path string, wantFlags uint8) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s: DACL is not protected (inheritance enabled)", filepath.Base(path))
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var gotSIDs []string
	for i := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		gotSIDs = append(gotSIDs, sid.String())
		if ace.Header.AceFlags != wantFlags {
			t.Fatalf("%s: ACE for %s has flags %#x, want %#x", filepath.Base(path), sid.String(), ace.Header.AceFlags, wantFlags)
		}
	}
	slices.Sort(gotSIDs)
	want := []string{currentUserSID(t), sidLocalSystem, sidAdministrators}
	slices.Sort(want)
	if !slices.Equal(gotSIDs, want) {
		t.Fatalf("%s: DACL grants %v, want exactly %v", filepath.Base(path), gotSIDs, want)
	}
}

func TestStore_WindowsVaultFileAndNewDirGetProtectedOwnerOnlyDACL(t *testing.T) {
	now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	header, _ := vault.NewHeader(now, rand.Reader)
	params := vault.DefaultArgon2Params()
	params.Salt = make([]byte, vault.DefaultSaltLength)
	slotID, _ := id.NewV7(now, rand.Reader)
	slot, err := vault.NewMasterPasswordSlotWithID(slotID, header.ID, "Master Password", params, []byte("wrapped-ciphertext"), now)
	if err != nil {
		t.Fatalf("NewMasterPasswordSlotWithID: %v", err)
	}
	store := sqlite.NewStore()

	// 1. Vault created inside an existing loose (Everyone-readable) directory still gets a protected owner-only DACL.
	loose := looseDir(t)
	directVault := filepath.Join(loose, "vault.nook")
	if err := store.CreateVault(context.Background(), directVault, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault (direct): %v", err)
	}
	assertProtectedOwnerOnlyDACL(t, directVault, 0)

	// 2. Vault created inside a newly created subdirectory also gives the directory an inheritable owner-only DACL.
	newSubDir := filepath.Join(loose, "nook-dir")
	nestedVault := filepath.Join(newSubDir, "vault.nook")
	if err := store.CreateVault(context.Background(), nestedVault, header, []vault.KeySlot{slot}); err != nil {
		t.Fatalf("CreateVault (nested): %v", err)
	}
	assertProtectedOwnerOnlyDACL(t, newSubDir, objectAndContainerInherit)
	assertProtectedOwnerOnlyDACL(t, nestedVault, 0)
}
