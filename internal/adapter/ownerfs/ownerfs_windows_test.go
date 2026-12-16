//go:build windows

package ownerfs_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs"
)

const (
	sidLocalSystem            = "S-1-5-18"
	sidAdministrators         = "S-1-5-32-544"
	fileAllAccess             = 0x1F01FF
	objectAndContainerInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
)

type aceInfo struct {
	sid   string
	mask  windows.ACCESS_MASK
	flags uint8
	typ   uint8
}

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

func assertOwnerOnly(t *testing.T, path string, wantFlags uint8) {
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
		info := aceInfo{sid: sid.String(), mask: ace.Mask, flags: ace.Header.AceFlags, typ: ace.Header.AceType}
		if info.typ != windows.ACCESS_ALLOWED_ACE_TYPE || info.mask != fileAllAccess || info.flags != wantFlags {
			t.Fatalf("%s: unexpected ACE %+v (want allow, mask %#x, flags %#x)", filepath.Base(path), info, fileAllAccess, wantFlags)
		}
		gotSIDs = append(gotSIDs, info.sid)
	}
	slices.Sort(gotSIDs)
	want := []string{currentUserSID(t), sidLocalSystem, sidAdministrators}
	slices.Sort(want)
	if !slices.Equal(gotSIDs, want) {
		t.Fatalf("%s: DACL grants %v, want exactly %v", filepath.Base(path), gotSIDs, want)
	}
}

func TestWindows_CreateFileAndDirsGetProtectedOwnerOnlyDACLs(t *testing.T) {
	loose := looseDir(t)

	// 1. CreateFile directly inside a loose (Everyone-readable) directory blocks inheritance.
	filePath := filepath.Join(loose, "private.dat")
	f, err := ownerfs.CreateFile(filePath)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	_ = f.Close()
	assertOwnerOnly(t, filePath, 0)

	// 2. EnsureDir creates an inheritable protected owner-only directory; files created inside inherit only owner-only entries.
	singleDir := filepath.Join(loose, ".ssh")
	created, err := ownerfs.EnsureDir(singleDir)
	if err != nil || !created {
		t.Fatalf("EnsureDir = %v, %v; want true, nil", created, err)
	}
	assertOwnerOnly(t, singleDir, objectAndContainerInherit)

	inner := filepath.Join(singleDir, "config")
	if err := os.WriteFile(inner, []byte("Host *\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Inherited entries from singleDir grant only user, SYSTEM, and Administrators.
	sd, err := windows.GetNamedSecurityInfo(inner, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var innerSIDs []string
	for i := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		innerSIDs = append(innerSIDs, sid.String())
	}
	slices.Sort(innerSIDs)
	want := []string{currentUserSID(t), sidLocalSystem, sidAdministrators}
	slices.Sort(want)
	if !slices.Equal(innerSIDs, want) {
		t.Fatalf("file inside owner-only dir grants %v, want exactly %v", innerSIDs, want)
	}

	// 3. EnsureDirAll creates missing parents and gives the leaf directory an inheritable protected owner-only DACL.
	nestedLeaf := filepath.Join(loose, "parent", "vaults")
	created, err = ownerfs.EnsureDirAll(nestedLeaf)
	if err != nil || !created {
		t.Fatalf("EnsureDirAll = %v, %v; want true, nil", created, err)
	}
	assertOwnerOnly(t, nestedLeaf, objectAndContainerInherit)
}
