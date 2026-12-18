//go:build windows

package ownerfstest

import (
	"path/filepath"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	SIDEveryone               = "S-1-1-0"
	SIDLocalSystem            = "S-1-5-18"
	SIDAdministrators         = "S-1-5-32-544"
	FileAllAccess             = 0x1F01FF
	ObjectAndContainerInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
)

// ACEInfo describes one Access Control Entry read from a Windows DACL.
type ACEInfo struct {
	SID   string
	Mask  windows.ACCESS_MASK
	Flags uint8
	Type  uint8
}

// CurrentUserSID returns the SID string of the current process token user.
func CurrentUserSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

// LooseDir returns a temporary directory whose unprotected DACL lets Everyone read inheritably,
// so anything created inside that fails to block inheritance becomes readable by every local user.
func LooseDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	sd, err := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;" + CurrentUserSID(t) + ")(A;OICI;FR;;;WD)")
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

// ReadDACL returns whether path's DACL is protected (blocks inheritance) and its decoded ACEs.
func ReadDACL(t *testing.T, path string) (protected bool, aces []ACEInfo) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	for i := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		aces = append(aces, ACEInfo{SID: sid.String(), Mask: ace.Mask, Flags: ace.Header.AceFlags, Type: ace.Header.AceType})
	}
	return control&windows.SE_DACL_PROTECTED != 0, aces
}

// SIDs returns the sorted slice of SID strings present in aces.
func SIDs(aces []ACEInfo) []string {
	out := make([]string, 0, len(aces))
	for _, a := range aces {
		out = append(out, a.SID)
	}
	slices.Sort(out)
	return out
}

// AssertOwnerOnly verifies path has a protected DACL granting full access exclusively to the current user,
// LocalSystem, and Administrators with the expected ACE inheritance flags.
func AssertOwnerOnly(t *testing.T, path string, wantFlags uint8) {
	t.Helper()
	protected, aces := ReadDACL(t, path)
	if !protected {
		t.Fatalf("%s: DACL is not protected (inheritance enabled)", filepath.Base(path))
	}
	want := []string{CurrentUserSID(t), SIDLocalSystem, SIDAdministrators}
	slices.Sort(want)
	if got := SIDs(aces); !slices.Equal(got, want) {
		t.Fatalf("%s: DACL grants %v, want exactly %v", filepath.Base(path), got, want)
	}
	for _, a := range aces {
		if a.Type != windows.ACCESS_ALLOWED_ACE_TYPE || a.Mask != FileAllAccess || a.Flags != wantFlags {
			t.Fatalf("%s: unexpected ACE %+v (want allow, mask %#x, flags %#x)", filepath.Base(path), a, FileAllAccess, wantFlags)
		}
	}
}

// AssertInheritedOwnerOnly verifies path's DACL grants access exclusively to the current user,
// LocalSystem, and Administrators (e.g., for files created inside an owner-only directory).
func AssertInheritedOwnerOnly(t *testing.T, path string) {
	t.Helper()
	_, aces := ReadDACL(t, path)
	want := []string{CurrentUserSID(t), SIDLocalSystem, SIDAdministrators}
	slices.Sort(want)
	if got := SIDs(aces); !slices.Equal(got, want) {
		t.Fatalf("%s: DACL grants %v, want exactly %v", filepath.Base(path), got, want)
	}
}
