//go:build windows

package identityfile_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/andrewskigar/nook/internal/adapter/identityfile"
)

const (
	sidEveryone               = "S-1-1-0"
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

// looseDir returns a temporary directory whose unprotected DACL lets Everyone read, inheritably, so anything
// created inside it that does not block inheritance becomes readable by every local user.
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

func readDACL(t *testing.T, path string) (protected bool, aces []aceInfo) {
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
		aces = append(aces, aceInfo{sid: sid.String(), mask: ace.Mask, flags: ace.Header.AceFlags, typ: ace.Header.AceType})
	}
	return control&windows.SE_DACL_PROTECTED != 0, aces
}

func sids(aces []aceInfo) []string {
	out := make([]string, 0, len(aces))
	for _, a := range aces {
		out = append(out, a.sid)
	}
	slices.Sort(out)
	return out
}

func assertOwnerOnly(t *testing.T, path string, wantFlags uint8) {
	t.Helper()
	protected, aces := readDACL(t, path)
	if !protected {
		t.Fatalf("%s: DACL is not protected (inheritance enabled)", filepath.Base(path))
	}
	want := []string{currentUserSID(t), sidLocalSystem, sidAdministrators}
	slices.Sort(want)
	if got := sids(aces); !slices.Equal(got, want) {
		t.Fatalf("%s: DACL grants %v, want exactly %v", filepath.Base(path), got, want)
	}
	for _, a := range aces {
		if a.typ != windows.ACCESS_ALLOWED_ACE_TYPE || a.mask != fileAllAccess || a.flags != wantFlags {
			t.Fatalf("%s: unexpected ACE %+v (want allow, mask %#x, flags %#x)", filepath.Base(path), a, fileAllAccess, wantFlags)
		}
	}
}

func TestWriter_WindowsPrivateFileGetsProtectedOwnerOnlyDACL(t *testing.T) {
	dir := looseDir(t)
	w := identityfile.NewWriter()
	privatePath := filepath.Join(dir, "id_ed25519")
	if err := w.WritePrivate(privatePath, []byte("key\n")); err != nil {
		t.Fatalf("WritePrivate: %v", err)
	}
	if err := w.WritePublic(privatePath+".pub", []byte("pub\n")); err != nil {
		t.Fatalf("WritePublic: %v", err)
	}

	assertOwnerOnly(t, privatePath, 0)

	// The public key keeps ordinary permissions: it inherits the directory's ACL, Everyone read included.
	_, pubACEs := readDACL(t, privatePath+".pub")
	if !slices.Contains(sids(pubACEs), sidEveryone) {
		t.Fatalf("expected public key file to keep inherited read access, got %v", sids(pubACEs))
	}
}

func TestWriter_WindowsPrivateDirGetsInheritableOwnerOnlyDACL(t *testing.T) {
	dir := filepath.Join(looseDir(t), ".ssh")
	w := identityfile.NewWriter()
	if err := w.CreatePrivateDir(dir); err != nil {
		t.Fatalf("CreatePrivateDir: %v", err)
	}
	assertOwnerOnly(t, dir, objectAndContainerInherit)

	// A file created inside by any tool inherits only the owner-only entries.
	inner := filepath.Join(dir, "config")
	if err := os.WriteFile(inner, []byte("Host *\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, aces := readDACL(t, inner)
	want := []string{currentUserSID(t), sidLocalSystem, sidAdministrators}
	slices.Sort(want)
	if got := sids(aces); !slices.Equal(got, want) {
		t.Fatalf("file inside private dir grants %v, want exactly %v", got, want)
	}
}

func TestWriter_WindowsEnsurePrivateDirCreatesOwnerOnlyDACL(t *testing.T) {
	dir := filepath.Join(looseDir(t), ".ssh")
	created, err := identityfile.NewWriter().EnsurePrivateDir(dir)
	if err != nil || !created {
		t.Fatalf("EnsurePrivateDir = %v, %v; want true, nil", created, err)
	}
	assertOwnerOnly(t, dir, objectAndContainerInherit)
}

func TestWriter_WindowsReplacedPrivateKeyGetsOwnerOnlyDACL(t *testing.T) {
	dir := looseDir(t)
	target := filepath.Join(dir, "id_ed25519")
	// The original inherits the loose directory ACL (Everyone can read).
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, aces := readDACL(t, target); !slices.Contains(sids(aces), sidEveryone) {
		t.Fatalf("precondition: original should inherit Everyone read, got %v", sids(aces))
	}

	staged, err := identityfile.NewWriter().StagePrivate(target, []byte("new\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := staged.Commit(); err != nil {
		t.Fatal(err)
	}
	assertOwnerOnly(t, target, 0)
}
