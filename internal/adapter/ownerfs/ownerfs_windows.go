//go:build windows

package ownerfs

import (
	"fmt"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Well-known SIDs granted full control alongside the current user, matching what OpenSSH for Windows and
// Windows user-profile private files expect.
const (
	sidLocalSystem    = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	sidAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
)

// CreateFile exclusively creates path (CREATE_NEW) with a protected owner-only DACL supplied in the CreateFile
// security attributes, so the file never exists with inherited or default permissions.
func CreateFile(path string) (*os.File, error) {
	sa, err := ownerOnlySecurityAttributes(false)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(
		name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, // exclusive access while the caller writes initial contents
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		// CREATE_NEW reports ERROR_FILE_EXISTS, which matches fs.ErrExist.
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// createOwnerOnlyDir creates path with a protected owner-only DACL whose entries are inherited by the files and
// subdirectories later created inside it.
func createOwnerOnlyDir(path string) error {
	sa, err := ownerOnlySecurityAttributes(true)
	if err != nil {
		return &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	if err := windows.CreateDirectory(name, sa); err != nil {
		return &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// ownerOnlySecurityAttributes builds security attributes carrying a protected DACL ("P": inheritance from the
// parent disabled) that grants full control only to the current user, SYSTEM, and Administrators. For directories
// the entries are marked object- and container-inherit so the directory's contents get the same protection.
func ownerOnlySecurityAttributes(forDirectory bool) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("look up current user SID: %w", err)
	}
	inherit := ""
	if forDirectory {
		inherit = "OICI"
	}
	sddl := fmt.Sprintf("D:P(A;%[1]s;FA;;;%[2]s)(A;%[1]s;FA;;;%[3]s)(A;%[1]s;FA;;;%[4]s)",
		inherit, user.User.Sid.String(), sidLocalSystem, sidAdministrators)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build owner-only security descriptor: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

// SyncDir is a no-op on Windows: directories cannot be opened for FlushFileBuffers, and NTFS journals rename
// metadata itself.
func SyncDir(string) error {
	return nil
}
