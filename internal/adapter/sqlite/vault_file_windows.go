//go:build windows

package sqlite

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

const (
	sidLocalSystem    = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	sidAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
)

// createVaultFile exclusively creates path with a protected owner-only DACL supplied in CreateFile,
// creating missing parent directories first (with an inheritable owner-only DACL on the leaf directory).
func createVaultFile(path string) error {
	dir := filepath.Dir(path)
	if err := ensureVaultDir(dir); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}

	sa, err := ownerOnlySecurityAttributes(false)
	if err != nil {
		return fmt.Errorf("create vault file: %w", err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("create vault file: %w", err)
	}

	h, err := windows.CreateFile(
		name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", vault.ErrVaultAlreadyExists, path)
		}
		return fmt.Errorf("create vault file: %w", err)
	}
	if err := windows.CloseHandle(h); err != nil {
		return fmt.Errorf("close newly created vault file: %w", err)
	}
	return nil
}

func ensureVaultDir(dir string) error {
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", dir)
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	parent := filepath.Dir(dir)
	if parent != dir {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}

	sa, err := ownerOnlySecurityAttributes(true)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(name, sa); err != nil {
		if errors.Is(err, fs.ErrExist) {
			if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
				return nil
			}
		}
		return err
	}
	return nil
}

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
