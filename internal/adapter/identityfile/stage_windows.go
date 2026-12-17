//go:build windows

package identityfile

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isSharingViolation reports Windows ERROR_SHARING_VIOLATION from os.Root.Lstat on an exclusively locked
// regular file, allowing staging to proceed so commit reports any lock conflict cleanly.
func isSharingViolation(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
