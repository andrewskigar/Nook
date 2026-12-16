//go:build !windows

package sqlite

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/andrewskigar/nook/internal/domain/vault"
)

// createVaultFile exclusively creates path with mode 0600 (pinned via Chmod against umask).
func createVaultFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", vault.ErrVaultAlreadyExists, path)
		}
		return fmt.Errorf("create vault file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("set vault file permissions: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close newly created vault file: %w", err)
	}
	return nil
}
