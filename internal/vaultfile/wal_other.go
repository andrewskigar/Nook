//go:build !windows

package vaultfile

import (
	"context"
	"database/sql"
)

// prepareWALSidecars is a no-op on non-Windows platforms where SQLite copies the main Vault file's 0600 mode
// onto -wal and -shm sidecar files automatically.
func prepareWALSidecars(context.Context, *sql.DB, string) error {
	return nil
}
