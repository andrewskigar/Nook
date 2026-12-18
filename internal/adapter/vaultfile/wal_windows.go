//go:build windows

package vaultfile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"

	moderncsqlite "modernc.org/sqlite"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs"
)

// prepareWALSidecars pre-creates the SQLite -wal and -shm sidecar files with a protected owner-only DACL
// and enables SQLITE_FCNTL_PERSIST_WAL so SQLite reuses those protected files across sessions instead of
// unlinking them on close and recreating them with inherited parent-directory ACLs.
func prepareWALSidecars(ctx context.Context, db *sql.DB, path string) error {
	for _, sidecar := range []string{path + "-wal", path + "-shm"} {
		f, err := ownerfs.CreateFile(sidecar)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return fmt.Errorf("create owner-only sqlite sidecar %s: %w", sidecar, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close owner-only sqlite sidecar %s: %w", sidecar, err)
		}
	}

	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection for PERSIST_WAL: %w", err)
	}
	defer func() { _ = conn.Close() }()

	return conn.Raw(func(driverConn any) error {
		fc, ok := driverConn.(moderncsqlite.FileControl)
		if !ok {
			return errors.New("sqlite driver connection does not expose FileControl")
		}
		if _, err := fc.FileControlPersistWAL("main", 1); err != nil {
			return fmt.Errorf("enable SQLITE_FCNTL_PERSIST_WAL: %w", err)
		}
		return nil
	})
}
