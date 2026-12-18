// Package ownerfs provides cross-platform owner-only exclusive file and directory creation.
//
// Files and directories are created owner-only from their first byte: Unix mode 0600/0700 (pinned with Chmod
// against the process umask), or on Windows a protected DACL (inheritance disabled) granting full control only
// to the current user, NT AUTHORITY\SYSTEM, and BUILTIN\Administrators supplied directly in the Win32 create call.
package ownerfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

var errNotDirectory = errors.New("exists and is not a directory")

// EnsureDir leaves an existing directory (or symlink to one) untouched and reports created=false; when path is
// missing it creates it owner-only (never creating its parent). Anything else at path is an error.
func EnsureDir(path string) (created bool, err error) {
	path = filepath.Clean(path)
	if info, err := os.Stat(path); err == nil {
		if !info.IsDir() {
			return false, &fs.PathError{Op: "mkdir", Path: path, Err: errNotDirectory}
		}
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}

	if err := createOwnerOnlyDir(path); err != nil {
		// A racing process may have created it in the meantime; accept it only if it is a directory.
		if errors.Is(err, fs.ErrExist) {
			if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
				return false, nil
			}
		}
		return false, err
	}
	return true, nil
}

// EnsureDirAll ensures path exists as a directory, creating any missing parent directories first and creating
// the leaf directory itself with owner-only permissions (protected inheritable DACL on Windows; umask-pinned 0700
// on Unix). It reports whether the leaf directory was created.
func EnsureDirAll(path string) (created bool, err error) {
	path = filepath.Clean(path)
	if info, err := os.Stat(path); err == nil {
		if !info.IsDir() {
			return false, &fs.PathError{Op: "mkdir", Path: path, Err: errNotDirectory}
		}
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}

	parent := filepath.Dir(path)
	if parent != path {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return false, err
		}
	}
	return EnsureDir(path)
}
