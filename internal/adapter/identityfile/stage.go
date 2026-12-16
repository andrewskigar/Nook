package identityfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs"
)

// tempPrefix marks Nook's staged temporary files, which are hidden dotfiles beside their target.
const tempPrefix = ".nook-tmp-"

// maxStageAttempts bounds retries when a randomly named temporary file collides with an existing one.
const maxStageAttempts = 8

// stagedFile is a fully written and synced temporary file awaiting an atomic rename over its target.
type stagedFile struct {
	tmp    string
	target string
}

// commit renames the temporary file over the target. The rename keeps the temporary file's permissions (Unix mode
// or Windows DACL), so the target never holds the new content with looser permissions. On Unix the directory is
// synced so the rename survives a crash.
func (s *stagedFile) commit() error {
	if err := os.Rename(s.tmp, s.target); err != nil {
		_ = os.Remove(s.tmp)
		return err
	}
	return ownerfs.SyncDir(filepath.Dir(s.target))
}

// discard removes the temporary file, leaving the target untouched.
func (s *stagedFile) discard() error {
	if err := os.Remove(s.tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// stage refuses a target that is a directory (a rename could not replace it), then writes content to a new,
// randomly named temporary file in the target's directory through create, which applies the final permissions
// at creation.
func stage(target string, content []byte, create func(string) (*os.File, error)) (*stagedFile, error) {
	if info, err := os.Lstat(target); err == nil && info.IsDir() {
		return nil, &fs.PathError{Op: "replace", Path: target, Err: errors.New("is a directory")}
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	dir, base := filepath.Split(target)
	for range maxStageAttempts {
		tmp := filepath.Join(dir, tempPrefix+base+"-"+rand.Text()[:12])
		err := writeExclusive(tmp, content, create)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &stagedFile{tmp: tmp, target: target}, nil
	}
	return nil, fmt.Errorf("stage replacement for %s: could not create a unique temporary file", target)
}
