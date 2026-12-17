package identityfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/andrewskigar/nook/internal/adapter/ownerfs"
)

// tempPrefix marks Nook's staged temporary files, which are hidden dotfiles beside their target.
const tempPrefix = ".nook-tmp-"

// maxStageAttempts bounds retries when a randomly named temporary file collides with an existing one.
const maxStageAttempts = 8

// stagedFile is a fully written and synced temporary file awaiting an atomic rename over its target inside root.
type stagedFile struct {
	root       *os.Root
	dir        string
	tmpBase    string
	targetBase string
}

// commit renames the temporary file over the target inside the pinned directory root. The rename keeps the
// temporary file's permissions (Unix mode or Windows DACL), so the target never holds the new content with looser
// permissions. renamed reports whether the rename itself succeeded before SyncDir ran.
func (s *stagedFile) commit() (renamed bool, err error) {
	if err := s.root.Rename(s.tmpBase, s.targetBase); err != nil {
		_ = s.root.Remove(s.tmpBase)
		return false, err
	}
	return true, ownerfs.SyncDir(s.dir)
}

// discard removes the temporary file, leaving the target untouched.
func (s *stagedFile) discard() error {
	if err := s.root.Remove(s.tmpBase); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// stageInRoot refuses a target that is a directory (a rename could not replace it), then writes content to a new,
// randomly named temporary file in target's pinned root through create, which applies final permissions at creation.
func stageInRoot(target rootTarget, content []byte, create func(*os.Root, string) (*os.File, error)) (*stagedFile, error) {
	if info, err := target.root.Lstat(target.base); err == nil && info.IsDir() {
		return nil, &fs.PathError{Op: "replace", Path: target.path, Err: errors.New("is a directory")}
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) && !isSharingViolation(err) {
		return nil, err
	}

	for range maxStageAttempts {
		tmpBase := tempPrefix + target.base + "-" + rand.Text()[:12]
		err := writeExclusiveInRoot(target.root, tmpBase, content, create)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &stagedFile{
			root:       target.root,
			dir:        target.dir,
			tmpBase:    tmpBase,
			targetBase: target.base,
		}, nil
	}
	return nil, fmt.Errorf("stage replacement for %s: could not create a unique temporary file", target.path)
}
