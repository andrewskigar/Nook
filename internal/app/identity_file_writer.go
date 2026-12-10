package app

// IdentityFileWriter is the narrow consumer-defined port through which SSH Key Export writes OpenSSH identity
// files to disk, keeping file-permission and platform policy out of the Application layer (ADR-0003 pattern).
//
// Write methods create the target exclusively: when the target already exists they fail with an error matching
// fs.ErrExist and leave the existing file untouched. A write that fails after creating its target removes it.
//
// Stage methods support deliberate replacement: they write the full content to a temporary file next to the target,
// created with the target's final permissions, without touching the target. Committing the staged file atomically
// renames it over the target; discarding it removes the temporary file.
type IdentityFileWriter interface {
	// Exists reports whether anything (file, directory, or symlink) is present at path.
	Exists(path string) (bool, error)
	// WritePrivate creates path readable and writable by the owner only, with restrictive permissions
	// applied at creation, and writes content to it.
	WritePrivate(path string, content []byte) error
	// WritePublic creates path readable by everyone and writable by the owner, and writes content to it.
	WritePublic(path string, content []byte) error
	// StagePrivate stages owner-only content to replace path. It fails without staging anything when path is a
	// directory.
	StagePrivate(path string, content []byte) (StagedIdentityFile, error)
	// StagePublic stages world-readable content to replace path. It fails without staging anything when path is a
	// directory.
	StagePublic(path string, content []byte) (StagedIdentityFile, error)
	// EnsurePrivateDir makes sure the directory path exists, creating it (but never its parent) with owner-only
	// permissions applied at creation when it is missing. It reports whether it created the directory, and fails
	// when something other than a directory (or a symlink to one) is present at path.
	EnsurePrivateDir(path string) (created bool, err error)
	// Remove deletes a file this export created, used to roll back a partially written keypair.
	Remove(path string) error
}

// StagedIdentityFile is identity file content fully written next to its target, awaiting Commit or Discard.
type StagedIdentityFile interface {
	// Commit atomically replaces the target with the staged content.
	Commit() error
	// Discard removes the staged content, leaving the target untouched.
	Discard() error
}
