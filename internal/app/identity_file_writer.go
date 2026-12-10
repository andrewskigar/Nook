package app

// IdentityFileWriter is the narrow consumer-defined port through which SSH Key Export writes OpenSSH identity
// files to disk, keeping file-permission and platform policy out of the Application layer (ADR-0003 pattern).
//
// Write methods create the target exclusively: when the target already exists they fail with an error matching
// fs.ErrExist and leave the existing file untouched. A write that fails after creating its target removes it.
type IdentityFileWriter interface {
	// Exists reports whether anything (file, directory, or symlink) is present at path.
	Exists(path string) (bool, error)
	// WritePrivate creates path readable and writable by the owner only, with restrictive permissions
	// applied at creation, and writes content to it.
	WritePrivate(path string, content []byte) error
	// WritePublic creates path readable by everyone and writable by the owner, and writes content to it.
	WritePublic(path string, content []byte) error
	// EnsurePrivateDir makes sure the directory path exists, creating it (but never its parent) with owner-only
	// permissions applied at creation when it is missing. It reports whether it created the directory, and fails
	// when something other than a directory (or a symlink to one) is present at path.
	EnsurePrivateDir(path string) (created bool, err error)
	// Remove deletes a file this export created, used to roll back a partially written keypair.
	Remove(path string) error
}
