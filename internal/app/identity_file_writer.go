package app

// IdentityKeypairWrite describes one transactional SSH Key Export write to disk.
//
// PrivatePath is created owner-only from its first byte; PublicPath (when non-empty) is created world-readable.
// Both payloads are normalized to OpenSSH LF line endings with a single trailing newline before writing.
// When EnsureDir is non-empty, the directory (never its parent) is created owner-only if missing.
// When Force is false, any existing target fails with ErrIdentityFileExists without modifying existing files, and
// a public-key write failure rolls back the newly created private key. When Force is true, replacements are staged
// in temporary files beside each target and atomically renamed into place, reporting ErrIdentityKeypairMismatch if
// the private key was replaced but the public key rename failed.
type IdentityKeypairWrite struct {
	PrivatePath string
	PrivateKey  []byte
	PublicPath  string
	PublicKey   []byte
	EnsureDir   string
	Force       bool
}

// IdentityFileWriter is the narrow consumer-defined port through which SSH Key Export writes OpenSSH identity
// files to disk, keeping filesystem atomicity, LF formatting, and platform permission policy out of internal/app
// (ADR-0003 pattern).
type IdentityFileWriter interface {
	WriteKeypair(req IdentityKeypairWrite) (createdDir string, err error)
}
