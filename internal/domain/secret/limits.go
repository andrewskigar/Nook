package secret

import (
	"errors"
	"fmt"
)

// ErrTooLarge reports a value over its size limit.
var ErrTooLarge = errors.New("input exceeds maximum allowed size")

// SizeLimit is the most bytes a sensitive value may have when it enters a Vault. Limits are checked when a Secret is
// added or changed, never when a stored one is opened, so changing them cannot lock anyone out of an Entry.
type SizeLimit int

const (
	// LineLimit applies to single-line values: Master Passwords, Login passwords, API Tokens, and SSH key passphrases.
	LineLimit SizeLimit = 64 * 1024
	// TextLimit applies to multi-line values: Secure Note content and SSH private keys.
	TextLimit SizeLimit = 1024 * 1024
)

// Check reports an error if value is over the limit.
func (l SizeLimit) Check(value *Bytes) error {
	if value.Len() > int(l) {
		return l.Exceeded()
	}
	return nil
}

// Exceeded returns the error for a value over the limit, for callers that stop reading before they hold all of it.
func (l SizeLimit) Exceeded() error {
	return fmt.Errorf("%w (limit %d bytes)", ErrTooLarge, int(l))
}
