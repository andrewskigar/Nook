package secret

import (
	"errors"
	"fmt"
	"time"
)

// ErrKindMismatch reports a Secret change aimed at a Secret of a different Kind.
var ErrKindMismatch = errors.New("update fields do not match entry secret kind")

// Change is a kind-tagged modification of one Secret: exactly one of LoginChange, SecureNoteChange, APITokenChange,
// or SSHKeyChange. A Change owns its buffers until Apply hands them to the Secret.
type Change interface {
	// Kind reports which Secret Kind the change applies to.
	Kind() Kind
	// IsEmpty reports whether the change modifies nothing.
	IsEmpty() bool
	// Zero wipes the change's buffers.
	Zero()
	applyTo(v Value, at time.Time) error
}

// Apply modifies v by c at time at. The Secret enforces its own rules and checks everything before changing
// anything: on failure v is unchanged and c's buffers are wiped; on success v owns them. A nil change is a no-op.
func Apply(v Value, c Change, at time.Time) error {
	if c == nil {
		return nil
	}
	if v == nil {
		c.Zero()
		return errors.New("secret is nil")
	}
	if c.Kind() != v.Kind() {
		return rejectMismatch(c, v)
	}
	return c.applyTo(v, at)
}

func rejectMismatch(c Change, v Value) error {
	c.Zero()
	return fmt.Errorf("%w: %s change cannot apply to a %s secret", ErrKindMismatch, c.Kind(), v.Kind())
}
