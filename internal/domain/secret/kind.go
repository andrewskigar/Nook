package secret

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Kind identifies the concrete variant of an Entry's Secret.
type Kind string

const (
	KindLogin      Kind = "login"
	KindSecureNote Kind = "secure-note"
	KindAPIToken   Kind = "api-token"
	KindSSHKey     Kind = "ssh-key"
)

// ErrUnsupportedKind reports an unknown or unsupported Secret Kind discriminator.
var ErrUnsupportedKind = errors.New("unsupported secret kind")

// Value is the polymorphic domain contract implemented by typed Entry Secrets.
type Value interface {
	Kind() Kind
	Validate() error
	Zero()
	// Fields lists the Secret's Secret Fields as of at, which decides time-dependent marks such as expiry.
	Fields(at time.Time) SecretFields
}

// IsValid reports whether k is one of the canonical supported Secret kinds.
func (k Kind) IsValid() bool {
	switch k {
	case KindLogin, KindSecureNote, KindAPIToken, KindSSHKey:
		return true
	default:
		return false
	}
}

// ParseKind normalizes and validates a raw Secret kind slug.
func ParseKind(raw string) (Kind, error) {
	k := Kind(strings.ToLower(strings.TrimSpace(raw)))
	if !k.IsValid() {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedKind, strings.TrimSpace(raw))
	}
	return k, nil
}
