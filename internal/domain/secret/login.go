package secret

import (
	"crypto/subtle"
	"errors"
	"time"
)

// Kind identifies the concrete variant of an Entry's Secret.
type Kind string

const (
	KindLogin Kind = "login"

	// MaxPasswordHistory bounds how many previously active Login passwords are retained on rotation.
	MaxPasswordHistory = 5
)

var (
	ErrEmptyLoginPassword = errors.New("login password cannot be empty")
	ErrUnsupportedKind    = errors.New("unsupported secret kind")
)

// Value is the polymorphic domain contract implemented by typed Entry Secrets.
type Value interface {
	Kind() Kind
	Validate() error
	Zero()
}

// PasswordHistoryEntry records a previously active Login password and when it was rotated out.
type PasswordHistoryEntry struct {
	Password  *Bytes
	RotatedAt time.Time
}

// Zero clears the historical password buffer.
func (h *PasswordHistoryEntry) Zero() {
	if h == nil {
		return
	}
	h.Password.Zero()
}

// Login is the Secret variant representing authentication credentials for an external service.
type Login struct {
	Password *Bytes
	Notes    string
	History  []PasswordHistoryEntry
}

// NewLogin validates and constructs a new Login Secret transferring ownership of password.
func NewLogin(password *Bytes, notes string) (*Login, error) {
	l := &Login{
		Password: password,
		Notes:    notes,
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return l, nil
}

// Kind returns KindLogin.
func (l *Login) Kind() Kind {
	return KindLogin
}

// Validate enforces domain invariants on a Login Secret.
func (l *Login) Validate() error {
	if l == nil || l.Password == nil || l.Password.Len() == 0 {
		return ErrEmptyLoginPassword
	}
	return nil
}

// RotatePassword replaces the Login password when distinct, prepending the prior password into Password History (capped at 5) and zeroing evicted secrets.
func (l *Login) RotatePassword(newPassword *Bytes, rotatedAt time.Time) error {
	if l == nil {
		newPassword.Zero()
		return errors.New("login secret is nil")
	}
	if newPassword == nil || newPassword.Len() == 0 {
		newPassword.Zero()
		return ErrEmptyLoginPassword
	}

	curBuf := l.Password.CloneBytes()
	newBuf := newPassword.CloneBytes()
	same := subtle.ConstantTimeCompare(curBuf, newBuf) == 1
	clear(curBuf)
	clear(newBuf)

	if same {
		newPassword.Zero()
		return nil
	}

	nextHistory := make([]PasswordHistoryEntry, 0, min(len(l.History)+1, MaxPasswordHistory))
	nextHistory = append(nextHistory, PasswordHistoryEntry{
		Password:  l.Password,
		RotatedAt: rotatedAt.UTC(),
	})

	for i := range l.History {
		if len(nextHistory) < MaxPasswordHistory {
			nextHistory = append(nextHistory, l.History[i])
		} else {
			l.History[i].Zero()
			l.History[i] = PasswordHistoryEntry{}
		}
	}

	l.History = nextHistory
	l.Password = newPassword
	return nil
}

// Zero overwrites the current password and all historical password buffers in memory.
func (l *Login) Zero() {
	if l == nil {
		return
	}
	l.Password.Zero()
	for i := range l.History {
		l.History[i].Zero()
	}
}
