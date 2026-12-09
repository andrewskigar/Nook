package secret

import (
	"errors"
	"time"
)

// ErrEmptyLoginPassword reports an empty password supplied to a Login Secret.
var ErrEmptyLoginPassword = errors.New("login password cannot be empty")

// Login is the Secret variant representing password-based authentication credentials for an external service.
type Login struct {
	Password *Bytes
	Notes    string
	History  []RotationHistoryEntry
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

// RotatePassword replaces the Login password when distinct, prepending the prior password into Rotation History (capped at 5) and zeroing evicted secrets.
func (l *Login) RotatePassword(newPassword *Bytes, rotatedAt time.Time) error {
	if l == nil {
		newPassword.Zero()
		return errors.New("login secret is nil")
	}
	nextPw, nextHist, _, err := RotateCredential(l.Password, l.History, newPassword, rotatedAt, ErrEmptyLoginPassword)
	if err != nil {
		return err
	}
	l.Password = nextPw
	l.History = nextHist
	return nil
}

// Zero overwrites the current password and all historical password buffers in memory.
func (l *Login) Zero() {
	if l == nil {
		return
	}
	l.Password.Zero()
	ZeroRotationHistory(l.History)
}
