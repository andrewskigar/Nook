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

// NewLogin validates and constructs a new Login Secret transferring ownership of password (wiping it on error).
func NewLogin(password *Bytes, notes string) (*Login, error) {
	l := &Login{
		Password: password,
		Notes:    notes,
	}
	if err := l.Validate(); err != nil {
		password.Zero()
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
	return validateRotationHistory(l.History)
}

// CheckSize reports whether the password fits LineLimit.
func (l *Login) CheckSize() error { return LineLimit.Check(l.Password) }

// RotatePassword replaces the Login password when distinct, prepending the prior password into Rotation History (capped at 5) and zeroing evicted secrets.
func (l *Login) RotatePassword(newPassword *Bytes, rotatedAt time.Time) error {
	if l == nil {
		newPassword.Zero()
		return errors.New("login secret is nil")
	}
	nextPw, nextHist, _, err := rotateCredential(l.Password, l.History, newPassword, rotatedAt, ErrEmptyLoginPassword)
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
	zeroRotationHistory(l.History)
}

// LoginChange modifies a Login: an optional new password (rotated into Rotation History) and optional notes.
type LoginChange struct {
	NewPassword *Bytes
	Notes       *string
}

// Kind returns KindLogin.
func (LoginChange) Kind() Kind { return KindLogin }

// IsEmpty reports whether the change sets neither a password nor notes.
func (c LoginChange) IsEmpty() bool { return c.NewPassword == nil && c.Notes == nil }

// Zero wipes the new password buffer.
func (c LoginChange) Zero() { c.NewPassword.Zero() }

func (c LoginChange) checkSize() error { return LineLimit.Check(c.NewPassword) }

func (c LoginChange) applyTo(v Value, at time.Time) error {
	l, ok := v.(*Login)
	if !ok {
		return rejectMismatch(c, v)
	}
	if l == nil {
		c.Zero()
		return errors.New("login secret is nil")
	}
	if c.NewPassword != nil {
		if err := l.RotatePassword(c.NewPassword, at); err != nil {
			return err
		}
	}
	if c.Notes != nil {
		l.Notes = *c.Notes
	}
	return nil
}

// Fields lists the Login's Secret Fields; its password is the Primary Field and keeps Rotation History.
func (l *Login) Fields(time.Time) FieldSet {
	return FieldSet{
		Fields: []Field{
			sensitiveField("password", "Password", l.Password),
			textField("notes", "Notes", l.Notes),
		},
		Primary:      "password",
		KeepsHistory: true,
		History:      l.History,
	}
}
