package vault

import (
	"unicode/utf8"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// MasterPassword is a user-memorized secret that has been checked: holding one made by NewMasterPassword means it is
// neither empty nor over secret.LineLimit. Copies share one buffer, so Zero on any of them wipes it for all.
type MasterPassword struct {
	raw *secret.Bytes
}

// NewMasterPassword takes ownership of raw and checks it, wiping it on failure.
func NewMasterPassword(raw *secret.Bytes) (MasterPassword, error) {
	if raw.IsZeroed() {
		return MasterPassword{}, ErrEmptyMasterPassword
	}
	if err := secret.LineLimit.Check(raw); err != nil {
		raw.Zero()
		return MasterPassword{}, err
	}
	return MasterPassword{raw: raw.Take()}, nil
}

// CloneBytes returns a copy of the password that the caller must wipe. It fails for a MasterPassword that was wiped
// or never constructed, so neither can ever reach key derivation.
func (p MasterPassword) CloneBytes() ([]byte, error) {
	if p.IsZeroed() {
		return nil, ErrEmptyMasterPassword
	}
	return p.raw.CloneBytes(), nil
}

// Equal compares two Master Passwords in constant time.
func (p MasterPassword) Equal(other MasterPassword) bool { return p.raw.Equal(other.raw) }

// IsShort reports whether the password has fewer than RecommendedMinMasterPasswordLength Unicode characters.
func (p MasterPassword) IsShort() bool {
	raw := p.raw.CloneBytes()
	defer clear(raw)
	return utf8.RuneCount(raw) < RecommendedMinMasterPasswordLength
}

// IsZeroed reports whether the password was wiped or never constructed.
func (p MasterPassword) IsZeroed() bool { return p.raw.IsZeroed() }

// Zero wipes the password.
func (p MasterPassword) Zero() { p.raw.Zero() }
