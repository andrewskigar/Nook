package id

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// ShortLength is the compact 18-character UUIDv7 prefix shown in CLI tables and used for prefix selection.
	ShortLength = 18

	// MinPrefixHexLen is the minimum number of hex digits required for a UUID prefix selector.
	MinPrefixHexLen = 4
)

// UUID is a 128-bit RFC 9562 identifier value object.
type UUID [16]byte

var (
	ErrInvalidUUID   = errors.New("invalid UUID format")
	ErrEmptySelector = errors.New("selector is required")
	ErrNotFound      = errors.New("not found")
)

// NewV7 generates a time-ordered RFC 9562 UUIDv7 using millisecond precision and 74 random bits.
func NewV7(now time.Time, entropy io.Reader) (UUID, error) {
	if entropy == nil {
		return UUID{}, errors.New("entropy source is required")
	}

	var u UUID
	if _, err := io.ReadFull(entropy, u[6:]); err != nil {
		return UUID{}, fmt.Errorf("read UUIDv7 entropy: %w", err)
	}

	ms := uint64(max(now.UTC().UnixMilli(), 0))
	u[0] = byte(ms >> 40)
	u[1] = byte(ms >> 32)
	u[2] = byte(ms >> 24)
	u[3] = byte(ms >> 16)
	u[4] = byte(ms >> 8)
	u[5] = byte(ms)

	// RFC 9562 Section 5.7: 4-bit version 0b0111 (7) and 2-bit variant 0b10.
	u[6] = (u[6] & 0x0F) | 0x70
	u[8] = (u[8] & 0x3F) | 0x80
	return u, nil
}

// Parse parses a canonical 36-character hyphenated UUID string.
func Parse(s string) (UUID, error) {
	s = strings.TrimSpace(s)
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return UUID{}, fmt.Errorf("%w: %q", ErrInvalidUUID, s)
	}

	var rawHex [32]byte
	copy(rawHex[0:8], s[0:8])
	copy(rawHex[8:12], s[9:13])
	copy(rawHex[12:16], s[14:18])
	copy(rawHex[16:20], s[19:23])
	copy(rawHex[20:32], s[24:36])

	var u UUID
	if _, err := hex.Decode(u[:], rawHex[:]); err != nil {
		return UUID{}, fmt.Errorf("%w: %w", ErrInvalidUUID, err)
	}
	return u, nil
}

// IsZero reports whether all 16 bytes of the UUID are zero.
func (u UUID) IsZero() bool {
	return u == UUID{}
}

// Bytes returns a copy of the raw 16-byte representation.
func (u UUID) Bytes() [16]byte {
	return u
}

// Compare orders two UUIDs identically to their canonical lowercase hex strings without allocating.
func (u UUID) Compare(other UUID) int {
	return bytes.Compare(u[:], other[:])
}

// String formats the UUID as canonical lowercase 8-4-4-4-12 hex.
func (u UUID) String() string {
	var out [36]byte
	hex.Encode(out[0:8], u[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], u[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], u[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], u[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], u[10:16])
	return string(out[:])
}

// Short returns the canonical 18-character hyphenated UUIDv7 prefix for CLI tables and prefix lookup.
func (u UUID) Short() string {
	return u.String()[:ShortLength]
}

// HasHexPrefix reports whether u's lowercase unhyphenated hex representation begins with normPrefix
// without allocating.
func (u UUID) HasHexPrefix(normPrefix string) bool {
	if len(normPrefix) == 0 || len(normPrefix) > 32 {
		return false
	}
	var hexBuf [32]byte
	hex.Encode(hexBuf[:], u[:])
	for i := range len(normPrefix) {
		if hexBuf[i] != normPrefix[i] {
			return false
		}
	}
	return true
}

// NormalizeHexPrefix strips hyphens and lowercases s if every remaining character is a hex digit
// and between minHexLen and 32 hex digits are present.
func NormalizeHexPrefix(s string, minHexLen int) (string, bool) {
	var b strings.Builder
	b.Grow(min(len(s), 32))
	for i := range len(s) {
		c := s[i]
		switch {
		case c == '-':
			continue
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'a' && c <= 'f':
			b.WriteByte(c)
		case c >= 'A' && c <= 'F':
			b.WriteByte(c + ('a' - 'A'))
		default:
			return "", false
		}
	}
	if b.Len() < minHexLen || b.Len() > 32 {
		return "", false
	}
	return b.String(), true
}

// ResolveSelector locates one item by exact UUIDv7, case-insensitive name, or unique hex ID prefix.
// When multiple items match by name or prefix, ambiguous holds all matches and err is nil.
func ResolveSelector[T any](
	items []T,
	selector string,
	getID func(T) UUID,
	getName func(T) string,
) (matched T, ambiguous []T, sel string, err error) {
	sel = strings.TrimSpace(selector)
	if sel == "" {
		return matched, nil, "", ErrEmptySelector
	}

	if exactID, parseErr := Parse(sel); parseErr == nil {
		for _, item := range items {
			if getID(item) == exactID {
				return item, nil, sel, nil
			}
		}
		return matched, nil, sel, ErrNotFound
	}

	var nameMatches []T
	for _, item := range items {
		if strings.EqualFold(getName(item), sel) {
			nameMatches = append(nameMatches, item)
		}
	}
	if len(nameMatches) == 1 {
		return nameMatches[0], nil, sel, nil
	}
	if len(nameMatches) > 1 {
		return matched, nameMatches, sel, nil
	}

	if normPrefix, ok := NormalizeHexPrefix(sel, MinPrefixHexLen); ok {
		var prefixMatches []T
		for _, item := range items {
			if getID(item).HasHexPrefix(normPrefix) {
				prefixMatches = append(prefixMatches, item)
			}
		}
		if len(prefixMatches) == 1 {
			return prefixMatches[0], nil, sel, nil
		}
		if len(prefixMatches) > 1 {
			return matched, prefixMatches, sel, nil
		}
	}

	return matched, nil, sel, ErrNotFound
}
