package secret

import (
	"bytes"
	"crypto/subtle"
)

const redactedLabel = "[REDACTED]"

// Bytes wraps sensitive raw bytes and zeroes its full backing slice capacity on cleanup.
type Bytes struct {
	buf []byte
}

// NewBytes copies src into a new zeroing Bytes container.
func NewBytes(src []byte) *Bytes {
	return &Bytes{buf: bytes.Clone(src)}
}

// NewString copies s into a new zeroing Bytes container.
func NewString(s string) *Bytes {
	cp := make([]byte, len(s))
	copy(cp, s)
	return &Bytes{buf: cp}
}

// TakeBytes wraps an owned byte slice directly without copying so callers
// transferring ownership do not leave an unzeroed duplicate buffer behind.
func TakeBytes(owned []byte) *Bytes {
	return &Bytes{buf: owned}
}

// Take transfers ownership of b's underlying buffer to a new Bytes container and detaches b
// without allocating or copying plaintext bytes.
func (b *Bytes) Take() *Bytes {
	if b == nil || b.buf == nil {
		return nil
	}
	taken := &Bytes{buf: b.buf}
	b.buf = nil
	return taken
}

// Equal compares two secret Bytes containers in constant time without cloning plaintext buffers.
func (b *Bytes) Equal(other *Bytes) bool {
	var left, right []byte
	if b != nil {
		left = b.buf
	}
	if other != nil {
		right = other.buf
	}
	return subtle.ConstantTimeCompare(left, right) == 1
}

// CloneBytes returns an independent copy of the secret bytes, or nil if zeroed.
func (b *Bytes) CloneBytes() []byte {
	if b == nil || len(b.buf) == 0 {
		return nil
	}
	return bytes.Clone(b.buf)
}

// UnsafeString returns the secret as a Go string for explicit output boundaries.
func (b *Bytes) UnsafeString() string {
	if b == nil || len(b.buf) == 0 {
		return ""
	}
	return string(b.buf)
}

// String intentionally redacts the secret so fmt/log formatting never leaks it.
func (b *Bytes) String() string {
	return redactedLabel
}

// GoString intentionally redacts the secret under %#v formatting.
func (b *Bytes) GoString() string {
	return redactedLabel
}

// Len returns the byte length of the held secret, or 0 if nil or zeroed.
func (b *Bytes) Len() int {
	if b == nil {
		return 0
	}
	return len(b.buf)
}

// IsZeroed reports whether the container is nil or has no remaining secret bytes.
func (b *Bytes) IsZeroed() bool {
	return b == nil || len(b.buf) == 0
}

// Zero overwrites the full underlying slice capacity with zeroes and releases the buffer.
func (b *Bytes) Zero() {
	if b == nil || b.buf == nil {
		return
	}
	clear(b.buf[:cap(b.buf)])
	b.buf = nil
}
