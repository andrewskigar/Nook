package secret

const redactedLabel = "[REDACTED]"

// Bytes wraps sensitive raw bytes and zeroes its backing memory on cleanup.
type Bytes struct {
	buf []byte
}

// NewBytes copies src into a new zeroing Bytes container.
func NewBytes(src []byte) *Bytes {
	cp := make([]byte, len(src))
	copy(cp, src)
	return &Bytes{buf: cp}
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

// CloneBytes returns an independent copy of the secret bytes, or nil if zeroed.
func (b *Bytes) CloneBytes() []byte {
	if b == nil || len(b.buf) == 0 {
		return nil
	}
	cp := make([]byte, len(b.buf))
	copy(cp, b.buf)
	return cp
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

// Zero overwrites the underlying slice memory with zeroes and releases the buffer.
func (b *Bytes) Zero() {
	if b == nil || b.buf == nil {
		return
	}
	clear(b.buf)
	b.buf = nil
}
