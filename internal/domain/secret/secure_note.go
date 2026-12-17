package secret

import (
	"bytes"
	"errors"
	"time"
)

// ErrEmptySecureNoteContent reports an empty or whitespace-only Secure Note body.
var ErrEmptySecureNoteContent = errors.New("secure note content cannot be empty")

// SecureNote is the Secret variant representing freeform sensitive text not associated with a service username or URL.
type SecureNote struct {
	Content *Bytes
}

// NewSecureNote validates and constructs a new SecureNote Secret transferring ownership of content.
func NewSecureNote(content *Bytes) (*SecureNote, error) {
	n := &SecureNote{
		Content: content,
	}
	if err := n.Validate(); err != nil {
		content.Zero()
		return nil, err
	}
	return n, nil
}

// Kind returns KindSecureNote.
func (n *SecureNote) Kind() Kind {
	return KindSecureNote
}

// Validate enforces domain invariants on a SecureNote Secret.
func (n *SecureNote) Validate() error {
	if n == nil || hasBlankBytes(n.Content) {
		return ErrEmptySecureNoteContent
	}
	return nil
}

// CheckSize reports whether the content fits TextLimit.
func (n *SecureNote) CheckSize() error { return TextLimit.Check(n.Content) }

// ReplaceContent overwrites the Secure Note content in place and immediately zeroes the replaced buffer without retaining Rotation History.
func (n *SecureNote) ReplaceContent(newContent *Bytes) error {
	if n == nil {
		newContent.Zero()
		return errors.New("secure note secret is nil")
	}
	if hasBlankBytes(newContent) {
		newContent.Zero()
		return ErrEmptySecureNoteContent
	}
	n.Content.Zero()
	n.Content = newContent
	return nil
}

// Zero wipes the Secure Note content buffer in memory.
func (n *SecureNote) Zero() {
	if n == nil {
		return
	}
	n.Content.Zero()
}

func hasBlankBytes(b *Bytes) bool {
	return b == nil || len(bytes.TrimSpace(b.buf)) == 0
}

// SecureNoteChange modifies a Secure Note: optional replacement content, without Rotation History.
type SecureNoteChange struct {
	NewContent *Bytes
}

// Kind returns KindSecureNote.
func (SecureNoteChange) Kind() Kind { return KindSecureNote }

// IsEmpty reports whether the change sets no content.
func (c SecureNoteChange) IsEmpty() bool { return c.NewContent == nil }

// Zero wipes the replacement content buffer.
func (c SecureNoteChange) Zero() { c.NewContent.Zero() }

func (c SecureNoteChange) checkSize() error { return TextLimit.Check(c.NewContent) }

func (c SecureNoteChange) applyTo(v Value, _ time.Time) error {
	n, ok := v.(*SecureNote)
	if !ok {
		return rejectMismatch(c, v)
	}
	if c.NewContent == nil {
		return nil
	}
	return n.ReplaceContent(c.NewContent)
}

// Fields lists the Secure Note's single Secret Field, its content, which is the Primary Field.
func (n *SecureNote) Fields(time.Time) FieldSet {
	return FieldSet{
		Fields:  []Field{sensitiveField("content", "Content", n.Content)},
		Primary: "content",
	}
}
