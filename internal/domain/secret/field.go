package secret

import (
	"slices"
	"strings"
	"time"
)

// FieldKind says how a Secret Field's value is held.
type FieldKind int

const (
	// FieldText is plain, non-sensitive text.
	FieldText FieldKind = iota
	// FieldSensitive is a protected value that stays masked unless explicitly revealed.
	FieldSensitive
	// FieldList is an ordered list of plain strings.
	FieldList
	// FieldTime is an optional point in time.
	FieldTime
)

// Field is one Secret Field: a named, revealable part of a Secret.
// A FieldSensitive value borrows the Secret's own buffer: it is valid until the Secret is zeroed, and must not be zeroed itself.
type Field struct {
	// Name is the canonical snake_case name, e.g. "public_key".
	Name string
	// Label is the human-readable name, e.g. "Public Key".
	Label string
	Kind  FieldKind

	Text      string
	Sensitive *Bytes
	List      []string
	Time      *time.Time
	// Expired marks a FieldTime expiry that had passed at the moment the Secret Fields were taken.
	Expired bool
}

// IsSensitive reports whether the field must stay masked unless explicitly revealed.
func (f Field) IsSensitive() bool { return f.Kind == FieldSensitive }

// IsEmpty reports whether the field holds no value.
func (f Field) IsEmpty() bool {
	switch f.Kind {
	case FieldSensitive:
		return f.Sensitive == nil || f.Sensitive.Len() == 0
	case FieldList:
		return len(f.List) == 0
	case FieldTime:
		return f.Time == nil
	case FieldText:
		return f.Text == ""
	default:
		return f.Text == ""
	}
}

// Reveal returns the field's value as one plain string, including sensitive plaintext:
// lists are comma-joined and times are RFC 3339 in UTC. An empty field reveals "".
func (f Field) Reveal() string {
	if f.IsEmpty() {
		return ""
	}
	switch f.Kind {
	case FieldSensitive:
		return f.Sensitive.UnsafeString()
	case FieldList:
		return strings.Join(f.List, ",")
	case FieldTime:
		return f.Time.UTC().Format(time.RFC3339)
	case FieldText:
		return f.Text
	default:
		return f.Text
	}
}

// CloneBytes returns the field's value, as Reveal renders it, in a buffer the caller owns and must wipe.
// A sensitive value is copied without passing through a Go string.
func (f Field) CloneBytes() []byte {
	if f.Kind == FieldSensitive {
		return f.Sensitive.CloneBytes()
	}
	return []byte(f.Reveal())
}

// FieldSet lists a Secret's Secret Fields in display order, as of one moment.
type FieldSet struct {
	Fields []Field
	// Primary names the Primary Field.
	Primary string
	// KeepsHistory reports whether this kind of Secret keeps Rotation History of its Primary Field.
	KeepsHistory bool
	History      []RotationHistoryEntry
}

// Lookup finds a field by name, ignoring case, surrounding space, and '-' versus '_'.
func (s FieldSet) Lookup(name string) (Field, bool) {
	norm := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
	if i := slices.IndexFunc(s.Fields, func(f Field) bool { return f.Name == norm }); i >= 0 {
		return s.Fields[i], true
	}
	return Field{}, false
}

// PrimaryField returns the Primary Field.
func (s FieldSet) PrimaryField() Field {
	f, _ := s.Lookup(s.Primary)
	return f
}

// ExpiredAt reports whether any FieldTime in s was already expired when the Secret Fields were snapshot,
// returning that expiration timestamp alongside true.
func (s FieldSet) ExpiredAt() (*time.Time, bool) {
	for _, f := range s.Fields {
		if f.Kind == FieldTime && f.Expired {
			return f.Time, true
		}
	}
	return nil, false
}

func textField(name, label, value string) Field {
	return Field{Name: name, Label: label, Kind: FieldText, Text: value}
}

func sensitiveField(name, label string, value *Bytes) Field {
	return Field{Name: name, Label: label, Kind: FieldSensitive, Sensitive: value}
}
