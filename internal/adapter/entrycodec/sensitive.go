package entrycodec

import (
	"encoding/json/jsontext"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// sensitive carries a *secret.Bytes through encoding/json without ever holding it as a Go string.
// When encoding, every buffer it hands to encoding/json is recorded in scratch so the caller can wipe it afterwards.
type sensitive struct {
	value   *secret.Bytes
	scratch *scratch
}

// MarshalJSON quotes the secret bytes into a buffer sized up front, so no partially filled copy is abandoned by growth.
func (s sensitive) MarshalJSON() ([]byte, error) {
	raw := s.value.CloneBytes()
	defer clear(raw)
	// Worst case every byte becomes a six-byte \u00XX escape, plus the two quotes.
	out := make([]byte, 0, 6*len(raw)+2)
	// Invalid UTF-8 is reported as an error but still quoted, with U+FFFD in place of each invalid byte,
	// which is what earlier builds stored for such values; keep that behaviour.
	out, _ = jsontext.AppendQuote(out, raw)
	s.scratch.keep(out)
	return out, nil
}

// UnmarshalJSON unquotes the JSON string straight into memory the resulting *secret.Bytes owns.
// data aliases the caller's plaintext, which the caller wipes, so nothing here may retain it.
func (s *sensitive) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		s.value = nil
		return nil
	}
	// An unquoted JSON string is never longer than its quoted form.
	buf, err := jsontext.AppendUnquote(make([]byte, 0, len(data)), data)
	if err != nil {
		clear(buf)
		return err
	}
	s.value = secret.TakeBytes(buf)
	return nil
}

func (s *sensitive) zero() {
	if s != nil {
		s.value.Zero()
	}
}

// scratch collects the quoted copies of secrets that encoding/json was given, for wiping once encoding is done.
type scratch struct {
	bufs [][]byte
}

func (s *scratch) keep(b []byte) {
	if s != nil {
		s.bufs = append(s.bufs, b)
	}
}

func (s *scratch) wipe() {
	for _, b := range s.bufs {
		clear(b[:cap(b)])
	}
	s.bufs = nil
}
