package entrycodec

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

var (
	_ jsonv2.MarshalerTo     = sensitive{}
	_ jsonv2.UnmarshalerFrom = (*sensitive)(nil)
)

// sensitive streams a *secret.Bytes directly through encoding/json/v2 and jsontext without ever holding it
// as a Go string or leaving quoted intermediate copies behind.
type sensitive struct {
	value *secret.Bytes
}

// MarshalJSONTo quotes the secret bytes into a sized temporary buffer, writes it straight into enc,
// and wipes the temporary buffer before returning.
func (s sensitive) MarshalJSONTo(enc *jsontext.Encoder) error {
	raw := s.value.CloneBytes()
	defer clear(raw)
	// Worst case every byte becomes a six-byte \u00XX escape, plus the two quotes.
	out := make([]byte, 0, 6*len(raw)+2)
	// Invalid UTF-8 is reported as an error but still quoted, with U+FFFD in place of each invalid byte,
	// preserving compatibility with earlier Vault payloads.
	out, _ = jsontext.AppendQuote(out, raw)
	defer clear(out)
	return enc.WriteValue(out)
}

// UnmarshalJSONFrom unquotes the JSON string straight into memory the resulting *secret.Bytes owns.
func (s *sensitive) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	val, err := dec.ReadValue()
	if err != nil {
		return err
	}
	if val.Kind() == 'n' {
		s.value = nil
		return nil
	}
	// An unquoted JSON string is never longer than its quoted form.
	buf, err := jsontext.AppendUnquote(make([]byte, 0, len(val)), val)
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
