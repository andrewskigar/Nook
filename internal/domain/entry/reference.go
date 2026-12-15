package entry

import (
	"errors"
	"fmt"
	"strings"
)

// SecretReferencePrefix is the URI scheme prefix identifying a whole-value Secret Reference.
const SecretReferencePrefix = "nook://"

// ErrInvalidSecretReference indicates a syntactically invalid nook:// Secret Reference URI.
var ErrInvalidSecretReference = errors.New("invalid secret reference")

// ErrInactiveSecretReference indicates a Secret Reference matched an Entry that is not Active.
var ErrInactiveSecretReference = errors.New("only active entries can be resolved as secret references")

// SecretReference identifies an Active Entry's Primary Field (when Field is empty) or a named
// Secret Field or Entry Metadata field via a whole-value nook://<selector>[/<field>] URI.
type SecretReference struct {
	Selector string
	Field    string
}

// IsSecretReference reports whether raw uses the nook:// Secret Reference scheme prefix.
func IsSecretReference(raw string) bool {
	return strings.HasPrefix(raw, SecretReferencePrefix)
}

// ParseSecretReference validates and parses a whole-value nook://<selector>[/<field>] URI.
func ParseSecretReference(raw string) (SecretReference, error) {
	if !IsSecretReference(raw) {
		return SecretReference{}, fmt.Errorf("%w: %q must start with %q", ErrInvalidSecretReference, raw, SecretReferencePrefix)
	}
	body := strings.TrimPrefix(raw, SecretReferencePrefix)
	if strings.TrimSpace(body) == "" {
		return SecretReference{}, fmt.Errorf("%w: %q is missing an Entry selector", ErrInvalidSecretReference, raw)
	}

	sel, field, hasSlash := strings.Cut(body, "/")
	sel = strings.TrimSpace(sel)
	if sel == "" {
		return SecretReference{}, fmt.Errorf("%w: %q is missing an Entry selector", ErrInvalidSecretReference, raw)
	}

	if hasSlash {
		if strings.Contains(field, "/") {
			return SecretReference{}, fmt.Errorf("%w: %q contains unexpected '/' in field name (use UUIDv7 or ID prefix for titles containing '/')", ErrInvalidSecretReference, raw)
		}
		field = strings.TrimSpace(field)
		if field == "" {
			return SecretReference{}, fmt.Errorf("%w: %q has an empty field name after '/'", ErrInvalidSecretReference, raw)
		}
	}

	return SecretReference{
		Selector: sel,
		Field:    field,
	}, nil
}

// String formats the SecretReference in canonical nook://<selector>[/<field>] form.
func (r SecretReference) String() string {
	if r.Field == "" {
		return SecretReferencePrefix + r.Selector
	}
	return SecretReferencePrefix + r.Selector + "/" + r.Field
}
