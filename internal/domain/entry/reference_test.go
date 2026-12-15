package entry_test

import (
	"errors"
	"testing"

	"github.com/andrewskigar/nook/internal/domain/entry"
)

func TestParseSecretReference_ValidAndInvalidForms(t *testing.T) {
	validCases := []struct {
		raw      string
		selector string
		field    string
		canon    string
	}{
		{"nook://GitHub", "GitHub", "", "nook://GitHub"},
		{"nook://GitHub CI PAT", "GitHub CI PAT", "", "nook://GitHub CI PAT"},
		{"nook://GitHub/password", "GitHub", "password", "nook://GitHub/password"},
		{"nook://Prod DB/username", "Prod DB", "username", "nook://Prod DB/username"},
		{"nook://0195a3b4/private-key", "0195a3b4", "private-key", "nook://0195a3b4/private-key"},
	}

	for _, tc := range validCases {
		if !entry.IsSecretReference(tc.raw) {
			t.Fatalf("expected IsSecretReference(%q) = true", tc.raw)
		}
		ref, err := entry.ParseSecretReference(tc.raw)
		if err != nil {
			t.Fatalf("ParseSecretReference(%q) unexpected error: %v", tc.raw, err)
		}
		if ref.Selector != tc.selector || ref.Field != tc.field {
			t.Fatalf("ParseSecretReference(%q) = %+v, want selector=%q field=%q", tc.raw, ref, tc.selector, tc.field)
		}
		if ref.String() != tc.canon {
			t.Fatalf("String() = %q, want %q", ref.String(), tc.canon)
		}
	}

	invalidCases := []string{
		"",
		"plain-value",
		"http://GitHub",
		"nook://",
		"nook://   ",
		"nook:///password",
		"nook://GitHub/",
		"nook://GitHub/   ",
		"nook://AWS/Prod/token",
	}

	for _, raw := range invalidCases {
		if _, err := entry.ParseSecretReference(raw); !errors.Is(err, entry.ErrInvalidSecretReference) {
			t.Fatalf("ParseSecretReference(%q): expected ErrInvalidSecretReference, got %v", raw, err)
		}
	}
}
