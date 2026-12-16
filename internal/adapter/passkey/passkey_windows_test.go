//go:build windows

package passkey

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestWindowsPasskeyHelpers_ClientDataJSONAndErrorFormatting(t *testing.T) {
	raw1, err := buildClientDataJSON("webauthn.create", "nook.local")
	if err != nil {
		t.Fatalf("buildClientDataJSON 1: %v", err)
	}
	raw2, err := buildClientDataJSON("webauthn.create", "nook.local")
	if err != nil {
		t.Fatalf("buildClientDataJSON 2: %v", err)
	}

	var p1, p2 struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(raw1, &p1); err != nil {
		t.Fatalf("unmarshal clientData 1: %v", err)
	}
	if err := json.Unmarshal(raw2, &p2); err != nil {
		t.Fatalf("unmarshal clientData 2: %v", err)
	}
	if p1.Type != "webauthn.create" || p1.Origin != "https://nook.local" || p1.CrossOrigin {
		t.Fatalf("unexpected clientDataJSON: %+v", p1)
	}
	if len(p1.Challenge) < 40 || p1.Challenge == p2.Challenge {
		t.Fatalf("expected distinct random 32-byte challenges, got %q and %q", p1.Challenge, p2.Challenge)
	}

	if err := formatWebAuthnError("MakeCredential", 0x800704C7); !strings.Contains(err.Error(), "cancelled or timed out") {
		t.Fatalf("cancel error = %v", err)
	}
	if err := formatWebAuthnError("MakeCredential", 0x80090029); !errors.Is(err, ErrPRFNotSupported) {
		t.Fatalf("unsupported error = %v, want ErrPRFNotSupported", err)
	}
	if err := formatWebAuthnError("GetAssertion", 0x80090011); !strings.Contains(err.Error(), "not found") {
		t.Fatalf("not-found error = %v", err)
	}
	if err := formatWebAuthnError("GetAssertion", 0x80004005); !strings.Contains(err.Error(), "0x80004005") {
		t.Fatalf("default error = %v", err)
	}
}
