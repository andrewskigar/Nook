package secret_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// SSH Key Material shaped like a real key; the domain checks shape, not cryptography.
const (
	fieldTestPriv = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----"
	fieldTestPub  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5vb2stdGVzdC1wdWJsaWMta2V5"
	fieldTestFP   = "SHA256:nookTestFingerprintBase64Value1234567890abc"
)

// wantField is the observable shape of one Secret Field.
type wantField struct {
	name      string
	label     string
	sensitive bool
	value     string // Field.Reveal()
	empty     bool
	expired   bool
}

func checkFields(t *testing.T, got secret.FieldSet, primary string, want []wantField) {
	t.Helper()
	if got.Primary != primary {
		t.Errorf("Primary = %q, want %q", got.Primary, primary)
	}
	if pf := got.PrimaryField(); pf.Name != primary {
		t.Errorf("PrimaryField().Name = %q, want %q", pf.Name, primary)
	}
	if len(got.Fields) != len(want) {
		t.Fatalf("got %d fields %v, want %d", len(got.Fields), fieldNames(got), len(want))
	}
	for i, w := range want {
		f := got.Fields[i]
		gotShape := wantField{f.Name, f.Label, f.IsSensitive(), f.Reveal(), f.IsEmpty(), f.Expired}
		if gotShape != w {
			t.Errorf("field %d = %+v, want %+v", i, gotShape, w)
		}
	}
}

func fieldNames(s secret.FieldSet) []string {
	names := make([]string, 0, len(s.Fields))
	for _, f := range s.Fields {
		names = append(names, f.Name)
	}
	return names
}

func TestLoginFields_PasswordIsPrimaryAndSensitiveWithRotationHistory(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	l, err := secret.NewLogin(secret.NewString("pw-1"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.RotatePassword(secret.NewString("pw-2"), t0); err != nil {
		t.Fatal(err)
	}

	got := l.Fields(t0)
	checkFields(t, got, "password", []wantField{
		{name: "password", label: "Password", sensitive: true, value: "pw-2"},
		{name: "notes", label: "Notes", value: "", empty: true},
	})
	if !got.KeepsHistory || len(got.History) != 1 || got.History[0].Value.UnsafeString() != "pw-1" || !got.History[0].RotatedAt.Equal(t0) {
		t.Fatalf("History = keeps:%v %v, want one entry pw-1 at %v", got.KeepsHistory, got.History, t0)
	}
}

func TestSecureNoteFields_ContentIsPrimaryAndKeepsNoHistory(t *testing.T) {
	n, err := secret.NewSecureNote(secret.NewString("line one\nline two"))
	if err != nil {
		t.Fatal(err)
	}
	got := n.Fields(time.Now())
	checkFields(t, got, "content", []wantField{
		{name: "content", label: "Content", sensitive: true, value: "line one\nline two"},
	})
	if got.KeepsHistory {
		t.Fatal("Secure Note must not keep Rotation History")
	}
}

func TestAPITokenFields_ExpiryIsMarkedAtTheGivenMoment(t *testing.T) {
	exp := time.Date(2026, 12, 10, 13, 30, 0, 0, time.FixedZone("CET", 3600))
	tok, err := secret.NewAPIToken(secret.NewString("tok-1"), []string{"charges:read", "refunds:write"}, &exp, "rotate quarterly")
	if err != nil {
		t.Fatal(err)
	}

	before := tok.Fields(exp.Add(-time.Minute))
	checkFields(t, before, "token", []wantField{
		{name: "token", label: "Token", sensitive: true, value: "tok-1"},
		{name: "scopes", label: "Scopes", value: "charges:read,refunds:write"},
		{name: "expires_at", label: "Expires", value: "2026-12-10T12:30:00Z"},
		{name: "notes", label: "Notes", value: "rotate quarterly"},
	})
	if !before.KeepsHistory {
		t.Fatal("API Token must keep Rotation History")
	}

	after := tok.Fields(exp.Add(time.Minute))
	if f, _ := after.Lookup("expires_at"); !f.Expired {
		t.Fatal("expires_at must be marked expired after the expiry moment")
	}
}

func TestAPITokenFields_WithoutScopesOrExpiryAreEmpty(t *testing.T) {
	tok, err := secret.NewAPIToken(secret.NewString("tok-1"), nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	got := tok.Fields(time.Now())
	for _, name := range []string{"scopes", "expires_at", "notes"} {
		f, ok := got.Lookup(name)
		if !ok || !f.IsEmpty() || f.Reveal() != "" || f.Expired {
			t.Fatalf("%s = %+v (found %v), want an empty, unexpired field", name, f, ok)
		}
	}
}

func TestSSHKeyFields_PublicKeyIsPrimaryAndOnlyKeyMaterialIsSensitive(t *testing.T) {
	m, err := secret.NewSSHKeyMaterial(secret.NewString(fieldTestPriv), nil, fieldTestPub, fieldTestFP)
	if err != nil {
		t.Fatal(err)
	}
	k, err := secret.NewSSHKey(m, "jump host")
	if err != nil {
		t.Fatal(err)
	}
	got := k.Fields(time.Now())
	checkFields(t, got, "public_key", []wantField{
		{name: "public_key", label: "Public Key", value: fieldTestPub},
		{name: "fingerprint", label: "Fingerprint", value: fieldTestFP},
		{name: "private_key", label: "Private Key", sensitive: true, value: fieldTestPriv},
		{name: "passphrase", label: "Passphrase", sensitive: true, value: "", empty: true},
		{name: "notes", label: "Notes", value: "jump host"},
	})
	if got.KeepsHistory {
		t.Fatal("SSH Key must not keep Rotation History")
	}
}

func TestFieldSet_LookupAcceptsCaseAndHyphenSpellings(t *testing.T) {
	m, err := secret.NewSSHKeyMaterial(secret.NewString(fieldTestPriv), nil, fieldTestPub, fieldTestFP)
	if err != nil {
		t.Fatal(err)
	}
	k, err := secret.NewSSHKey(m, "")
	if err != nil {
		t.Fatal(err)
	}
	got := k.Fields(time.Now())
	for _, spelling := range []string{"public_key", "public-key", " Public-Key "} {
		if f, ok := got.Lookup(spelling); !ok || f.Name != "public_key" {
			t.Errorf("Lookup(%q) = %q, %v; want public_key", spelling, f.Name, ok)
		}
	}
	if _, ok := got.Lookup("token"); ok {
		t.Error("Lookup(token) on an SSH Key must not match")
	}
}

func TestFieldSet_SensitiveValuesStayRedactedInFormatting(t *testing.T) {
	l, err := secret.NewLogin(secret.NewString("hunter2"), "")
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %+v", l.Fields(time.Now()), l.Fields(time.Now()).PrimaryField()); strings.Contains(s, "hunter2") {
		t.Fatalf("formatted Secret Fields leaked the password: %s", s)
	}
}

func TestFieldCloneBytes_ReturnsIndependentCopyOfEveryKindOfValue(t *testing.T) {
	exp := time.Date(2026, 12, 10, 12, 30, 0, 0, time.UTC)
	tok, err := secret.NewAPIToken(secret.NewString("tok-1"), []string{"read", "write"}, &exp, "a note")
	if err != nil {
		t.Fatal(err)
	}
	got := tok.Fields(exp)
	for _, name := range []string{"token", "scopes", "expires_at", "notes"} {
		f, _ := got.Lookup(name)
		raw := f.CloneBytes()
		if string(raw) != f.Reveal() {
			t.Errorf("%s: CloneBytes = %q, want %q", name, raw, f.Reveal())
		}
		clear(raw)
		if f.IsEmpty() || f.Reveal() == string(raw) {
			t.Errorf("%s: wiping the copy must not touch the Secret", name)
		}
	}
}
