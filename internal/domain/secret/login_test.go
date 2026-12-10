package secret_test

import (
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestLogin_ValidationAndZeroingWipesPasswordAndHistory(t *testing.T) {
	if _, err := secret.NewLogin(nil, "notes"); !errors.Is(err, secret.ErrEmptyLoginPassword) {
		t.Fatalf("expected ErrEmptyLoginPassword for nil password, got %v", err)
	}
	if _, err := secret.NewLogin(secret.NewString(""), "notes"); !errors.Is(err, secret.ErrEmptyLoginPassword) {
		t.Fatalf("expected ErrEmptyLoginPassword for empty password, got %v", err)
	}

	rawCurrent := []byte("current-secret")
	rawOld := []byte("old-secret")

	login, err := secret.NewLogin(secret.TakeBytes(rawCurrent), "SSH & 2FA recovery notes")
	if err != nil {
		t.Fatalf("NewLogin failed: %v", err)
	}
	login.History = []secret.RotationHistoryEntry{
		{
			Value:     secret.TakeBytes(rawOld),
			RotatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		},
	}

	if login.Kind() != secret.KindLogin {
		t.Fatalf("expected kind %q, got %q", secret.KindLogin, login.Kind())
	}
	if login.Notes != "SSH & 2FA recovery notes" {
		t.Fatalf("unexpected notes: %q", login.Notes)
	}

	login.Zero()

	if !login.Password.IsZeroed() {
		t.Fatal("expected current password to be zeroed")
	}
	for i, b := range rawCurrent {
		if b != 0 {
			t.Fatalf("expected current password byte %d wiped, got %d", i, b)
		}
	}
	for i, b := range rawOld {
		if b != 0 {
			t.Fatalf("expected historical password byte %d wiped, got %d", i, b)
		}
	}
}

func TestLogin_RotatePasswordCapsHistoryAtFiveSkipsIdenticalAndZeroesEvicted(t *testing.T) {
	baseTime := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	oldestRaw := []byte("pw-0-initial")
	login, err := secret.NewLogin(secret.TakeBytes(oldestRaw), "notes")
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	defer login.Zero()

	// Rotating to the exact same password must be a no-op on History.
	if err := login.RotatePassword(secret.NewString("pw-0-initial"), baseTime.Add(time.Minute)); err != nil {
		t.Fatalf("RotatePassword same value failed: %v", err)
	}
	if len(login.History) != 0 {
		t.Fatalf("expected empty History when password did not change, got %d", len(login.History))
	}

	// Empty replacement password must fail with ErrEmptyLoginPassword without altering current password.
	if err := login.RotatePassword(secret.NewString(""), baseTime.Add(2*time.Minute)); !errors.Is(err, secret.ErrEmptyLoginPassword) {
		t.Fatalf("expected ErrEmptyLoginPassword, got %v", err)
	}
	if login.Password.UnsafeString() != "pw-0-initial" {
		t.Fatalf("expected current password unchanged on error, got %q", login.Password.UnsafeString())
	}

	// Rotate 6 distinct times: pw-0-initial -> pw-1 -> pw-2 -> pw-3 -> pw-4 -> pw-5 -> pw-6.
	// History must hold [pw-5, pw-4, pw-3, pw-2, pw-1] (most recent first), and evicted pw-0-initial must be zeroed!
	for i := 1; i <= 6; i++ {
		nextPw := secret.NewString("pw-" + string(rune('0'+i)))
		if err := login.RotatePassword(nextPw, baseTime.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatalf("rotation %d failed: %v", i, err)
		}
	}

	if login.Password.UnsafeString() != "pw-6" {
		t.Fatalf("expected current password 'pw-6', got %q", login.Password.UnsafeString())
	}
	if len(login.History) != secret.MaxRotationHistory {
		t.Fatalf("expected History capped at %d, got %d", secret.MaxRotationHistory, len(login.History))
	}
	wantHistory := []string{"pw-5", "pw-4", "pw-3", "pw-2", "pw-1"}
	for i, want := range wantHistory {
		if got := login.History[i].Value.UnsafeString(); got != want {
			t.Fatalf("History[%d] = %q, want %q", i, got, want)
		}
	}
	for i, b := range oldestRaw {
		if b != 0 {
			t.Fatalf("expected evicted oldest password byte %d wiped to 0, got %d", i, b)
		}
	}
}

func TestParseKind_AcceptsCanonicalKindsAndRejectsUnknown(t *testing.T) {
	cases := map[string]secret.Kind{
		"login":       secret.KindLogin,
		"  LOGIN  ":   secret.KindLogin,
		"secure-note": secret.KindSecureNote,
		"api-token":   secret.KindAPIToken,
		"ssh-key":     secret.KindSSHKey,
	}
	for raw, want := range cases {
		got, err := secret.ParseKind(raw)
		if err != nil || got != want {
			t.Fatalf("ParseKind(%q) = (%q, %v), want (%q, nil)", raw, got, err, want)
		}
		if !got.IsValid() {
			t.Fatalf("expected %q.IsValid() == true", got)
		}
	}

	for _, bad := range []string{"", "   ", "totp", "note", "ssh_key"} {
		if _, err := secret.ParseKind(bad); !errors.Is(err, secret.ErrUnsupportedKind) {
			t.Fatalf("expected ErrUnsupportedKind for %q, got %v", bad, err)
		}
	}
}

func TestLoginChange_RotatesPasswordSetsNotesAtomicallyAndRejectsOtherKinds(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	login, err := secret.NewLogin(secret.NewString("initial-pw"), "initial-notes")
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	defer login.Zero()

	if !(secret.LoginChange{}).IsEmpty() {
		t.Fatal("expected a LoginChange with nothing set to be empty")
	}

	// An empty replacement password fails before anything changes, and its buffer is wiped.
	attempted := "should-not-apply"
	rawEmpty := []byte{}
	if err := secret.Apply(login, secret.LoginChange{NewPassword: secret.TakeBytes(rawEmpty), Notes: &attempted}, t0); !errors.Is(err, secret.ErrEmptyLoginPassword) {
		t.Fatalf("expected ErrEmptyLoginPassword, got %v", err)
	}
	if login.Notes != "initial-notes" || login.Password.UnsafeString() != "initial-pw" {
		t.Fatalf("expected failed change to leave login untouched, got pw=%q notes=%q", login.Password.UnsafeString(), login.Notes)
	}

	// A password and notes change rotates the old password into Rotation History.
	notes := "rotated note"
	if err := secret.Apply(login, secret.LoginChange{NewPassword: secret.NewString("rotated-pw"), Notes: &notes}, t0); err != nil {
		t.Fatalf("Apply LoginChange: %v", err)
	}
	if login.Password.UnsafeString() != "rotated-pw" || login.Notes != "rotated note" {
		t.Fatalf("unexpected login after change: pw=%q notes=%q", login.Password.UnsafeString(), login.Notes)
	}
	if len(login.History) != 1 || login.History[0].Value.UnsafeString() != "initial-pw" || !login.History[0].RotatedAt.Equal(t0) {
		t.Fatalf("unexpected Rotation History: %+v", login.History)
	}

	// A Login change aimed at another kind is rejected and its buffers wiped.
	note, err := secret.NewSecureNote(secret.NewString("note body"))
	if err != nil {
		t.Fatalf("NewSecureNote: %v", err)
	}
	rawPw := []byte("should-be-wiped")
	if err := secret.Apply(note, secret.LoginChange{NewPassword: secret.TakeBytes(rawPw)}, t0); !errors.Is(err, secret.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch, got %v", err)
	}
	for i, b := range rawPw {
		if b != 0 {
			t.Fatalf("expected mismatched change buffer byte %d wiped, got %d", i, b)
		}
	}
	if note.Content.UnsafeString() != "note body" {
		t.Fatalf("expected secure note untouched, got %q", note.Content.UnsafeString())
	}
}
