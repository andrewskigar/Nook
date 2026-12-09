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
