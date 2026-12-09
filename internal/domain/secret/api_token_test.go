package secret_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestAPIToken_ValidationCasePreservingScopesExpiryAndRotationHistory(t *testing.T) {
	if _, err := secret.NewAPIToken(nil, nil, nil, ""); !errors.Is(err, secret.ErrEmptyAPIToken) {
		t.Fatalf("expected ErrEmptyAPIToken for nil token, got %v", err)
	}
	if _, err := secret.NewAPIToken(secret.NewString(""), nil, nil, ""); !errors.Is(err, secret.ErrEmptyAPIToken) {
		t.Fatalf("expected ErrEmptyAPIToken for empty token, got %v", err)
	}

	exp := time.Date(2026, 12, 10, 0, 0, 0, 0, time.FixedZone("EET", 2*3600))
	rawInitial := []byte("tok-0-initial")
	tok, err := secret.NewAPIToken(
		secret.TakeBytes(rawInitial),
		[]string{"  repo ", "User.Read", "", "repo", "user.read", "  admin:org  "},
		&exp,
		"production CI token",
	)
	if err != nil {
		t.Fatalf("NewAPIToken failed: %v", err)
	}
	if tok.Kind() != secret.KindAPIToken {
		t.Fatalf("expected kind %q, got %q", secret.KindAPIToken, tok.Kind())
	}

	// Case-preserving trim + dedup: "User.Read" and "user.read" are distinct scopes!
	wantScopes := []string{"repo", "User.Read", "user.read", "admin:org"}
	if !reflect.DeepEqual(tok.Scopes, wantScopes) {
		t.Fatalf("Scopes = %v, want %v", tok.Scopes, wantScopes)
	}
	if tok.ExpiresAt == nil || tok.ExpiresAt.Location() != time.UTC {
		t.Fatalf("expected UTC ExpiresAt, got %v", tok.ExpiresAt)
	}

	beforeExp := exp.UTC().Add(-time.Second)
	atExp := exp.UTC()
	afterExp := exp.UTC().Add(time.Hour)
	if tok.IsExpired(beforeExp) {
		t.Fatal("expected IsExpired false before ExpiresAt")
	}
	if !tok.IsExpired(atExp) || !tok.IsExpired(afterExp) {
		t.Fatal("expected IsExpired true at and after ExpiresAt")
	}

	// Rotating to identical token returns rotated=false and leaves History empty.
	baseTime := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	rotated, err := tok.RotateToken(secret.NewString("tok-0-initial"), baseTime)
	if err != nil || rotated {
		t.Fatalf("expected rotated=false on identical token, got rotated=%v err=%v", rotated, err)
	}
	if len(tok.History) != 0 {
		t.Fatalf("expected empty History on identical token, got %d", len(tok.History))
	}

	// Rotate 6 distinct times: caps History at 5 and zeroes evicted rawInitial!
	for i := 1; i <= 6; i++ {
		next := secret.NewString("tok-" + string(rune('0'+i)))
		rot, err := tok.RotateToken(next, baseTime.Add(time.Duration(i)*time.Hour))
		if err != nil || !rot {
			t.Fatalf("rotation %d: expected rotated=true, got rot=%v err=%v", i, rot, err)
		}
	}
	if len(tok.History) != secret.MaxRotationHistory {
		t.Fatalf("expected History capped at %d, got %d", secret.MaxRotationHistory, len(tok.History))
	}
	wantHist := []string{"tok-5", "tok-4", "tok-3", "tok-2", "tok-1"}
	for i, want := range wantHist {
		if got := tok.History[i].Value.UnsafeString(); got != want {
			t.Fatalf("History[%d] = %q, want %q", i, got, want)
		}
	}
	for i, b := range rawInitial {
		if b != 0 {
			t.Fatalf("expected evicted oldest token byte %d wiped, got %d", i, b)
		}
	}

	tok.Zero()
	if !tok.Token.IsZeroed() {
		t.Fatal("expected current Token zeroed")
	}
	for i := range tok.History {
		if !tok.History[i].Value.IsZeroed() {
			t.Fatalf("expected History[%d] zeroed", i)
		}
	}
}
