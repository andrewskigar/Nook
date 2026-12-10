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

func TestAPITokenChange_ExpiryFollowsRotationScopesNormalizeAndConflictsRejected(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	initialExp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tok, err := secret.NewAPIToken(secret.NewString("ghp_initial"), []string{"repo", "read:org"}, &initialExp, "deploy token")
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	defer tok.Zero()

	if !(secret.APITokenChange{}).IsEmpty() {
		t.Fatal("expected an APITokenChange with nothing set to be empty")
	}

	// Setting and clearing the expiry at once is rejected before anything changes.
	newExp := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	rawTok := []byte("ghp_conflict")
	if err := secret.Apply(tok, secret.APITokenChange{NewToken: secret.TakeBytes(rawTok), ExpiresAt: &newExp, ClearExpiresAt: true}, t0); !errors.Is(err, secret.ErrConflictingAPITokenExpiry) {
		t.Fatalf("expected ErrConflictingAPITokenExpiry, got %v", err)
	}
	for i, b := range rawTok {
		if b != 0 {
			t.Fatalf("expected rejected token byte %d wiped, got %d", i, b)
		}
	}
	if tok.Token.UnsafeString() != "ghp_initial" || len(tok.History) != 0 {
		t.Fatalf("expected token untouched after rejected change, got %q (history %d)", tok.Token.UnsafeString(), len(tok.History))
	}

	// An empty token is rejected.
	if err := secret.Apply(tok, secret.APITokenChange{NewToken: secret.NewString("")}, t0); !errors.Is(err, secret.ErrEmptyAPIToken) {
		t.Fatalf("expected ErrEmptyAPIToken, got %v", err)
	}

	// The same token value neither rotates nor clears the expiry.
	if err := secret.Apply(tok, secret.APITokenChange{NewToken: secret.NewString("ghp_initial")}, t0); err != nil {
		t.Fatalf("Apply identical token: %v", err)
	}
	if tok.ExpiresAt == nil || !tok.ExpiresAt.Equal(initialExp) || len(tok.History) != 0 {
		t.Fatalf("expected expiry kept and no history on identical token, got exp=%v hist=%d", tok.ExpiresAt, len(tok.History))
	}

	// Rotating without a new expiry clears the stale one, keeping Scopes and Notes.
	if err := secret.Apply(tok, secret.APITokenChange{NewToken: secret.NewString("ghp_rotated_1")}, t0); err != nil {
		t.Fatalf("Apply rotation: %v", err)
	}
	if tok.ExpiresAt != nil || !reflect.DeepEqual(tok.Scopes, []string{"repo", "read:org"}) || tok.Notes != "deploy token" {
		t.Fatalf("unexpected token after rotation: exp=%v scopes=%v notes=%q", tok.ExpiresAt, tok.Scopes, tok.Notes)
	}
	if len(tok.History) != 1 || tok.History[0].Value.UnsafeString() != "ghp_initial" {
		t.Fatalf("expected ghp_initial in Rotation History, got %+v", tok.History)
	}

	// Rotating with a new expiry sets it.
	if err := secret.Apply(tok, secret.APITokenChange{NewToken: secret.NewString("ghp_rotated_2"), ExpiresAt: &newExp}, t0); err != nil {
		t.Fatalf("Apply rotation with expiry: %v", err)
	}
	if tok.ExpiresAt == nil || !tok.ExpiresAt.Equal(newExp) {
		t.Fatalf("expected expiry %v, got %v", newExp, tok.ExpiresAt)
	}

	// Scopes normalize; clearing the expiry leaves the token and history alone.
	nextScopes := []string{"  Write.All ", "repo", "Write.All"}
	notes := "rotated by CI"
	if err := secret.Apply(tok, secret.APITokenChange{Scopes: &nextScopes, ClearExpiresAt: true, Notes: &notes}, t0); err != nil {
		t.Fatalf("Apply scopes + clear expiry: %v", err)
	}
	if tok.ExpiresAt != nil || !reflect.DeepEqual(tok.Scopes, []string{"Write.All", "repo"}) || len(tok.History) != 2 || tok.Notes != "rotated by CI" {
		t.Fatalf("unexpected token: exp=%v scopes=%v hist=%d notes=%q", tok.ExpiresAt, tok.Scopes, len(tok.History), tok.Notes)
	}
}
