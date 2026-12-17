package app_test

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestAPITokenActions_AddGetRotateExpiryClearingFiveHistoryCapAndSQLiteOpacity(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	// Seed an already-expired API Token (historical/expired tokens are permitted and never block GetEntry).
	pastExp := t0.Add(-24 * time.Hour)
	rawTok := []byte("ghp_secret_token_0")
	added, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "GitHub CI PAT",
		Username:   "ci-runner",
		PrimaryURL: "https://api.github.com",
		Tags:       []string{"CI", "Work"},
		Secret: &app.AddAPITokenInput{
			Token:     secret.TakeBytes(rawTok),
			Scopes:    []string{"  repo ", "User.Read", "repo"},
			ExpiresAt: &pastExp,
			Notes:     "used by release pipeline",
		},
	})
	if err != nil {
		t.Fatalf("AddEntry APIToken failed: %v", err)
	}
	for i, b := range rawTok {
		if b != 0 {
			t.Fatalf("expected AddEntry to wipe input Token byte %d, got %d", i, b)
		}
	}

	// Raw SQLite inspection: token, scopes, notes, username, and title must never appear in plaintext on disk.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	var metaBlob, secretBlob []byte
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.ID.String()).Scan(&metaBlob, &secretBlob); err != nil {
		t.Fatalf("query raw ciphertexts: %v", err)
	}
	for _, needle := range []string{"GitHub CI PAT", "ci-runner", "ghp_secret_token_0", "User.Read", "release pipeline"} {
		if bytes.Contains(metaBlob, []byte(needle)) || bytes.Contains(secretBlob, []byte(needle)) {
			t.Fatalf("plaintext %q leaked into SQLite ciphertext", needle)
		}
	}

	// Advisory past ExpiresAt never blocks GetEntry.
	got1, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub CI PAT"})
	if err != nil {
		t.Fatalf("GetEntry expired APIToken failed: %v", err)
	}
	if _, expired := got1.Fields.ExpiredAt(); reveal(t, got1, "token") != "ghp_secret_token_0" || !expired {
		t.Fatalf("expected expired token ghp_secret_token_0, got tok=%q expired=%v", reveal(t, got1, "token"), expired)
	}
	if scopes := reveal(t, got1, "scopes"); scopes != "repo,User.Read" {
		t.Fatalf("unexpected persisted scopes: %v", scopes)
	}
	got1.Zero()

	// Cross-kind update guard: applying Login update to an API Token fails with ErrKindMismatch.
	badNotes := "wrong-kind"
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "GitHub CI PAT",
		RequestSecret: supply(&app.UpdateLoginInput{Notes: &badNotes}),
	}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch, got %v", err)
	}

	// Rotating token 1st time WITHOUT new ExpiresAt automatically clears stale pastExp while preserving Scopes & Notes!
	h.clock.now = t0.Add(1 * time.Hour)
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub CI PAT",
		RequestSecret: supply(app.SecretChange{
			Change: secret.APITokenChange{
				NewToken: secret.NewString("ghp_secret_token_1"),
			},
		}),
	}); err != nil {
		t.Fatalf("rotation 1 failed: %v", err)
	}

	got2, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub CI PAT"})
	if err != nil {
		t.Fatalf("GetEntry after rotation 1: %v", err)
	}
	if expiresAt := reveal(t, got2, "expires_at"); expiresAt != "" {
		t.Fatalf("expected stale ExpiresAt cleared on rotation 1, got %v", expiresAt)
	}
	if scopes, notes := reveal(t, got2, "scopes"), reveal(t, got2, "notes"); scopes != "repo,User.Read" || notes != "used by release pipeline" {
		t.Fatalf("expected Scopes & Notes preserved, got scopes=%v notes=%q", scopes, notes)
	}
	got2.Zero()

	// Rotate 5 more times (rotations 2..6), supplying a new future ExpiresAt on rotation 6; verify 5-item persisted History cap!
	futureExp := t0.Add(30 * 24 * time.Hour)
	for i := 2; i <= 6; i++ {
		h.clock.now = t0.Add(time.Duration(i) * time.Hour)
		upd := secret.APITokenChange{
			NewToken: secret.NewString(fmt.Sprintf("ghp_secret_token_%d", i)),
		}
		if i == 6 {
			upd.ExpiresAt = &futureExp
		}
		if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
			Selector:      "GitHub CI PAT",
			RequestSecret: supply(app.SecretChange{Change: upd}),
		}); err != nil {
			t.Fatalf("rotation %d failed: %v", i, err)
		}
	}

	gotFinal, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub CI PAT", IncludeHistory: true})
	if err != nil {
		t.Fatalf("GetEntry final: %v", err)
	}
	defer gotFinal.Zero()

	_, expired := gotFinal.Fields.ExpiredAt()
	if expiresAt := reveal(t, gotFinal, "expires_at"); expiresAt != futureExp.UTC().Format(time.RFC3339) || expired {
		t.Fatalf("expected future non-expired ExpiresAt %v, got %v (expired=%v)", futureExp, expiresAt, expired)
	}
	history := gotFinal.Fields.History
	if len(history) != secret.MaxRotationHistory {
		t.Fatalf("expected persisted History capped at %d, got %d", secret.MaxRotationHistory, len(history))
	}
	wantHist := []string{"ghp_secret_token_5", "ghp_secret_token_4", "ghp_secret_token_3", "ghp_secret_token_2", "ghp_secret_token_1"}
	for i, want := range wantHist {
		if got := history[i].Value.UnsafeString(); got != want {
			t.Fatalf("History[%d] = %q, want %q", i, got, want)
		}
	}

	// ListEntries --kind api-token returns the API Token without decrypting Secrets.
	entries, err := sess.ListEntries(ctx, entry.Filter{Kind: secret.KindAPIToken})
	if err != nil || len(entries) != 1 || entries[0].ID != added.ID {
		t.Fatalf("expected 1 api-token in ListEntries, got %+v err=%v", entries, err)
	}
}
