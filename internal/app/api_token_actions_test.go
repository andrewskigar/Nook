package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestAPITokenActions_AddGetRotateExpiryClearingFiveHistoryCapAndSQLiteOpacity(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)

	clk := &manualClock{now: t0}
	listAct := app.NewListEntries()
	updateAct := app.NewUpdateEntry(rand.Reader, clk)

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Seed an already-expired API Token (historical/expired tokens are permitted and never block GetEntry).
	pastExp := t0.Add(-24 * time.Hour)
	rawTok := []byte("ghp_secret_token_0")
	added, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:       secret.KindAPIToken,
		Title:      "GitHub CI PAT",
		Username:   "ci-runner",
		PrimaryURL: "https://api.github.com",
		Tags:       []string{"CI", "Work"},
		APIToken: &app.AddAPITokenInput{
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
	if err := db.QueryRow(`SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.Metadata.ID.String()).Scan(&metaBlob, &secretBlob); err != nil {
		t.Fatalf("query raw blobs: %v", err)
	}
	for _, needle := range []string{"GitHub CI PAT", "ci-runner", "ghp_secret_token_0", "User.Read", "release pipeline"} {
		if bytes.Contains(metaBlob, []byte(needle)) || bytes.Contains(secretBlob, []byte(needle)) {
			t.Fatalf("plaintext %q leaked into SQLite ciphertext blob", needle)
		}
	}

	// Advisory past ExpiresAt never blocks GetEntry.
	got1, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "GitHub CI PAT"})
	if err != nil {
		t.Fatalf("GetEntry expired APIToken failed: %v", err)
	}
	tok1 := got1.Entry.Secret.(*secret.APIToken)
	if tok1.Token.UnsafeString() != "ghp_secret_token_0" || !tok1.IsExpired(t0) {
		t.Fatalf("expected expired token ghp_secret_token_0, got tok=%q expired=%v", tok1.Token.UnsafeString(), tok1.IsExpired(t0))
	}
	if !reflect.DeepEqual(tok1.Scopes, []string{"repo", "User.Read"}) {
		t.Fatalf("unexpected persisted scopes: %v", tok1.Scopes)
	}
	got1.Entry.Zero()

	// Cross-kind update guard: applying Login update to an API Token fails with ErrKindMismatch.
	badNotes := "wrong-kind"
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "GitHub CI PAT",
		Login:    &app.UpdateLoginInput{Notes: &badNotes},
	}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch, got %v", err)
	}

	// Rotating token 1st time WITHOUT new ExpiresAt automatically clears stale pastExp while preserving Scopes & Notes!
	clk.now = t0.Add(1 * time.Hour)
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "GitHub CI PAT",
		APIToken: &app.UpdateAPITokenInput{
			NewToken: secret.NewString("ghp_secret_token_1"),
		},
	}); err != nil {
		t.Fatalf("rotation 1 failed: %v", err)
	}

	got2, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "GitHub CI PAT"})
	if err != nil {
		t.Fatalf("GetEntry after rotation 1: %v", err)
	}
	tok2 := got2.Entry.Secret.(*secret.APIToken)
	if tok2.ExpiresAt != nil {
		t.Fatalf("expected stale ExpiresAt cleared on rotation 1, got %v", tok2.ExpiresAt)
	}
	if !reflect.DeepEqual(tok2.Scopes, []string{"repo", "User.Read"}) || tok2.Notes != "used by release pipeline" {
		t.Fatalf("expected Scopes & Notes preserved, got scopes=%v notes=%q", tok2.Scopes, tok2.Notes)
	}
	got2.Entry.Zero()

	// Rotate 5 more times (rotations 2..6), supplying a new future ExpiresAt on rotation 6; verify 5-item persisted History cap!
	futureExp := t0.Add(30 * 24 * time.Hour)
	for i := 2; i <= 6; i++ {
		clk.now = t0.Add(time.Duration(i) * time.Hour)
		upd := &app.UpdateAPITokenInput{
			NewToken: secret.NewString(fmt.Sprintf("ghp_secret_token_%d", i)),
		}
		if i == 6 {
			upd.ExpiresAt = &futureExp
		}
		if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
			Selector: "GitHub CI PAT",
			APIToken: upd,
		}); err != nil {
			t.Fatalf("rotation %d failed: %v", i, err)
		}
	}

	gotFinal, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "GitHub CI PAT"})
	if err != nil {
		t.Fatalf("GetEntry final: %v", err)
	}
	defer gotFinal.Entry.Zero()

	finalTok := gotFinal.Entry.Secret.(*secret.APIToken)
	if finalTok.ExpiresAt == nil || !finalTok.ExpiresAt.Equal(futureExp) || finalTok.IsExpired(clk.now) {
		t.Fatalf("expected future non-expired ExpiresAt %v, got %v", futureExp, finalTok.ExpiresAt)
	}
	if len(finalTok.History) != secret.MaxRotationHistory {
		t.Fatalf("expected persisted History capped at %d, got %d", secret.MaxRotationHistory, len(finalTok.History))
	}
	wantHist := []string{"ghp_secret_token_5", "ghp_secret_token_4", "ghp_secret_token_3", "ghp_secret_token_2", "ghp_secret_token_1"}
	for i, want := range wantHist {
		if got := finalTok.History[i].Value.UnsafeString(); got != want {
			t.Fatalf("History[%d] = %q, want %q", i, got, want)
		}
	}

	// ListEntries --kind api-token returns the API Token without decrypting Secrets.
	listOut, err := listAct.Execute(ctx, sess, app.ListEntriesInput{
		Filter: entry.Filter{Kind: secret.KindAPIToken},
	})
	if err != nil || len(listOut.Entries) != 1 || listOut.Entries[0].ID != added.Metadata.ID {
		t.Fatalf("expected 1 api-token in ListEntries, got %+v err=%v", listOut.Entries, err)
	}
}
