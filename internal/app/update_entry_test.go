package app_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"nook/internal/app"
	"nook/internal/domain/entry"
	"nook/internal/domain/secret"
)

type manualClock struct {
	now time.Time
}

func (c *manualClock) Now() time.Time { return c.now }

func TestUpdateEntry_PartialUpdatesFivePasswordHistoryCapAndActiveOnlyGuard(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)

	clk := &manualClock{now: t0}
	updateAct := app.NewUpdateEntry(rand.Reader, clk)

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	added, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title:      "GitHub",
		Username:   "old@example.com",
		PrimaryURL: "https://github.com",
		Tags:       []string{"personal"},
		Password:   secret.NewString("pw-0"),
		Notes:      "initial note",
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	// Reject empty UpdateEntryInput with no fields specified.
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "GitHub",
	}); !errors.Is(err, app.ErrNoUpdateFields) {
		t.Fatalf("expected ErrNoUpdateFields, got %v", err)
	}

	// 1. Metadata & Notes update must NOT touch Password or append to Password History.
	clk.now = t0.Add(5 * time.Minute)
	newUser := "andrew@example.com"
	newNotes := "updated note"
	updOut, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "github",
		Username: &newUser,
		Notes:    &newNotes,
	})
	if err != nil {
		t.Fatalf("UpdateEntry metadata/notes failed: %v", err)
	}
	if updOut.Metadata.Username != "andrew@example.com" || !updOut.Metadata.UpdatedAt.Equal(clk.now) {
		t.Fatalf("unexpected updated metadata: %+v", updOut.Metadata)
	}

	got, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: added.Metadata.ID.String()})
	if err != nil {
		t.Fatalf("GetEntry after metadata update: %v", err)
	}
	login := got.Entry.Secret.(*secret.Login)
	if login.Password.UnsafeString() != "pw-0" || login.Notes != "updated note" || len(login.History) != 0 {
		t.Fatalf("expected password 'pw-0' with 0 history items, got pw=%q notes=%q hist=%d", login.Password.UnsafeString(), login.Notes, len(login.History))
	}
	got.Entry.Zero()

	// 2. Setting the exact same password ("pw-0") must not push a duplicate into Password History.
	clk.now = t0.Add(10 * time.Minute)
	rawSame := []byte("pw-0")
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector:    "GitHub",
		NewPassword: secret.TakeBytes(rawSame),
	}); err != nil {
		t.Fatalf("UpdateEntry same password failed: %v", err)
	}
	for i, b := range rawSame {
		if b != 0 {
			t.Fatalf("expected UpdateEntry to wipe input NewPassword byte %d, got %d", i, b)
		}
	}

	// 3. Rotate password 6 distinct times (5 explicit + 1 generated Passphrase) and verify persisted 5-item cap!
	for i := 1; i <= 5; i++ {
		clk.now = t0.Add(time.Duration(i) * time.Hour)
		_, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
			Selector:    "GitHub",
			NewPassword: secret.NewString(fmt.Sprintf("pw-%d", i)),
		})
		if err != nil {
			t.Fatalf("explicit rotation %d failed: %v", i, err)
		}
	}

	clk.now = t0.Add(6 * time.Hour)
	genPolicy := secret.DefaultPassphrasePolicy()
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector:       "GitHub",
		GeneratePolicy: &genPolicy,
	}); err != nil {
		t.Fatalf("inline generated rotation failed: %v", err)
	}

	gotAfter, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "GitHub"})
	if err != nil {
		t.Fatalf("GetEntry after 6 rotations: %v", err)
	}
	defer gotAfter.Entry.Zero()

	finalLogin := gotAfter.Entry.Secret.(*secret.Login)
	if len(finalLogin.History) != secret.MaxPasswordHistory {
		t.Fatalf("expected persisted History capped at %d, got %d", secret.MaxPasswordHistory, len(finalLogin.History))
	}
	wantPersistedHist := []string{"pw-5", "pw-4", "pw-3", "pw-2", "pw-1"}
	for i, want := range wantPersistedHist {
		if gotPw := finalLogin.History[i].Password.UnsafeString(); gotPw != want {
			t.Fatalf("persisted History[%d] = %q, want %q", i, gotPw, want)
		}
	}

	// 4. Non-Active Entry persisted in Vault must reject UpdateEntry with ErrEntryNotActive.
	archivedEntry := gotAfter.Entry
	archivedEntry.Metadata.Status = entry.StatusArchived
	if err := sess.SaveEntry(ctx, archivedEntry); err != nil {
		t.Fatalf("seed Archived Entry: %v", err)
	}
	blockedTitle := "Cannot Rename Archived"
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: archivedEntry.Metadata.ID.String(),
		Title:    &blockedTitle,
	}); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected ErrEntryNotActive on Archived Entry, got %v", err)
	}
}
