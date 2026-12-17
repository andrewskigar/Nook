package app_test

import (
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestGetEntry_RotationHistoryOnlyWhenAskedAndOnlyForKindsThatKeepIt(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	sess := h.unlock(t)
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "GitHub",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-1")}},
	}); err != nil {
		t.Fatalf("add Login: %v", err)
	}
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "GitHub",
		RequestSecret: supply(&app.UpdateLoginInput{NewPassword: app.ExplicitPassword{Value: secret.NewString("pw-2")}}),
	}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Codes",
		Secret: &app.AddSecureNoteInput{Content: secret.NewString("note")},
	}); err != nil {
		t.Fatalf("add Secure Note: %v", err)
	}

	plain, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub"})
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}
	defer plain.Zero()
	if len(plain.Fields.History) != 0 {
		t.Fatalf("Rotation History must be absent unless asked for, got %d values", len(plain.Fields.History))
	}

	withHistory, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub", IncludeHistory: true})
	if err != nil {
		t.Fatalf("GetEntry with history: %v", err)
	}
	if got := withHistory.Fields.History; len(got) != 1 || got[0].Value.UnsafeString() != "pw-1" {
		t.Fatalf("Rotation History = %v, want pw-1", got)
	}

	withHistory.Zero()
	if !withHistory.Fields.PrimaryField().IsEmpty() || !withHistory.Fields.History[0].Value.IsZeroed() {
		t.Fatal("Zero must wipe the password and its Rotation History")
	}

	if _, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "Codes", IncludeHistory: true}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("history of a Secure Note: err = %v, want ErrKindMismatch", err)
	}
}
