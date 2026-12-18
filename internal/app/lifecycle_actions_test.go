package app_test

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestLifecycleActions_FullMatrixAcrossGetListUpdateAndPurge(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 8, 11, 30, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	e1, _ := sess.AddEntry(ctx, app.AddEntryInput{Title: "Alpha", Username: "a", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-a")}}})
	e2, _ := sess.AddEntry(ctx, app.AddEntryInput{Title: "Beta", Username: "b", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-b")}}})
	e3, _ := sess.AddEntry(ctx, app.AddEntryInput{Title: "Gamma", Username: "c", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-c")}}})

	// 1. Archive Alpha: omitted from default list, shown in StatusArchived, readable via GetEntry, blocked from UpdateEntry and PurgeEntries.
	h.clock.now = t0.Add(5 * time.Minute)
	archMeta, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Alpha"})
	if err != nil || archMeta.Status != entry.StatusArchived {
		t.Fatalf("ArchiveEntry Alpha failed: meta=%+v err=%v", archMeta, err)
	}

	gotAlpha, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "Alpha"})
	if err != nil {
		t.Fatalf("expected Archived Alpha to remain readable via GetEntry: %v", err)
	}
	gotAlpha.Zero()

	newUser := "blocked"
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "Alpha", Username: &newUser}); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected UpdateEntry rejected on Archived Alpha, got %v", err)
	}
	if _, err := sess.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "Alpha"}); !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("expected PurgeEntries rejected on Archived Alpha, got %v", err)
	}

	// 2. Trash Beta (Active -> Trashed) and Gamma (Active -> Archived -> Trashed).
	h.clock.now = t0.Add(10 * time.Minute)
	if _, err := sess.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Beta"}); err != nil {
		t.Fatalf("TrashEntry Beta failed: %v", err)
	}
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Gamma"}); err != nil {
		t.Fatalf("ArchiveEntry Gamma failed: %v", err)
	}
	if _, err := sess.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Gamma"}); err != nil {
		t.Fatalf("TrashEntry Archived Gamma failed: %v", err)
	}

	// Trashed Beta rejects GetEntry, UpdateEntry, and ArchiveEntry!
	if _, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "Beta"}); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed on GetEntry for Trashed Beta, got %v", err)
	}
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "Beta", Username: &newUser}); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected ErrEntryNotActive on UpdateEntry for Trashed Beta, got %v", err)
	}
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Beta"}); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed on ArchiveEntry for Trashed Beta, got %v", err)
	}

	// Verify ListEntries across Active (0), Archived (1: Alpha), Trashed (2: Beta, Gamma), and AllStatuses (3).
	if activeList, _ := sess.ListEntries(ctx, entry.Filter{}); len(activeList) != 0 {
		t.Fatalf("expected 0 Active Entries, got %d", len(activeList))
	}
	if archList, _ := sess.ListEntries(ctx, entry.Filter{Status: entry.StatusArchived}); len(archList) != 1 || archList[0].ID != e1.ID {
		t.Fatalf("expected 1 Archived Entry (Alpha), got %+v", archList)
	}
	if trashList, _ := sess.ListEntries(ctx, entry.Filter{Status: entry.StatusTrashed}); len(trashList) != 2 {
		t.Fatalf("expected 2 Trashed Entries, got %d", len(trashList))
	}
	if allList, _ := sess.ListEntries(ctx, entry.Filter{AllStatuses: true}); len(allList) != 3 {
		t.Fatalf("expected 3 Entries with AllStatuses, got %d", len(allList))
	}

	// 3. Restore Alpha (Archived -> Active) and Beta (Trashed -> Active), then verify GetEntry & UpdateEntry work again.
	h.clock.now = t0.Add(15 * time.Minute)
	if _, err := sess.RestoreEntry(ctx, app.TransitionEntryInput{Selector: "Alpha"}); err != nil {
		t.Fatalf("RestoreEntry Alpha failed: %v", err)
	}
	if _, err := sess.RestoreEntry(ctx, app.TransitionEntryInput{Selector: "Beta"}); err != nil {
		t.Fatalf("RestoreEntry Beta failed: %v", err)
	}
	restoredUser := "beta-restored"
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "Beta", Username: &restoredUser}); err != nil {
		t.Fatalf("expected UpdateEntry to succeed after Restore, got %v", err)
	}
	gotBeta, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: e2.ID.String()})
	if err != nil {
		t.Fatalf("expected GetEntry to succeed after Restore: %v", err)
	}
	gotBeta.Zero()

	// 4. Purge confirmation rejection leaves Trashed Gamma intact; Purge --all permanently deletes Gamma while preserving Active Alpha and Beta.
	_, err = sess.PurgeEntries(ctx, app.PurgeEntriesInput{
		Selector: "Gamma",
		Confirm: func(targets []entry.Metadata) (bool, error) {
			return false, nil
		},
	})
	if !errors.Is(err, app.ErrPurgeAborted) {
		t.Fatalf("expected ErrPurgeAborted when user declines confirmation, got %v", err)
	}

	// Active Beta cannot be purged directly.
	if _, err := sess.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "Beta"}); !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("expected ErrEntryNotTrashed purging Active Beta, got %v", err)
	}

	purged, err := sess.PurgeEntries(ctx, app.PurgeEntriesInput{
		AllTrashed: true,
	})
	if err != nil || len(purged) != 1 || purged[0].ID != e3.ID {
		t.Fatalf("expected Purge --all to purge only Gamma, got out=%+v err=%v", purged, err)
	}

	// Verify Gamma's row is permanently removed from SQLite while Alpha & Beta remain.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	var remainingCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM entries`).Scan(&remainingCount); err != nil {
		t.Fatalf("count entries: %v", err)
	}
	if remainingCount != 2 {
		t.Fatalf("expected exactly 2 SQLite rows remaining after Purge, got %d", remainingCount)
	}
}

func TestActions_ReuseTheTitleOfATrashedEntry(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC))
	sess := h.unlock(t)
	in := app.TransitionEntryInput{Selector: "GitHub"}
	add := func(password string) entry.Metadata {
		t.Helper()
		meta, err := sess.AddEntry(ctx, app.AddEntryInput{
			Title:  "GitHub",
			Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString(password)}},
		})
		if err != nil {
			t.Fatalf("AddEntry: %v", err)
		}
		return meta
	}
	expect := func(action string, got entry.Metadata, err error, want entry.Metadata) {
		t.Helper()
		if err != nil || got.ID != want.ID {
			t.Fatalf("%s chose %s, err=%v, want %s", action, got.ID, err, want.ID)
		}
	}

	old := add("old-pw")
	got, err := sess.TrashEntry(ctx, in)
	expect("TrashEntry", got, err, old)
	replacement := add("new-pw")

	read, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub"})
	expect("GetEntry", read.Metadata, err, replacement)
	read.Zero()
	got, err = sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "GitHub", Username: new("octocat")})
	expect("UpdateEntry", got, err, replacement)
	got, err = sess.ArchiveEntry(ctx, in)
	expect("ArchiveEntry", got, err, replacement)

	// Both the Archived and the Trashed Entry can be Restored, so the Title alone is ambiguous here.
	_, err = sess.RestoreEntry(ctx, in)
	if ambiguous, ok := errors.AsType[*entry.AmbiguousSelectorError](err); !ok || len(ambiguous.Matches) != 2 {
		t.Fatalf("RestoreEntry err = %v, want AmbiguousSelectorError with 2 matches", err)
	}
	got, err = sess.RestoreEntry(ctx, app.TransitionEntryInput{Selector: replacement.ID.String()})
	expect("RestoreEntry by ID", got, err, replacement)

	purged, err := sess.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "GitHub"})
	if err != nil || len(purged) != 1 || purged[0].ID != old.ID {
		t.Fatalf("PurgeEntries = %+v, err=%v, want only %s", purged, err, old.ID)
	}
}
