package app_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestLifecycleActions_FullMatrixAcrossGetListUpdateAndPurge(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 11, 30, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)

	clk := &manualClock{now: t0}
	listAct := app.NewListEntries()
	updateAct := app.NewUpdateEntry(rand.Reader, clk)
	archiveAct := app.NewArchiveEntry(clk)
	deleteAct := app.NewDeleteEntry(clk)
	restoreAct := app.NewRestoreEntry(clk)
	purgeAct := app.NewPurgeEntries()

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("master-secret-123")},
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	e1, _ := h.add.Execute(ctx, sess, app.AddEntryInput{Title: "Alpha", Username: "a", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-a")}}})
	e2, _ := h.add.Execute(ctx, sess, app.AddEntryInput{Title: "Beta", Username: "b", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-b")}}})
	e3, _ := h.add.Execute(ctx, sess, app.AddEntryInput{Title: "Gamma", Username: "c", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-c")}}})

	// 1. Archive Alpha: omitted from default list, shown in StatusArchived, readable via GetEntry, blocked from UpdateEntry and PurgeEntries.
	clk.now = t0.Add(5 * time.Minute)
	archOut, err := archiveAct.Execute(ctx, sess, app.ArchiveEntryInput{Selector: "Alpha"})
	if err != nil || archOut.Metadata.Status != entry.StatusArchived {
		t.Fatalf("ArchiveEntry Alpha failed: out=%+v err=%v", archOut, err)
	}

	gotAlpha, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "Alpha"})
	if err != nil {
		t.Fatalf("expected Archived Alpha to remain readable via GetEntry: %v", err)
	}
	gotAlpha.Entry.Zero()

	newUser := "blocked"
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{Selector: "Alpha", Username: &newUser}); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected UpdateEntry rejected on Archived Alpha, got %v", err)
	}
	if _, err := purgeAct.Execute(ctx, sess, app.PurgeEntriesInput{Selector: "Alpha"}); !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("expected PurgeEntries rejected on Archived Alpha, got %v", err)
	}

	// 2. Delete Beta (Active -> Trashed) and Gamma (Active -> Archived -> Trashed).
	clk.now = t0.Add(10 * time.Minute)
	if _, err := deleteAct.Execute(ctx, sess, app.DeleteEntryInput{Selector: "Beta"}); err != nil {
		t.Fatalf("DeleteEntry Beta failed: %v", err)
	}
	if _, err := archiveAct.Execute(ctx, sess, app.ArchiveEntryInput{Selector: "Gamma"}); err != nil {
		t.Fatalf("ArchiveEntry Gamma failed: %v", err)
	}
	if _, err := deleteAct.Execute(ctx, sess, app.DeleteEntryInput{Selector: "Gamma"}); err != nil {
		t.Fatalf("DeleteEntry Archived Gamma failed: %v", err)
	}

	// Trashed Beta rejects GetEntry, UpdateEntry, and ArchiveEntry!
	if _, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "Beta"}); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed on GetEntry for Trashed Beta, got %v", err)
	}
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{Selector: "Beta", Username: &newUser}); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected ErrEntryNotActive on UpdateEntry for Trashed Beta, got %v", err)
	}
	if _, err := archiveAct.Execute(ctx, sess, app.ArchiveEntryInput{Selector: "Beta"}); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed on ArchiveEntry for Trashed Beta, got %v", err)
	}

	// Verify ListEntries across Active (0), Archived (1: Alpha), Trashed (2: Beta, Gamma), and AllStatuses (3).
	if activeList, _ := listAct.Execute(ctx, sess, app.ListEntriesInput{}); len(activeList.Entries) != 0 {
		t.Fatalf("expected 0 Active Entries, got %d", len(activeList.Entries))
	}
	if archList, _ := listAct.Execute(ctx, sess, app.ListEntriesInput{Filter: entry.Filter{Status: entry.StatusArchived}}); len(archList.Entries) != 1 || archList.Entries[0].ID != e1.Metadata.ID {
		t.Fatalf("expected 1 Archived Entry (Alpha), got %+v", archList.Entries)
	}
	if trashList, _ := listAct.Execute(ctx, sess, app.ListEntriesInput{Filter: entry.Filter{Status: entry.StatusTrashed}}); len(trashList.Entries) != 2 {
		t.Fatalf("expected 2 Trashed Entries, got %d", len(trashList.Entries))
	}
	if allList, _ := listAct.Execute(ctx, sess, app.ListEntriesInput{Filter: entry.Filter{AllStatuses: true}}); len(allList.Entries) != 3 {
		t.Fatalf("expected 3 Entries with AllStatuses, got %d", len(allList.Entries))
	}

	// 3. Restore Alpha (Archived -> Active) and Beta (Trashed -> Active), then verify GetEntry & UpdateEntry work again.
	clk.now = t0.Add(15 * time.Minute)
	if _, err := restoreAct.Execute(ctx, sess, app.RestoreEntryInput{Selector: "Alpha"}); err != nil {
		t.Fatalf("RestoreEntry Alpha failed: %v", err)
	}
	if _, err := restoreAct.Execute(ctx, sess, app.RestoreEntryInput{Selector: "Beta"}); err != nil {
		t.Fatalf("RestoreEntry Beta failed: %v", err)
	}
	restoredUser := "beta-restored"
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{Selector: "Beta", Username: &restoredUser}); err != nil {
		t.Fatalf("expected UpdateEntry to succeed after Restore, got %v", err)
	}
	gotBeta, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: e2.Metadata.ID.String()})
	if err != nil {
		t.Fatalf("expected GetEntry to succeed after Restore: %v", err)
	}
	gotBeta.Entry.Zero()

	// 4. Purge confirmation rejection leaves Trashed Gamma intact; Purge --all permanently deletes Gamma while preserving Active Alpha and Beta.
	_, err = purgeAct.Execute(ctx, sess, app.PurgeEntriesInput{
		Selector: "Gamma",
		Confirm: func(targets []entry.Metadata) (bool, error) {
			return false, nil
		},
	})
	if !errors.Is(err, app.ErrPurgeAborted) {
		t.Fatalf("expected ErrPurgeAborted when user declines confirmation, got %v", err)
	}

	// Active Beta cannot be purged directly.
	if _, err := purgeAct.Execute(ctx, sess, app.PurgeEntriesInput{Selector: "Beta"}); !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("expected ErrEntryNotTrashed purging Active Beta, got %v", err)
	}

	purgedOut, err := purgeAct.Execute(ctx, sess, app.PurgeEntriesInput{
		AllTrashed: true,
	})
	if err != nil || len(purgedOut.Purged) != 1 || purgedOut.Purged[0].ID != e3.Metadata.ID {
		t.Fatalf("expected Purge --all to purge only Gamma, got out=%+v err=%v", purgedOut, err)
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
