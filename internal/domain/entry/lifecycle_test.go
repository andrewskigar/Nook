package entry_test

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestLifecycleTransitions_ArchiveTrashRestoreAndReadPurgeGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(t0, rand.Reader)
	login, _ := secret.NewLogin(secret.NewString("secret-pw"), "")
	e, err := entry.New(entry.NewParams{
		ID:     eid,
		Title:  "GitHub",
		Secret: login,
		Now:    t0,
	})
	if err != nil {
		t.Fatalf("entry.New: %v", err)
	}
	defer e.Zero()

	// Active Entry: readable, not purgeable, cannot Restore when already Active.
	if err := e.Metadata.EnsureSecretReadable(); err != nil {
		t.Fatalf("expected Active Entry to be readable: %v", err)
	}
	if err := e.Metadata.EnsurePurgeable(); !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("expected ErrEntryNotTrashed on Active Entry, got %v", err)
	}
	if err := e.Metadata.Restore(t0.Add(time.Minute)); !errors.Is(err, entry.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition restoring Active Entry, got %v", err)
	}

	// Active -> Archived
	t1 := t0.Add(5 * time.Minute)
	if err := e.Metadata.Archive(t1); err != nil {
		t.Fatalf("Archive from Active failed: %v", err)
	}
	if e.Metadata.Status != entry.StatusArchived || !e.Metadata.UpdatedAt.Equal(t1) {
		t.Fatalf("expected StatusArchived at t1, got %+v", e.Metadata)
	}
	if err := e.Metadata.EnsureSecretReadable(); err != nil {
		t.Fatalf("expected Archived Entry to remain readable: %v", err)
	}
	if err := e.Metadata.EnsurePurgeable(); !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("expected ErrEntryNotTrashed on Archived Entry, got %v", err)
	}
	if err := e.Metadata.Archive(t1.Add(time.Minute)); !errors.Is(err, entry.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition archiving already-Archived Entry, got %v", err)
	}

	// Archived -> Trashed (delete)
	t2 := t1.Add(5 * time.Minute)
	if err := e.Metadata.Trash(t2); err != nil {
		t.Fatalf("Trash from Archived failed: %v", err)
	}
	if e.Metadata.Status != entry.StatusTrashed || !e.Metadata.UpdatedAt.Equal(t2) {
		t.Fatalf("expected StatusTrashed at t2, got %+v", e.Metadata)
	}
	if err := e.Metadata.EnsureSecretReadable(); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed reading Trashed Entry, got %v", err)
	}
	if err := e.Metadata.Archive(t2.Add(time.Minute)); !errors.Is(err, entry.ErrEntryTrashed) {
		t.Fatalf("expected ErrEntryTrashed archiving Trashed Entry, got %v", err)
	}
	if err := e.Metadata.Trash(t2.Add(time.Minute)); !errors.Is(err, entry.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition trashing already-Trashed Entry, got %v", err)
	}
	if err := e.Metadata.EnsurePurgeable(); err != nil {
		t.Fatalf("expected Trashed Entry to be purgeable: %v", err)
	}

	// Trashed -> Active (Restore), then Active -> Trashed -> Active, and Archived -> Active
	t3 := t2.Add(5 * time.Minute)
	if err := e.Metadata.Restore(t3); err != nil {
		t.Fatalf("Restore from Trashed failed: %v", err)
	}
	if e.Metadata.Status != entry.StatusActive || !e.Metadata.UpdatedAt.Equal(t3) {
		t.Fatalf("expected StatusActive at t3, got %+v", e.Metadata)
	}

	t4 := t3.Add(5 * time.Minute)
	if err := e.Metadata.Archive(t4); err != nil {
		t.Fatalf("Archive failed: %v", err)
	}
	t5 := t4.Add(5 * time.Minute)
	if err := e.Metadata.Restore(t5); err != nil {
		t.Fatalf("Restore from Archived failed: %v", err)
	}
	if e.Metadata.Status != entry.StatusActive || !e.Metadata.UpdatedAt.Equal(t5) {
		t.Fatalf("expected StatusActive at t5, got %+v", e.Metadata)
	}
}

func TestFilterMetadata_ArchivedTrashedAndAllStatusModes(t *testing.T) {
	ts := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)
	id1, _ := id.Parse("0193a111-1111-7111-8111-111111111111")
	id2, _ := id.Parse("0193a222-2222-7222-8222-222222222222")
	id3, _ := id.Parse("0193a333-3333-7333-8333-333333333333")

	items := []entry.Metadata{
		{ID: id1, Title: "ActiveApp", Kind: secret.KindLogin, Status: entry.StatusActive, CreatedAt: ts, UpdatedAt: ts},
		{ID: id2, Title: "ArchivedApp", Kind: secret.KindLogin, Status: entry.StatusArchived, CreatedAt: ts, UpdatedAt: ts},
		{ID: id3, Title: "TrashedApp", Kind: secret.KindLogin, Status: entry.StatusTrashed, CreatedAt: ts, UpdatedAt: ts},
	}

	archived := entry.FilterMetadata(items, entry.Filter{Status: entry.StatusArchived})
	if len(archived) != 1 || archived[0].ID != id2 {
		t.Fatalf("expected only Archived Entry, got %+v", archived)
	}

	trashed := entry.FilterMetadata(items, entry.Filter{Status: entry.StatusTrashed})
	if len(trashed) != 1 || trashed[0].ID != id3 {
		t.Fatalf("expected only Trashed Entry, got %+v", trashed)
	}

	all := entry.FilterMetadata(items, entry.Filter{AllStatuses: true})
	if len(all) != 3 {
		t.Fatalf("expected all 3 Entries under AllStatuses, got %d", len(all))
	}
}
