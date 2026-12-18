package app_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func TestVaultSession_PurgeAbortsWhenEntryRestoredDuringConfirm(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess1 := h.unlock(t)
	sess2 := h.unlock(t)

	added1, err := sess1.AddEntry(ctx, app.AddEntryInput{
		Title:  "Alpha",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-alpha")}},
	})
	if err != nil {
		t.Fatalf("AddEntry Alpha: %v", err)
	}
	added2, err := sess1.AddEntry(ctx, app.AddEntryInput{
		Title:  "Beta",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-beta")}},
	})
	if err != nil {
		t.Fatalf("AddEntry Beta: %v", err)
	}
	if _, err := sess1.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Alpha"}); err != nil {
		t.Fatalf("TrashEntry Alpha: %v", err)
	}
	if _, err := sess1.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Beta"}); err != nil {
		t.Fatalf("TrashEntry Beta: %v", err)
	}

	// Single-selector Purge: another session Restores Alpha while waiting on Confirm -> must abort with ErrEntryNotTrashed.
	_, err = sess1.PurgeEntries(ctx, app.PurgeEntriesInput{
		Selector: "Alpha",
		Confirm: func([]entry.Metadata) (bool, error) {
			if _, restoreErr := sess2.RestoreEntry(ctx, app.TransitionEntryInput{Selector: "Alpha"}); restoreErr != nil {
				return false, restoreErr
			}
			return true, nil
		},
	})
	if !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("single Purge after concurrent Restore: err = %v, want ErrEntryNotTrashed", err)
	}
	gotAlpha, err := sess2.GetEntry(ctx, app.GetEntryInput{Selector: added1.ID.String()})
	if err != nil {
		t.Fatalf("expected Restored Alpha to survive aborted Purge: %v", err)
	}
	gotAlpha.Zero()

	// Trash Alpha again and verify --all Purge aborts atomically (deleting neither Entry) if one target is Restored during Confirm.
	if _, err := sess2.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Alpha"}); err != nil {
		t.Fatalf("re-Trash Alpha: %v", err)
	}
	_, err = sess1.PurgeEntries(ctx, app.PurgeEntriesInput{
		AllTrashed: true,
		Confirm: func(targets []entry.Metadata) (bool, error) {
			if len(targets) != 2 {
				return false, fmt.Errorf("expected 2 targets, got %d", len(targets))
			}
			if _, restoreErr := sess2.RestoreEntry(ctx, app.TransitionEntryInput{Selector: "Beta"}); restoreErr != nil {
				return false, restoreErr
			}
			return true, nil
		},
	})
	if !errors.Is(err, entry.ErrEntryNotTrashed) {
		t.Fatalf("--all Purge after concurrent Restore: err = %v, want ErrEntryNotTrashed", err)
	}

	all, err := sess2.ListEntries(ctx, entry.Filter{AllStatuses: true})
	if err != nil || len(all) != 2 {
		t.Fatalf("expected both Entries preserved after aborted --all Purge, got len=%d err=%v", len(all), err)
	}
	if gotBeta, err := sess2.GetEntry(ctx, app.GetEntryInput{Selector: added2.ID.String()}); err != nil {
		t.Fatalf("expected Restored Beta to survive: %v", err)
	} else {
		gotBeta.Zero()
	}
}

func TestVaultSession_PurgeAlreadyDeletedDuringConfirm(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 17, 10, 5, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess1 := h.unlock(t)
	sess2 := h.unlock(t)

	_, _ = sess1.AddEntry(ctx, app.AddEntryInput{
		Title:  "SingleGone",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-1")}},
	})
	_, _ = sess1.TrashEntry(ctx, app.TransitionEntryInput{Selector: "SingleGone"})

	// Single selector: concurrent Purge before Confirm finishes -> returns ErrEntryNotFound.
	_, err := sess1.PurgeEntries(ctx, app.PurgeEntriesInput{
		Selector: "SingleGone",
		Confirm: func([]entry.Metadata) (bool, error) {
			_, purgeErr := sess2.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "SingleGone"})
			return true, purgeErr
		},
	})
	if !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("single Purge after concurrent Purge: err = %v, want ErrEntryNotFound", err)
	}

	// --all: concurrent Purge of one target skips already-deleted row and purges the remaining target.
	_, _ = sess1.AddEntry(ctx, app.AddEntryInput{
		Title:  "GoneFirst",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-2")}},
	})
	kept, _ := sess1.AddEntry(ctx, app.AddEntryInput{
		Title:  "StillTrashed",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-3")}},
	})
	_, _ = sess1.TrashEntry(ctx, app.TransitionEntryInput{Selector: "GoneFirst"})
	_, _ = sess1.TrashEntry(ctx, app.TransitionEntryInput{Selector: "StillTrashed"})

	purged, err := sess1.PurgeEntries(ctx, app.PurgeEntriesInput{
		AllTrashed: true,
		Confirm: func([]entry.Metadata) (bool, error) {
			_, purgeErr := sess2.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "GoneFirst"})
			return true, purgeErr
		},
	})
	if err != nil {
		t.Fatalf("--all Purge after concurrent partial Purge failed: %v", err)
	}
	if len(purged) != 1 || purged[0].ID != kept.ID {
		t.Fatalf("expected only StillTrashed reported purged, got %+v", purged)
	}
}

func TestVaultSession_UpdateDoesNotResurrectPurgedOrClobberArchivedEntry(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 17, 10, 10, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess1 := h.unlock(t)
	sess2 := h.unlock(t)

	// 1. Purged Entry must never be resurrected by UpdateEntry (metadata-only or secret update).
	added, err := sess1.AddEntry(ctx, app.AddEntryInput{
		Title:  "Ephemeral",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-1")}},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	if _, err := sess2.TrashEntry(ctx, app.TransitionEntryInput{Selector: added.ID.String()}); err != nil {
		t.Fatalf("TrashEntry: %v", err)
	}
	if _, err := sess2.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: added.ID.String()}); err != nil {
		t.Fatalf("PurgeEntries: %v", err)
	}

	if _, err := sess1.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: added.ID.String(),
		RequestSecret: supply(&app.UpdateLoginInput{
			NewPassword: app.ExplicitPassword{Value: secret.NewString("pw-resurrect")},
		}),
	}); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("UpdateEntry secret on purged ID: err = %v, want ErrEntryNotFound", err)
	}
	if all, err := sess2.ListEntries(ctx, entry.Filter{AllStatuses: true}); err != nil || len(all) != 0 {
		t.Fatalf("expected 0 entries (no resurrection), got len=%d err=%v", len(all), err)
	}

	// 2. Entry Archived while UpdateEntry is waiting on an interactive SSH passphrase prompt must not be clobbered.
	sshAdded, err := sess1.AddEntry(ctx, app.AddEntryInput{
		Title: "Bastion",
		Secret: &app.AddSSHKeyInput{
			Source: app.GenerateSSHKey{Comment: "ops@bastion"},
		},
	})
	if err != nil {
		t.Fatalf("AddEntry SSH: %v", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "rot@bastion", []byte("key-pass"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	encPEM := pem.EncodeToMemory(encBlock)

	_, err = sess1.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: sshAdded.ID.String(),
		RequestSecret: supply(&app.UpdateSSHKeyInput{
			NewKey: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(encPEM),
				RequestPassphrase: func() (*secret.Bytes, error) {
					if _, archErr := sess2.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Bastion"}); archErr != nil {
						return nil, archErr
					}
					return secret.NewString("key-pass"), nil
				},
			},
		}),
	})
	if !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("UpdateEntry after concurrent Archive: err = %v, want ErrEntryNotActive", err)
	}
	archived, err := sess2.ListEntries(ctx, entry.Filter{Status: entry.StatusArchived})
	if err != nil || len(archived) != 1 || archived[0].ID != sshAdded.ID {
		t.Fatalf("expected Bastion to remain Archived, got %+v err=%v", archived, err)
	}
}

func TestVaultSession_ConcurrentPasswordRotationsPreserveHistory(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 17, 10, 15, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess1 := h.unlock(t)
	sess2 := h.unlock(t)

	added, err := sess1.AddEntry(ctx, app.AddEntryInput{
		Title:  "Shared Login",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-0")}},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	const rotationsPerSession = 4
	var wg sync.WaitGroup
	errCh := make(chan error, rotationsPerSession*2)
	runRotations := func(s *app.VaultSession, prefix string) {
		for i := range rotationsPerSession {
			_, rotErr := s.UpdateEntry(ctx, app.UpdateEntryInput{
				Selector: added.ID.String(),
				RequestSecret: supply(&app.UpdateLoginInput{
					NewPassword: app.ExplicitPassword{Value: secret.NewString(fmt.Sprintf("%s-%d", prefix, i))},
				}),
			})
			if rotErr != nil {
				errCh <- rotErr
				return
			}
		}
	}
	wg.Go(func() { runRotations(sess1, "s1") })
	wg.Go(func() { runRotations(sess2, "s2") })
	wg.Wait()
	close(errCh)

	for rotErr := range errCh {
		t.Fatalf("concurrent UpdateEntry failed: %v", rotErr)
	}

	got, err := sess1.GetEntry(ctx, app.GetEntryInput{Selector: added.ID.String(), IncludeHistory: true})
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}
	defer got.Zero()

	history := got.Fields.History
	if len(history) != secret.MaxRotationHistory {
		t.Fatalf("expected %d retained Rotation History entries after 8 rotations, got %d", secret.MaxRotationHistory, len(history))
	}
}

func TestVaultSession_CloseConcurrentWithOperationsAndConfirmNeverDeadlocks(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 17, 10, 20, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)
	observer := h.unlock(t)

	_, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "ToClose",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-close")}},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	if _, err := sess.TrashEntry(ctx, app.TransitionEntryInput{Selector: "ToClose"}); err != nil {
		t.Fatalf("TrashEntry: %v", err)
	}

	// Closing the session from another goroutine while Confirm is running must not deadlock,
	// and PurgeEntries must then fail with ErrSessionClosed without deleting the Entry.
	_, err = sess.PurgeEntries(ctx, app.PurgeEntriesInput{
		Selector: "ToClose",
		Confirm: func([]entry.Metadata) (bool, error) {
			done := make(chan error, 1)
			go func() {
				done <- sess.Close()
			}()
			if closeErr := <-done; closeErr != nil {
				return false, closeErr
			}
			return true, nil
		},
	})
	if !errors.Is(err, app.ErrSessionClosed) {
		t.Fatalf("PurgeEntries after Close during Confirm: err = %v, want ErrSessionClosed", err)
	}
	if trashed, err := observer.ListEntries(ctx, entry.Filter{Status: entry.StatusTrashed}); err != nil || len(trashed) != 1 {
		t.Fatalf("expected Trashed Entry untouched after closed Purge, got len=%d err=%v", len(trashed), err)
	}

	// Concurrent reads racing with Close() must only return nil or ErrSessionClosed.
	sessRace := h.unlock(t)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 15 {
				_, listErr := sessRace.ListEntries(ctx, entry.Filter{AllStatuses: true})
				if listErr != nil && !errors.Is(listErr, app.ErrSessionClosed) {
					t.Errorf("unexpected ListEntries error during Close race: %v", listErr)
					return
				}
			}
		})
	}
	if err := sessRace.Close(); err != nil {
		t.Fatalf("Close race session: %v", err)
	}
	wg.Wait()
}

func TestVaultSession_RawSQLiteRowsContainOnlyOpaqueCiphertext(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 17, 10, 25, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	added, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "GitHub",
		Username:   "andrew@example.com",
		PrimaryURL: "https://github.com",
		Tags:       []string{"dev", "personal"},
		Secret: &app.AddLoginInput{
			Password: app.ExplicitPassword{Value: secret.NewString("ultra-secret-login-pw")},
			Notes:    "private-note-777",
		},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	var rawMeta, rawSecret []byte
	if err := db.QueryRowContext(ctx, `SELECT meta_ciphertext, secret_ciphertext FROM entries WHERE id = ?`, added.ID.String()).Scan(&rawMeta, &rawSecret); err != nil {
		t.Fatalf("query raw entry row: %v", err)
	}
	for _, needle := range []string{"GitHub", "andrew@example.com", "https://github.com", "personal", "ultra-secret-login-pw", "private-note-777"} {
		if bytes.Contains(rawMeta, []byte(needle)) || bytes.Contains(rawSecret, []byte(needle)) {
			t.Fatalf("plaintext %q appeared on disk in raw SQLite row", needle)
		}
	}
}

func TestVaultSession_RemoveKeySlotRechecksLockoutAfterConfirm(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))
	nook := app.New(app.Config{Store: h.store, Crypto: h.env, Passkeys: newFakePasskeyProvider(), Clock: h.clock})
	if _, err := nook.AddPasskeySlot(ctx, app.AddPasskeySlotInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-secret-123")},
		Label:      "Spare",
	}); err != nil {
		t.Fatalf("AddPasskeySlot: %v", err)
	}
	sess, other := h.unlock(t), h.unlock(t)

	_, err := sess.RemoveKeySlot(ctx, app.RemoveKeySlotInput{
		Selector: vault.DefaultPasswordSlotLabel,
		Confirm: func(vault.KeySlotSummary) (bool, error) {
			_, err := other.RemoveKeySlot(ctx, app.RemoveKeySlotInput{Selector: "Spare"})
			return true, err
		},
	})
	if !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("err = %v, want ErrLastKeySlot", err)
	}
	if slots, err := sess.ListKeySlots(ctx); err != nil || len(slots) != 1 || slots[0].Label != vault.DefaultPasswordSlotLabel {
		t.Fatalf("Key Slots = %+v, err=%v, want only the Master Password one", slots, err)
	}
}
