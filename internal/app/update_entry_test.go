package app_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

type manualClock struct {
	now time.Time
}

func (c *manualClock) Now() time.Time { return c.now }

func TestUpdateEntry_PartialUpdatesFivePasswordHistoryCapAndActiveOnlyGuard(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	added, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "GitHub",
		Username:   "old@example.com",
		PrimaryURL: "https://github.com",
		Tags:       []string{"personal"},
		Secret: &app.AddLoginInput{
			Password: app.ExplicitPassword{Value: secret.NewString("pw-0")},
			Notes:    "initial note",
		},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	// Reject empty UpdateEntryInput with no fields specified.
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub",
	}); !errors.Is(err, app.ErrNoUpdateFields) {
		t.Fatalf("expected ErrNoUpdateFields, got %v", err)
	}

	// 1. Metadata & Notes update must NOT touch Password or append to Rotation History.
	h.clock.now = t0.Add(5 * time.Minute)
	newUser := "andrew@example.com"
	newNotes := "updated note"
	updOut, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "github",
		Username: &newUser,
		Secret:   &app.UpdateLoginInput{Notes: &newNotes},
	})
	if err != nil {
		t.Fatalf("UpdateEntry metadata/notes failed: %v", err)
	}
	if updOut.Metadata.Username != "andrew@example.com" || !updOut.Metadata.UpdatedAt.Equal(h.clock.now) {
		t.Fatalf("unexpected updated metadata: %+v", updOut.Metadata)
	}

	got, err := sess.GetEntry(ctx, added.Metadata.ID.String())
	if err != nil {
		t.Fatalf("GetEntry after metadata update: %v", err)
	}
	login := got.Secret.(*secret.Login)
	if login.Password.UnsafeString() != "pw-0" || login.Notes != "updated note" || len(login.History) != 0 {
		t.Fatalf("expected password 'pw-0' with 0 history items, got pw=%q notes=%q hist=%d", login.Password.UnsafeString(), login.Notes, len(login.History))
	}
	got.Zero()

	// 2. Setting the exact same password ("pw-0") must not push a duplicate into Rotation History.
	h.clock.now = t0.Add(10 * time.Minute)
	rawSame := []byte("pw-0")
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub",
		Secret:   &app.UpdateLoginInput{NewPassword: app.ExplicitPassword{Value: secret.TakeBytes(rawSame)}},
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
		h.clock.now = t0.Add(time.Duration(i) * time.Hour)
		_, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
			Selector: "GitHub",
			Secret:   &app.UpdateLoginInput{NewPassword: app.ExplicitPassword{Value: secret.NewString(fmt.Sprintf("pw-%d", i))}},
		})
		if err != nil {
			t.Fatalf("explicit rotation %d failed: %v", i, err)
		}
	}

	h.clock.now = t0.Add(6 * time.Hour)
	genPolicy := secret.DefaultPassphrasePolicy()
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub",
		Secret:   &app.UpdateLoginInput{NewPassword: app.GeneratedPassword{Policy: genPolicy}},
	}); err != nil {
		t.Fatalf("inline generated rotation failed: %v", err)
	}

	gotAfter, err := sess.GetEntry(ctx, "GitHub")
	if err != nil {
		t.Fatalf("GetEntry after 6 rotations: %v", err)
	}
	defer gotAfter.Zero()

	finalLogin := gotAfter.Secret.(*secret.Login)
	if len(finalLogin.History) != secret.MaxRotationHistory {
		t.Fatalf("expected persisted History capped at %d, got %d", secret.MaxRotationHistory, len(finalLogin.History))
	}
	wantPersistedHist := []string{"pw-5", "pw-4", "pw-3", "pw-2", "pw-1"}
	for i, want := range wantPersistedHist {
		if gotPw := finalLogin.History[i].Value.UnsafeString(); gotPw != want {
			t.Fatalf("persisted History[%d] = %q, want %q", i, gotPw, want)
		}
	}

	// 4. Non-Active Entry persisted in Vault must reject UpdateEntry and ResolveActiveEntry with ErrEntryNotActive.
	if _, err := sess.ArchiveEntry(ctx, added.Metadata.ID.String()); err != nil {
		t.Fatalf("ArchiveEntry: %v", err)
	}
	if _, err := sess.ResolveActiveEntry(ctx, added.Metadata.ID.String()); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected ErrEntryNotActive from ResolveActiveEntry on Archived Entry, got %v", err)
	}
	blockedTitle := "Cannot Rename Archived"
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: added.Metadata.ID.String(),
		Title:    &blockedTitle,
	}); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected ErrEntryNotActive on Archived Entry, got %v", err)
	}
}

func TestUpdateEntry_MetadataOnlyUpdatePreservesSecretCiphertextWithoutDecryptingSecret(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	added, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:    "GitHub",
		Username: "old-user",
		Secret:   &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-original")}},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	// Replace secret_ciphertext with an unauthenticated sentinel: a metadata-only update must succeed
	// without decrypting the Secret and leave secret_ciphertext byte-for-byte untouched.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	sentinel := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	if _, err := db.Exec(`UPDATE entries SET secret_ciphertext = ? WHERE id = ?`, sentinel, added.Metadata.ID.String()); err != nil {
		t.Fatalf("corrupt secret_ciphertext: %v", err)
	}

	h.clock.now = t0.Add(time.Minute)
	newTitle := "GitHub Enterprise"
	tags := []string{"Work", "Dev"}
	out, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub",
		Title:    &newTitle,
		Tags:     &tags,
	})
	if err != nil {
		t.Fatalf("metadata-only UpdateEntry failed: %v", err)
	}
	if out.Metadata.Title != "GitHub Enterprise" || !out.Metadata.UpdatedAt.Equal(h.clock.now) {
		t.Fatalf("unexpected updated metadata: %+v", out.Metadata)
	}

	var storedSecret []byte
	if err := db.QueryRow(`SELECT secret_ciphertext FROM entries WHERE id = ?`, added.Metadata.ID.String()).Scan(&storedSecret); err != nil {
		t.Fatalf("read secret_ciphertext: %v", err)
	}
	if !bytes.Equal(storedSecret, sentinel) {
		t.Fatalf("metadata-only UpdateEntry rewrote secret_ciphertext: got %x, want %x", storedSecret, sentinel)
	}
}

func TestUpdateEntry_RejectsMismatchedKindBeforeDecryptingSecretAndZeroesBuffers(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	added, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Recovery Codes",
		Secret: &app.AddSecureNoteInput{Content: secret.NewString("alpha-beta-gamma")},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	// Corrupt secret_ciphertext: kind mismatch must fail with ErrKindMismatch before attempting Secret decryption.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.Exec(`UPDATE entries SET secret_ciphertext = X'DEADBEEF' WHERE id = ?`, added.Metadata.ID.String()); err != nil {
		t.Fatalf("corrupt secret_ciphertext: %v", err)
	}

	rawPw := []byte("should-be-zeroed")
	_, err = sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "Recovery Codes",
		Secret: &app.UpdateLoginInput{
			NewPassword: app.ExplicitPassword{Value: secret.TakeBytes(rawPw)},
		},
	})
	if !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch, got %v", err)
	}
	for i, b := range rawPw {
		if b != 0 {
			t.Fatalf("expected rawPw byte %d wiped on kind mismatch, got %d", i, b)
		}
	}
}

func TestUpdateEntry_PreResolvedEntryIDUsesPointReadWithoutRescanningVaultMetadata(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 30, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	target, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Target",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-1")}},
	})
	if err != nil {
		t.Fatalf("add target: %v", err)
	}
	other, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Other",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-2")}},
	})
	if err != nil {
		t.Fatalf("add other: %v", err)
	}

	resolved, err := sess.ResolveActiveEntry(ctx, "Target")
	if err != nil || resolved.ID != target.Metadata.ID {
		t.Fatalf("ResolveActiveEntry: got %+v err=%v", resolved, err)
	}

	// Corrupt the unrelated Entry's meta_ciphertext: if UpdateEntry rescanned all Vault Metadata via ListMetadata,
	// it would fail AEAD authentication; using EntryID must succeed via O(1) point read.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.Exec(`UPDATE entries SET meta_ciphertext = X'DEADBEEF' WHERE id = ?`, other.Metadata.ID.String()); err != nil {
		t.Fatalf("corrupt other meta_ciphertext: %v", err)
	}

	newTitle := "Target Renamed"
	out, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		EntryID: resolved.ID,
		Title:   &newTitle,
	})
	if err != nil {
		t.Fatalf("UpdateEntry with pre-resolved EntryID failed: %v", err)
	}
	if out.Metadata.Title != "Target Renamed" {
		t.Fatalf("expected renamed title, got %q", out.Metadata.Title)
	}
}
