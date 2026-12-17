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
	ctx := t.Context()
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
	updOut, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "github",
		Username:      new("andrew@example.com"),
		RequestSecret: supply(&app.UpdateLoginInput{Notes: new("updated note")}),
	})
	if err != nil {
		t.Fatalf("UpdateEntry metadata/notes failed: %v", err)
	}
	if updOut.Username != "andrew@example.com" || !updOut.UpdatedAt.Equal(h.clock.now) {
		t.Fatalf("unexpected updated metadata: %+v", updOut)
	}

	got, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: added.ID.String(), IncludeHistory: true})
	if err != nil {
		t.Fatalf("GetEntry after metadata update: %v", err)
	}
	if pw, notes := reveal(t, got, "password"), reveal(t, got, "notes"); pw != "pw-0" || notes != "updated note" || len(got.Fields.History) != 0 {
		t.Fatalf("expected password 'pw-0' with 0 history items, got pw=%q notes=%q hist=%d", pw, notes, len(got.Fields.History))
	}
	got.Zero()

	// 2. Setting the exact same password ("pw-0") must not push a duplicate into Rotation History.
	h.clock.now = t0.Add(10 * time.Minute)
	rawSame := []byte("pw-0")
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "GitHub",
		RequestSecret: supply(&app.UpdateLoginInput{NewPassword: app.ExplicitPassword{Value: secret.TakeBytes(rawSame)}}),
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
			Selector:      "GitHub",
			RequestSecret: supply(&app.UpdateLoginInput{NewPassword: app.ExplicitPassword{Value: secret.NewString(fmt.Sprintf("pw-%d", i))}}),
		})
		if err != nil {
			t.Fatalf("explicit rotation %d failed: %v", i, err)
		}
	}

	h.clock.now = t0.Add(6 * time.Hour)
	genPolicy := secret.DefaultPassphrasePolicy()
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "GitHub",
		RequestSecret: supply(&app.UpdateLoginInput{NewPassword: app.GeneratedPassword{Policy: genPolicy}}),
	}); err != nil {
		t.Fatalf("inline generated rotation failed: %v", err)
	}

	gotAfter, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub", IncludeHistory: true})
	if err != nil {
		t.Fatalf("GetEntry after 6 rotations: %v", err)
	}
	defer gotAfter.Zero()

	history := gotAfter.Fields.History
	if len(history) != secret.MaxRotationHistory {
		t.Fatalf("expected persisted History capped at %d, got %d", secret.MaxRotationHistory, len(history))
	}
	wantPersistedHist := []string{"pw-5", "pw-4", "pw-3", "pw-2", "pw-1"}
	for i, want := range wantPersistedHist {
		if gotPw := history[i].Value.UnsafeString(); gotPw != want {
			t.Fatalf("persisted History[%d] = %q, want %q", i, gotPw, want)
		}
	}

	// 4. Non-Active Entry persisted in Vault must reject UpdateEntry with ErrEntryNotActive.
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: added.ID.String()}); err != nil {
		t.Fatalf("ArchiveEntry: %v", err)
	}
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: added.ID.String(),
		Title:    new("Cannot Rename Archived"),
	}); !errors.Is(err, entry.ErrEntryNotActive) {
		t.Fatalf("expected ErrEntryNotActive on Archived Entry, got %v", err)
	}
}

func TestUpdateEntry_MetadataOnlyUpdatePreservesSecretCiphertextWithoutDecryptingSecret(t *testing.T) {
	ctx := t.Context()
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
	if _, err := db.Exec(`UPDATE entries SET secret_ciphertext = ? WHERE id = ?`, sentinel, added.ID.String()); err != nil {
		t.Fatalf("corrupt secret_ciphertext: %v", err)
	}

	h.clock.now = t0.Add(time.Minute)
	out, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub",
		Title:    new("GitHub Enterprise"),
		Tags:     new([]string{"Work", "Dev"}),
	})
	if err != nil {
		t.Fatalf("metadata-only UpdateEntry failed: %v", err)
	}
	if out.Title != "GitHub Enterprise" || !out.UpdatedAt.Equal(h.clock.now) {
		t.Fatalf("unexpected updated metadata: %+v", out)
	}

	var storedSecret []byte
	if err := db.QueryRow(`SELECT secret_ciphertext FROM entries WHERE id = ?`, added.ID.String()).Scan(&storedSecret); err != nil {
		t.Fatalf("read secret_ciphertext: %v", err)
	}
	if !bytes.Equal(storedSecret, sentinel) {
		t.Fatalf("metadata-only UpdateEntry rewrote secret_ciphertext: got %x, want %x", storedSecret, sentinel)
	}
}

func TestUpdateEntry_RejectsMismatchedKindBeforeDecryptingSecretAndZeroesBuffers(t *testing.T) {
	ctx := t.Context()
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

	if _, err := db.Exec(`UPDATE entries SET secret_ciphertext = X'DEADBEEF' WHERE id = ?`, added.ID.String()); err != nil {
		t.Fatalf("corrupt secret_ciphertext: %v", err)
	}

	rawPw := []byte("should-be-zeroed")
	_, err = sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "Recovery Codes",
		RequestSecret: supply(&app.UpdateLoginInput{
			NewPassword: app.ExplicitPassword{Value: secret.TakeBytes(rawPw)},
		}),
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

// supply returns a RequestSecret callback that hands over an already acquired Secret modification.
func supply(in app.UpdateSecretInput) func(context.Context, entry.Metadata) (app.UpdateSecretInput, error) {
	return func(context.Context, entry.Metadata) (app.UpdateSecretInput, error) { return in, nil }
}

func newPassword(raw []byte) app.UpdateSecretInput {
	return &app.UpdateLoginInput{NewPassword: app.ExplicitPassword{Value: secret.TakeBytes(raw)}}
}

func requireWiped(t *testing.T, raw []byte) {
	t.Helper()
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("expected the supplied Secret to be wiped")
	}
}

func addLogin(t *testing.T, sess *app.VaultSession, title string) entry.Metadata {
	t.Helper()
	meta, err := sess.AddEntry(t.Context(), app.AddEntryInput{
		Title:  title,
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-" + title)}},
	})
	if err != nil {
		t.Fatalf("AddEntry %q: %v", title, err)
	}
	return meta
}

func TestUpdateEntryInput_ValidateNeedsSelectorAndChange(t *testing.T) {
	if err := (app.UpdateEntryInput{Selector: "GitHub"}).Validate(); !errors.Is(err, app.ErrNoUpdateFields) {
		t.Fatalf("no changes: err = %v, want ErrNoUpdateFields", err)
	}
	if err := (app.UpdateEntryInput{Selector: " ", Title: new("X")}).Validate(); !errors.Is(err, entry.ErrEmptySelector) {
		t.Fatalf("blank selector: err = %v, want ErrEmptySelector", err)
	}
	for _, in := range []app.UpdateEntryInput{
		{Selector: "GitHub", Tags: new([]string{})},
		{Selector: "GitHub", RequestSecret: supply(nil)},
	} {
		if err := in.Validate(); err != nil {
			t.Fatalf("Validate = %v", err)
		}
	}
}

func TestUpdateEntry_NeverAsksForSecretWhenUpdateIsNotAllowed(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC))
	sess := h.unlock(t)

	addLogin(t, sess, "Active")
	addLogin(t, sess, "Twin")
	addLogin(t, sess, "Twin")
	addLogin(t, sess, "Archived")
	addLogin(t, sess, "Trashed")
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Archived"}); err != nil {
		t.Fatalf("ArchiveEntry: %v", err)
	}
	if _, err := sess.TrashEntry(ctx, app.TransitionEntryInput{Selector: "Trashed"}); err != nil {
		t.Fatalf("TrashEntry: %v", err)
	}
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Note",
		Secret: &app.AddSecureNoteInput{Content: secret.NewString("codes")},
	}); err != nil {
		t.Fatalf("AddEntry note: %v", err)
	}

	for name, tc := range map[string]struct {
		in   app.UpdateEntryInput
		want error
	}{
		"missing":                   {app.UpdateEntryInput{Selector: "Nope"}, entry.ErrEntryNotFound},
		"ambiguous":                 {app.UpdateEntryInput{Selector: "Twin"}, nil},
		"archived":                  {app.UpdateEntryInput{Selector: "Archived"}, entry.ErrEntryNotActive},
		"trashed":                   {app.UpdateEntryInput{Selector: "Trashed"}, entry.ErrEntryNotActive},
		"secure note with username": {app.UpdateEntryInput{Selector: "Note", Username: new("alice")}, entry.ErrSecureNoteDisallowsCredentialMetadata},
		"secure note with URL":      {app.UpdateEntryInput{Selector: "Note", PrimaryURL: new("https://x")}, entry.ErrSecureNoteDisallowsCredentialMetadata},
		"empty title":               {app.UpdateEntryInput{Selector: "Active", Title: new("  ")}, entry.ErrEmptyTitle},
	} {
		t.Run(name, func(t *testing.T) {
			tc.in.RequestSecret = func(context.Context, entry.Metadata) (app.UpdateSecretInput, error) {
				t.Error("the user must not be asked for a Secret")
				return nil, nil
			}
			_, err := sess.UpdateEntry(ctx, tc.in)
			if tc.want == nil {
				if _, ok := errors.AsType[*entry.AmbiguousSelectorError](err); !ok {
					t.Fatalf("err = %v, want AmbiguousSelectorError", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestUpdateEntry_RequestSecretSeesTargetAndOwnsNothingAfterwards(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 13, 10, 0, 0, time.UTC))
	sess := h.unlock(t)
	added := addLogin(t, sess, "GitHub")

	t.Run("success", func(t *testing.T) {
		raw := []byte("pw-new")
		var asked entry.Metadata
		if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
			Selector: "github",
			RequestSecret: func(_ context.Context, target entry.Metadata) (app.UpdateSecretInput, error) {
				asked = target
				return newPassword(raw), nil
			},
		}); err != nil {
			t.Fatalf("UpdateEntry: %v", err)
		}
		if asked.ID != added.ID || asked.Kind != secret.KindLogin || asked.Title != "GitHub" {
			t.Fatalf("callback got %+v, want the target's Metadata", asked)
		}
		requireWiped(t, raw)
		got, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub"})
		if err != nil {
			t.Fatalf("GetEntry: %v", err)
		}
		defer got.Zero()
		if pw := reveal(t, got, "password"); pw != "pw-new" {
			t.Fatalf("password = %q, want pw-new", pw)
		}
	})

	t.Run("callback error", func(t *testing.T) {
		raw := []byte("pw-cancelled")
		cancelled := errors.New("prompt cancelled")
		_, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
			Selector: "GitHub",
			Title:    new("Renamed"),
			RequestSecret: func(context.Context, entry.Metadata) (app.UpdateSecretInput, error) {
				return newPassword(raw), cancelled
			},
		})
		if !errors.Is(err, cancelled) {
			t.Fatalf("err = %v, want the callback's error", err)
		}
		requireWiped(t, raw)
		if metas, err := sess.ListEntries(ctx, entry.Filter{}); err != nil || len(metas) != 1 || metas[0].Title != "GitHub" {
			t.Fatalf("a cancelled prompt must change nothing, got %+v (err=%v)", metas, err)
		}
	})

	t.Run("no modification", func(t *testing.T) {
		if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "GitHub", RequestSecret: supply(nil)}); !errors.Is(err, app.ErrNoUpdateFields) {
			t.Fatalf("without Metadata changes: err = %v, want ErrNoUpdateFields", err)
		}
		meta, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "GitHub", Username: new("octocat"), RequestSecret: supply(nil)})
		if err != nil || meta.Username != "octocat" {
			t.Fatalf("with Metadata changes: got %+v, err=%v", meta, err)
		}
	})
}

func TestUpdateEntry_RechecksTargetAfterAsking(t *testing.T) {
	for name, tc := range map[string]struct {
		meanwhile func(ctx context.Context, other *app.VaultSession) error
		want      error
		status    entry.Status
		left      int
	}{
		"archived by another session": {
			meanwhile: func(ctx context.Context, other *app.VaultSession) error {
				_, err := other.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "GitHub"})
				return err
			},
			want: entry.ErrEntryNotActive, status: entry.StatusArchived, left: 1,
		},
		"purged by another session": {
			meanwhile: func(ctx context.Context, other *app.VaultSession) error {
				if _, err := other.TrashEntry(ctx, app.TransitionEntryInput{Selector: "GitHub"}); err != nil {
					return err
				}
				_, err := other.PurgeEntries(ctx, app.PurgeEntriesInput{Selector: "GitHub"})
				return err
			},
			want: entry.ErrEntryNotFound, left: 0,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			h := newEntryTestHarness(t, time.Date(2026, 12, 17, 13, 20, 0, 0, time.UTC))
			sess, other := h.unlock(t), h.unlock(t)
			addLogin(t, sess, "GitHub")

			raw := []byte("pw-late")
			_, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
				Selector: "GitHub",
				Title:    new("Renamed"),
				RequestSecret: func(ctx context.Context, _ entry.Metadata) (app.UpdateSecretInput, error) {
					return newPassword(raw), tc.meanwhile(ctx, other)
				},
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			requireWiped(t, raw)
			metas, err := other.ListEntries(ctx, entry.Filter{AllStatuses: true})
			if err != nil || len(metas) != tc.left {
				t.Fatalf("got %d Entries (err=%v), want %d", len(metas), err, tc.left)
			}
			if tc.left == 1 && (metas[0].Title != "GitHub" || metas[0].Status != tc.status) {
				t.Fatalf("the late update overwrote the Entry: %+v", metas[0])
			}
		})
	}
}

// TestUpdateEntry_ReadsOnlyTargetWhenCommitting corrupts an unrelated Entry while the user is asked: scanning the
// Vault's Metadata again would fail to authenticate it.
func TestUpdateEntry_ReadsOnlyTargetWhenCommitting(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC))
	sess := h.unlock(t)
	addLogin(t, sess, "Target")
	other := addLogin(t, sess, "Other")

	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	out, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "Target",
		Title:    new("Target Renamed"),
		RequestSecret: func(ctx context.Context, _ entry.Metadata) (app.UpdateSecretInput, error) {
			_, err := db.ExecContext(ctx, `UPDATE entries SET meta_ciphertext = X'DEADBEEF' WHERE id = ?`, other.ID.String())
			return newPassword([]byte("pw-2")), err
		},
	})
	if err != nil || out.Title != "Target Renamed" {
		t.Fatalf("UpdateEntry = %+v, %v", out, err)
	}
}
