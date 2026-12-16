package app_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestListEntries_EmptyVaultFilteringAndSecretDecryptionIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 22, 15, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)
	sess := h.unlock(t)

	// 1. Empty Vault returns empty list cleanly.
	emptyEntries, err := sess.ListEntries(ctx, entry.Filter{})
	if err != nil {
		t.Fatalf("ListEntries on empty Vault failed: %v", err)
	}
	if len(emptyEntries) != 0 {
		t.Fatalf("expected 0 entries on empty Vault, got %d", len(emptyEntries))
	}

	// 2. Populate duplicate-Title Entries + third Entry.
	e1, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "GitHub",
		Username:   "personal@example.com",
		PrimaryURL: "https://github.com",
		Tags:       []string{"Personal", "Dev"},
		Secret:     &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-1")}},
	})
	if err != nil {
		t.Fatalf("add e1: %v", err)
	}
	e2, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "GitHub",
		Username:   "work@corp.internal",
		PrimaryURL: "https://ghe.corp.internal",
		Tags:       []string{"Work", "Dev"},
		Secret:     &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-2")}},
	})
	if err != nil {
		t.Fatalf("add e2: %v", err)
	}
	_, err = sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "Cloudflare",
		Username:   "ops@corp.internal",
		PrimaryURL: "https://dash.cloudflare.com",
		Tags:       []string{"Work", "Infra"},
		Secret:     &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-3")}},
	})
	if err != nil {
		t.Fatalf("add e3: %v", err)
	}

	// 3. Corrupt EVERY row's secret_ciphertext on disk: ListEntries MUST still succeed because
	// it decrypts exclusively Entry Metadata ciphertexts and never touches Secret ciphertexts.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.Exec(`UPDATE entries SET secret_ciphertext = X'DEADBEEF'`); err != nil {
		t.Fatalf("corrupt all secret_ciphertext values: %v", err)
	}

	allEntries, err := sess.ListEntries(ctx, entry.Filter{})
	if err != nil {
		t.Fatalf("ListEntries failed despite metadata-only contract: %v", err)
	}
	if len(allEntries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(allEntries))
	}
	if allEntries[0].Title != "Cloudflare" || allEntries[1].ID != e1.Metadata.ID || allEntries[2].ID != e2.Metadata.ID {
		t.Fatalf("expected deterministic Title/Username sort order, got: %+v", allEntries)
	}
	if allEntries[1].ShortID() == allEntries[2].ShortID() {
		t.Fatalf("expected distinct ShortIDs for duplicate-Title Entries, got %q", allEntries[1].ShortID())
	}

	// 4. Filter by tag and search query.
	tagEntries, err := sess.ListEntries(ctx, entry.Filter{Tag: "work"})
	if err != nil {
		t.Fatalf("ListEntries tag filter failed: %v", err)
	}
	if len(tagEntries) != 2 {
		t.Fatalf("expected 2 'work' entries, got %d", len(tagEntries))
	}

	searchEntries, err := sess.ListEntries(ctx, entry.Filter{Search: "cloudflare"})
	if err != nil {
		t.Fatalf("ListEntries search filter failed: %v", err)
	}
	if len(searchEntries) != 1 || searchEntries[0].Title != "Cloudflare" {
		t.Fatalf("expected Cloudflare entry, got %+v", searchEntries)
	}

	// 5. Filter by Kind (login matches 3, ssh-key matches 0) and reject unsupported Filter.Kind.
	loginEntries, err := sess.ListEntries(ctx, entry.Filter{Kind: secret.KindLogin})
	if err != nil || len(loginEntries) != 3 {
		t.Fatalf("expected 3 login entries, got len=%d err=%v", len(loginEntries), err)
	}
	sshEntries, err := sess.ListEntries(ctx, entry.Filter{Kind: secret.KindSSHKey})
	if err != nil || len(sshEntries) != 0 {
		t.Fatalf("expected 0 ssh-key entries, got len=%d err=%v", len(sshEntries), err)
	}
	if _, err := sess.ListEntries(ctx, entry.Filter{Kind: secret.Kind("totp")}); !errors.Is(err, secret.ErrUnsupportedKind) {
		t.Fatalf("expected ErrUnsupportedKind on invalid Filter.Kind, got %v", err)
	}
}
