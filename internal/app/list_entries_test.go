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
	listAct := app.NewListEntries()

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:       h.vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("master-secret-123")},
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// 1. Empty Vault returns empty list cleanly.
	emptyOut, err := listAct.Execute(ctx, sess, app.ListEntriesInput{})
	if err != nil {
		t.Fatalf("ListEntries on empty Vault failed: %v", err)
	}
	if len(emptyOut.Entries) != 0 {
		t.Fatalf("expected 0 entries on empty Vault, got %d", len(emptyOut.Entries))
	}

	// 2. Populate duplicate-Title Entries + third Entry.
	e1, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title:      "GitHub",
		Username:   "personal@example.com",
		PrimaryURL: "https://github.com",
		Tags:       []string{"Personal", "Dev"},
		Secret:     &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-1")}},
	})
	if err != nil {
		t.Fatalf("add e1: %v", err)
	}
	e2, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title:      "GitHub",
		Username:   "work@corp.internal",
		PrimaryURL: "https://ghe.corp.internal",
		Tags:       []string{"Work", "Dev"},
		Secret:     &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw-2")}},
	})
	if err != nil {
		t.Fatalf("add e2: %v", err)
	}
	_, err = h.add.Execute(ctx, sess, app.AddEntryInput{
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
		t.Fatalf("corrupt all secret_ciphertext blobs: %v", err)
	}

	allOut, err := listAct.Execute(ctx, sess, app.ListEntriesInput{})
	if err != nil {
		t.Fatalf("ListEntries failed despite metadata-only contract: %v", err)
	}
	if len(allOut.Entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(allOut.Entries))
	}
	if allOut.Entries[0].Title != "Cloudflare" || allOut.Entries[1].ID != e1.Metadata.ID || allOut.Entries[2].ID != e2.Metadata.ID {
		t.Fatalf("expected deterministic Title/Username sort order, got: %+v", allOut.Entries)
	}
	if allOut.Entries[1].ShortID() == allOut.Entries[2].ShortID() {
		t.Fatalf("expected distinct ShortIDs for duplicate-Title Entries, got %q", allOut.Entries[1].ShortID())
	}

	// 4. Filter by tag and search query.
	tagOut, err := listAct.Execute(ctx, sess, app.ListEntriesInput{
		Filter: entry.Filter{Tag: "work"},
	})
	if err != nil {
		t.Fatalf("ListEntries tag filter failed: %v", err)
	}
	if len(tagOut.Entries) != 2 {
		t.Fatalf("expected 2 'work' entries, got %d", len(tagOut.Entries))
	}

	searchOut, err := listAct.Execute(ctx, sess, app.ListEntriesInput{
		Filter: entry.Filter{Search: "cloudflare"},
	})
	if err != nil {
		t.Fatalf("ListEntries search filter failed: %v", err)
	}
	if len(searchOut.Entries) != 1 || searchOut.Entries[0].Title != "Cloudflare" {
		t.Fatalf("expected Cloudflare entry, got %+v", searchOut.Entries)
	}

	// 5. Filter by Kind (login matches 3, ssh-key matches 0) and reject unsupported Filter.Kind.
	loginKindOut, err := listAct.Execute(ctx, sess, app.ListEntriesInput{
		Filter: entry.Filter{Kind: secret.KindLogin},
	})
	if err != nil || len(loginKindOut.Entries) != 3 {
		t.Fatalf("expected 3 login entries, got len=%d err=%v", len(loginKindOut.Entries), err)
	}
	sshKindOut, err := listAct.Execute(ctx, sess, app.ListEntriesInput{
		Filter: entry.Filter{Kind: secret.KindSSHKey},
	})
	if err != nil || len(sshKindOut.Entries) != 0 {
		t.Fatalf("expected 0 ssh-key entries, got len=%d err=%v", len(sshKindOut.Entries), err)
	}
	if _, err := listAct.Execute(ctx, sess, app.ListEntriesInput{
		Filter: entry.Filter{Kind: secret.Kind("totp")},
	}); !errors.Is(err, secret.ErrUnsupportedKind) {
		t.Fatalf("expected ErrUnsupportedKind on invalid Filter.Kind, got %v", err)
	}
}
