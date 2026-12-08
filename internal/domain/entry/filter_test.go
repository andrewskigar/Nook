package entry_test

import (
	"testing"
	"time"

	"nook/internal/domain/entry"
	"nook/internal/domain/id"
	"nook/internal/domain/secret"
)

func TestFilterMetadata_DefaultsToActiveAndFiltersByTagAndSearch(t *testing.T) {
	ts := time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)
	id1, _ := id.Parse("0193a111-1111-7111-8111-111111111111")
	id2, _ := id.Parse("0193a222-2222-7222-8222-222222222222")
	id3, _ := id.Parse("0193a333-3333-7333-8333-333333333333")
	id4, _ := id.Parse("0193a444-4444-7444-8444-444444444444")

	items := []entry.Metadata{
		{
			ID:         id1,
			Title:      "GitHub",
			Kind:       secret.KindLogin,
			Username:   "personal@example.com",
			PrimaryURL: "https://github.com",
			Tags:       []string{"dev", "personal"},
			Status:     entry.StatusActive,
			CreatedAt:  ts,
			UpdatedAt:  ts,
		},
		{
			ID:         id2,
			Title:      "GitHub",
			Kind:       secret.KindLogin,
			Username:   "andrew@corp.internal",
			PrimaryURL: "https://ghe.corp.internal",
			Tags:       []string{"devops", "work"},
			Status:     entry.StatusActive,
			CreatedAt:  ts,
			UpdatedAt:  ts,
		},
		{
			ID:         id3,
			Title:      "Stripe Billing",
			Kind:       secret.KindLogin,
			Username:   "finance@corp.internal",
			PrimaryURL: "https://dashboard.stripe.com",
			Tags:       []string{"finance", "work"},
			Status:     entry.StatusActive,
			CreatedAt:  ts,
			UpdatedAt:  ts,
		},
		{
			ID:        id4,
			Title:     "Legacy Jenkins",
			Kind:      secret.KindLogin,
			Username:  "admin",
			Tags:      []string{"work"},
			Status:    entry.StatusArchived,
			CreatedAt: ts,
			UpdatedAt: ts,
		},
	}

	// Default zero Filter returns only Active Entries.
	active := entry.FilterMetadata(items, entry.Filter{})
	if len(active) != 3 {
		t.Fatalf("expected 3 Active entries by default, got %d", len(active))
	}

	// Normalized --tag filter (" WORK ") matches exact normalized tag ("work", not "devops") among Active Entries.
	byTag := entry.FilterMetadata(items, entry.Filter{Tag: "  WORK "})
	if len(byTag) != 2 || byTag[0].ID != id2 || byTag[1].ID != id3 {
		t.Fatalf("expected id2 and id3 for tag 'work', got %+v", byTag)
	}

	// Case-insensitive --search matches across Title, Username, PrimaryURL, and Tags.
	byTitle := entry.FilterMetadata(items, entry.Filter{Search: "STRIPE"})
	if len(byTitle) != 1 || byTitle[0].ID != id3 {
		t.Fatalf("expected id3 for search 'STRIPE', got %+v", byTitle)
	}

	byUsername := entry.FilterMetadata(items, entry.Filter{Search: "PERSONAL@example"})
	if len(byUsername) != 1 || byUsername[0].ID != id1 {
		t.Fatalf("expected id1 for username search, got %+v", byUsername)
	}

	byURL := entry.FilterMetadata(items, entry.Filter{Search: "ghe.corp"})
	if len(byURL) != 1 || byURL[0].ID != id2 {
		t.Fatalf("expected id2 for URL search, got %+v", byURL)
	}

	byTagSubstring := entry.FilterMetadata(items, entry.Filter{Search: "finan"})
	if len(byTagSubstring) != 1 || byTagSubstring[0].ID != id3 {
		t.Fatalf("expected id3 for tag substring search, got %+v", byTagSubstring)
	}

	// Combined --tag + --search narrows with AND semantics.
	combined := entry.FilterMetadata(items, entry.Filter{Tag: "work", Search: "github"})
	if len(combined) != 1 || combined[0].ID != id2 {
		t.Fatalf("expected only id2 for tag=work + search=github, got %+v", combined)
	}
}
