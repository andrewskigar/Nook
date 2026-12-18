package entry_test

import (
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestNewEntry_ValidatesMetadataNormalizesTagsAndDefaultsActive(t *testing.T) {
	now := time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(now, rand.Reader)

	badLogin, err := secret.NewLogin(secret.NewString("s3cr3t!"), "work account")
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	if _, err := entry.New(entry.NewParams{
		ID:     eid,
		Title:  "   ",
		Secret: badLogin,
		Now:    now,
	}); !errors.Is(err, entry.ErrEmptyTitle) {
		t.Fatalf("expected ErrEmptyTitle, got %v", err)
	}
	if !badLogin.Password.IsZeroed() {
		t.Fatal("expected failed entry.New to wipe p.Secret")
	}

	login, err := secret.NewLogin(secret.NewString("s3cr3t!"), "work account")
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	defer login.Zero()

	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "  GitHub  ",
		Username:   "  andrew@work.dev ",
		PrimaryURL: " https://github.com ",
		Tags:       []string{" Work ", "git", "work", "", "  DevOps  "},
		Secret:     login,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("entry.New failed: %v", err)
	}
	defer e.Zero()

	if e.Metadata.Status != entry.StatusActive {
		t.Fatalf("expected initial status %q, got %q", entry.StatusActive, e.Metadata.Status)
	}
	if e.Metadata.Title != "GitHub" || e.Metadata.Username != "andrew@work.dev" || e.Metadata.PrimaryURL != "https://github.com" {
		t.Fatalf("expected trimmed metadata fields, got %+v", e.Metadata)
	}
	wantTags := []string{"devops", "git", "work"}
	if !reflect.DeepEqual(e.Metadata.Tags, wantTags) {
		t.Fatalf("expected normalized tags %v, got %v", wantTags, e.Metadata.Tags)
	}
	if e.Metadata.Kind != secret.KindLogin {
		t.Fatalf("expected metadata kind %q, got %q", secret.KindLogin, e.Metadata.Kind)
	}
}

func TestResolveMetadataSelector_FullUUIDPrefixTitleAndDisambiguation(t *testing.T) {
	t1 := time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC)
	id1, _ := id.Parse("0193a111-2222-7333-8444-555566667777")
	id2, _ := id.Parse("0193a111-2222-7999-8aaa-bbbbccccdddd")
	id3, _ := id.Parse("0193b999-8888-7777-8666-111122223333")

	items := []entry.Metadata{
		{ID: id1, Title: "GitHub", Kind: secret.KindLogin, Username: "personal@example.com", Status: entry.StatusActive, CreatedAt: t1, UpdatedAt: t1},
		{ID: id2, Title: "GitHub", Kind: secret.KindLogin, Username: "work@corp.com", Status: entry.StatusActive, CreatedAt: t1, UpdatedAt: t1},
		{ID: id3, Title: "GitLab", Kind: secret.KindLogin, Username: "andrew", Status: entry.StatusActive, CreatedAt: t1, UpdatedAt: t1},
	}

	// 1. Exact full UUID match
	got, err := entry.ResolveMetadataSelector(items, id2.String(), entry.Metadata.EnsureActive)
	if err != nil || got.ID != id2 {
		t.Fatalf("expected exact UUID match id2, got %+v, err=%v", got, err)
	}

	// 2. Case-insensitive unique Title match
	got, err = entry.ResolveMetadataSelector(items, "gitlab", entry.Metadata.EnsureActive)
	if err != nil || got.ID != id3 {
		t.Fatalf("expected case-insensitive title match id3, got %+v, err=%v", got, err)
	}

	// 3. Unique ShortID / UUID prefix match (even when sharing first 13 timestamp chars!)
	got, err = entry.ResolveMetadataSelector(items, id1.String()[:18], entry.Metadata.EnsureActive)
	if err != nil || got.ID != id1 {
		t.Fatalf("expected 18-char ShortID prefix match id1, got %+v, err=%v", got, err)
	}

	// 4. Duplicate Title produces AmbiguousSelectorError with matching candidates
	_, err = entry.ResolveMetadataSelector(items, "github", entry.Metadata.EnsureActive)
	ambErr, ok := errors.AsType[*entry.AmbiguousSelectorError](err)
	if !ok {
		t.Fatalf("expected *entry.AmbiguousSelectorError for duplicate title, got %v", err)
	}
	if len(ambErr.Matches) != 2 {
		t.Fatalf("expected 2 disambiguation matches, got %d", len(ambErr.Matches))
	}

	// 5. Shared short prefix produces AmbiguousSelectorError
	_, err = entry.ResolveMetadataSelector(items, "0193a111", entry.Metadata.EnsureActive)
	if ambErr, ok = errors.AsType[*entry.AmbiguousSelectorError](err); !ok || len(ambErr.Matches) != 2 {
		t.Fatalf("expected *entry.AmbiguousSelectorError with 2 matches for shared prefix, got %v", err)
	}

	// 6. Non-existent selector returns ErrEntryNotFound
	if _, err := entry.ResolveMetadataSelector(items, "bitbucket", entry.Metadata.EnsureActive); !errors.Is(err, entry.ErrEntryNotFound) {
		t.Fatalf("expected ErrEntryNotFound, got %v", err)
	}
}

func TestEntry_UpdatePartialFieldsPasswordRotationAndActiveOnlyInvariant(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(t0, rand.Reader)
	login, _ := secret.NewLogin(secret.NewString("initial-pw"), "initial-notes")

	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "GitHub",
		Username:   "old-user",
		PrimaryURL: "https://github.com",
		Tags:       []string{"dev"},
		Secret:     login,
		Now:        t0,
	})
	if err != nil {
		t.Fatalf("entry.New: %v", err)
	}
	defer e.Zero()

	// 1. Metadata-only update advances UpdatedAt without adding to Password History.
	t1 := t0.Add(10 * time.Minute)
	newUser := "  new-user@corp.com "
	newTags := []string{"Work", "Git"}
	if err := e.Update(entry.UpdateParams{
		Username: &newUser,
		Tags:     &newTags,
		Now:      t1,
	}); err != nil {
		t.Fatalf("Metadata-only Update failed: %v", err)
	}
	if e.Metadata.Username != "new-user@corp.com" || !reflect.DeepEqual(e.Metadata.Tags, []string{"git", "work"}) {
		t.Fatalf("unexpected updated metadata: %+v", e.Metadata)
	}
	if !e.Metadata.UpdatedAt.Equal(t1) || !e.Metadata.CreatedAt.Equal(t0) {
		t.Fatalf("unexpected timestamps: created=%v updated=%v", e.Metadata.CreatedAt, e.Metadata.UpdatedAt)
	}
	if len(e.Secret.(*secret.Login).History) != 0 {
		t.Fatal("expected empty Password History after metadata-only update")
	}

	// 2. Empty Title update fails atomically without mutating other fields.
	emptyTitle := "   "
	attemptedNotes := "should-not-apply"
	if err := e.Update(entry.UpdateParams{
		Title:  &emptyTitle,
		Secret: secret.LoginChange{Notes: &attemptedNotes},
		Now:    t1.Add(time.Minute),
	}); !errors.Is(err, entry.ErrEmptyTitle) {
		t.Fatalf("expected ErrEmptyTitle, got %v", err)
	}
	if e.Secret.(*secret.Login).Notes != "initial-notes" {
		t.Fatalf("expected failed Update to be atomic, got notes=%q", e.Secret.(*secret.Login).Notes)
	}

	// 3. Password & Notes update rotates old password into Rotation History.
	t2 := t1.Add(20 * time.Minute)
	updatedNotes := "rotated recovery note"
	if err := e.Update(entry.UpdateParams{
		Secret: secret.LoginChange{
			Notes:       &updatedNotes,
			NewPassword: secret.NewString("rotated-pw-2"),
		},
		Now: t2,
	}); err != nil {
		t.Fatalf("Password Update failed: %v", err)
	}
	gotLogin := e.Secret.(*secret.Login)
	if gotLogin.Password.UnsafeString() != "rotated-pw-2" || gotLogin.Notes != "rotated recovery note" {
		t.Fatalf("unexpected updated login: pw=%q notes=%q", gotLogin.Password.UnsafeString(), gotLogin.Notes)
	}
	if len(gotLogin.History) != 1 || gotLogin.History[0].Value.UnsafeString() != "initial-pw" || !gotLogin.History[0].RotatedAt.Equal(t2) {
		t.Fatalf("unexpected Rotation History: %+v", gotLogin.History)
	}

	// 3b. A failing Secret change leaves Metadata untouched.
	renamed := "Renamed"
	if err := e.Update(entry.UpdateParams{
		Title:  &renamed,
		Secret: secret.LoginChange{NewPassword: secret.NewString("")},
		Now:    t2.Add(time.Minute),
	}); !errors.Is(err, secret.ErrEmptyLoginPassword) {
		t.Fatalf("expected ErrEmptyLoginPassword, got %v", err)
	}
	if e.Metadata.Title != "GitHub" || !e.Metadata.UpdatedAt.Equal(t2) {
		t.Fatalf("expected Metadata untouched after failed Secret change, got title=%q updated=%v", e.Metadata.Title, e.Metadata.UpdatedAt)
	}

	// 4. Non-Active Entries (Archived or Trashed) reject Update with ErrEntryNotActive.
	for _, st := range []entry.Status{entry.StatusArchived, entry.StatusTrashed} {
		e.Metadata.Status = st
		newTitle := "Blocked Title"
		if err := e.Update(entry.UpdateParams{Title: &newTitle, Now: t2.Add(time.Minute)}); !errors.Is(err, entry.ErrEntryNotActive) {
			t.Fatalf("expected ErrEntryNotActive for status %q, got %v", st, err)
		}
	}
}

type stubNonLoginSecret struct{}

func (stubNonLoginSecret) Kind() secret.Kind                { return secret.KindSecureNote }
func (stubNonLoginSecret) Validate() error                  { return nil }
func (stubNonLoginSecret) Zero()                            {}
func (stubNonLoginSecret) CheckSize() error                 { return nil }
func (stubNonLoginSecret) Fields(time.Time) secret.FieldSet { return secret.FieldSet{} }

func TestEntry_UpdateRejectsMismatchedKindInputAndZeroesSecretBuffers(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(t0, rand.Reader)
	e, err := entry.New(entry.NewParams{
		ID:     eid,
		Title:  "Recovery Note",
		Secret: stubNonLoginSecret{},
		Now:    t0,
	})
	if err != nil {
		t.Fatalf("entry.New: %v", err)
	}

	rawPw := []byte("should-be-wiped")
	newTitle := "Should Not Apply"
	err = e.Update(entry.UpdateParams{
		Title: &newTitle,
		Secret: secret.LoginChange{
			NewPassword: secret.TakeBytes(rawPw),
		},
		Now: t0.Add(time.Minute),
	})
	if !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch, got %v", err)
	}
	if e.Metadata.Title != "Recovery Note" {
		t.Fatalf("expected atomic failure preserving title, got %q", e.Metadata.Title)
	}
	for i, b := range rawPw {
		if b != 0 {
			t.Fatalf("expected mismatched update secret buffer byte %d wiped, got %d", i, b)
		}
	}
}

func TestSecureNoteEntry_ForbidsUsernameAndPrimaryURLAndUpdatesContentInPlace(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(t0, rand.Reader)

	badNote1, _ := secret.NewSecureNote(secret.NewString("line 1\nline 2"))
	if _, err := entry.New(entry.NewParams{
		ID:       eid,
		Title:    "Wi-Fi Note",
		Username: "andrew",
		Secret:   badNote1,
		Now:      t0,
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata for Username, got %v", err)
	}
	if !badNote1.Content.IsZeroed() {
		t.Fatal("expected failed entry.New to wipe SecureNote Secret")
	}

	badNote2, _ := secret.NewSecureNote(secret.NewString("line 1\nline 2"))
	if _, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "Wi-Fi Note",
		PrimaryURL: "https://router.local",
		Secret:     badNote2,
		Now:        t0,
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata for PrimaryURL, got %v", err)
	}

	note1, _ := secret.NewSecureNote(secret.NewString("line 1\nline 2"))
	defer note1.Zero()

	e, err := entry.New(entry.NewParams{
		ID:     eid,
		Title:  "Wi-Fi Note",
		Tags:   []string{"Home", "Infra"},
		Secret: note1,
		Now:    t0,
	})
	if err != nil {
		t.Fatalf("entry.New SecureNote failed: %v", err)
	}
	defer e.Zero()

	// Updating Username or PrimaryURL on a Secure Note must be rejected even if empty string is passed.
	badUser := "someone"
	if err := e.Update(entry.UpdateParams{
		Username: &badUser,
		Now:      t0.Add(time.Minute),
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata on Update Username, got %v", err)
	}
	emptyURL := ""
	if err := e.Update(entry.UpdateParams{
		PrimaryURL: &emptyURL,
		Now:        t0.Add(time.Minute),
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata on Update PrimaryURL, got %v", err)
	}

	// Updating Title, Tags, and SecureNote Content succeeds atomically in place.
	t1 := t0.Add(5 * time.Minute)
	newTitle := "Home Wi-Fi Codes"
	newTags := []string{"Personal"}
	if err := e.Update(entry.UpdateParams{
		Title: &newTitle,
		Tags:  &newTags,
		Secret: secret.SecureNoteChange{
			NewContent: secret.NewString("updated line 1\nupdated line 2"),
		},
		Now: t1,
	}); err != nil {
		t.Fatalf("SecureNote Update failed: %v", err)
	}
	if e.Metadata.Title != "Home Wi-Fi Codes" || !reflect.DeepEqual(e.Metadata.Tags, []string{"personal"}) || !e.Metadata.UpdatedAt.Equal(t1) {
		t.Fatalf("unexpected updated SecureNote metadata: %+v", e.Metadata)
	}
	if got := e.Secret.(*secret.SecureNote).Content.UnsafeString(); got != "updated line 1\nupdated line 2" {
		t.Fatalf("unexpected updated SecureNote content: %q", got)
	}
}

func TestValidateDetails_ReportsWhatConstructionWouldReject(t *testing.T) {
	for name, tc := range map[string]struct {
		kind                 secret.Kind
		title, username, url string
		want                 error
	}{
		"login":                       {secret.KindLogin, "GitHub", "octocat", "https://github.com", nil},
		"secure note":                 {secret.KindSecureNote, "Codes", "", "", nil},
		"secure note, blank username": {secret.KindSecureNote, "Codes", "  ", "", nil},
		"secure note with username":   {secret.KindSecureNote, "Codes", "octocat", "", entry.ErrSecureNoteDisallowsCredentialMetadata},
		"secure note with URL":        {secret.KindSecureNote, "Codes", "", "https://x", entry.ErrSecureNoteDisallowsCredentialMetadata},
		"blank title":                 {secret.KindLogin, "  ", "", "", entry.ErrEmptyTitle},
		"unknown kind":                {"wifi", "Home", "", "", secret.ErrUnsupportedKind},
	} {
		t.Run(name, func(t *testing.T) {
			if err := entry.ValidateDetails(tc.kind, tc.title, tc.username, tc.url); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestResolveMetadataSelector_OnlyEligibleEntriesCompete(t *testing.T) {
	newID := func(s string) id.UUID {
		t.Helper()
		parsed, err := id.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	active := entry.Metadata{ID: newID("0193a111-1111-7111-8111-111111111111"), Title: "GitHub", Status: entry.StatusActive}
	archived := entry.Metadata{ID: newID("0193a222-2222-7222-8222-222222222222"), Title: "GitHub", Status: entry.StatusArchived}
	trashed := entry.Metadata{ID: newID("0193a333-3333-7333-8333-333333333333"), Title: "GitHub", Status: entry.StatusTrashed}
	trashed2 := entry.Metadata{ID: newID("0193a444-4444-7444-8444-444444444444"), Title: "GitHub", Status: entry.StatusTrashed}

	for name, tc := range map[string]struct {
		items    []entry.Metadata
		selector string
		eligible func(entry.Metadata) error
		want     id.UUID
		wantErr  error
	}{
		"the one eligible Title match":      {[]entry.Metadata{trashed, active}, "github", entry.Metadata.EnsureSecretReadable, active.ID, nil},
		"the one eligible prefix match":     {[]entry.Metadata{active, trashed}, "0193a", entry.Metadata.EnsurePurgeable, trashed.ID, nil},
		"no match is eligible":              {[]entry.Metadata{trashed, trashed2}, "GitHub", entry.Metadata.EnsureSecretReadable, id.UUID{}, entry.ErrEntryTrashed},
		"a single ineligible match":         {[]entry.Metadata{archived}, "GitHub", entry.Metadata.EnsureActive, id.UUID{}, entry.ErrEntryNotActive},
		"a full ID is never second-guessed": {[]entry.Metadata{trashed, active}, trashed.ID.String(), entry.Metadata.EnsureActive, id.UUID{}, entry.ErrEntryNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := entry.ResolveMetadataSelector(tc.items, tc.selector, tc.eligible)
			if !errors.Is(err, tc.wantErr) || got.ID != tc.want {
				t.Fatalf("got %s, err=%v, want %s, err=%v", got.ID, err, tc.want, tc.wantErr)
			}
		})
	}

	_, err := entry.ResolveMetadataSelector([]entry.Metadata{active, archived, trashed}, "GitHub", entry.Metadata.EnsureSecretReadable)
	if ambiguous, ok := errors.AsType[*entry.AmbiguousSelectorError](err); !ok || len(ambiguous.Matches) != 2 {
		t.Fatalf("err = %v, want only the two readable Entries listed", err)
	}
}
