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

	login, err := secret.NewLogin(secret.NewString("s3cr3t!"), "work account")
	if err != nil {
		t.Fatalf("NewLogin: %v", err)
	}
	defer login.Zero()

	if _, err := entry.New(entry.NewParams{
		ID:     eid,
		Title:  "   ",
		Secret: login,
		Now:    now,
	}); !errors.Is(err, entry.ErrEmptyTitle) {
		t.Fatalf("expected ErrEmptyTitle, got %v", err)
	}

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
	got, err := entry.ResolveMetadataSelector(items, id2.String())
	if err != nil || got.ID != id2 {
		t.Fatalf("expected exact UUID match id2, got %+v, err=%v", got, err)
	}

	// 2. Case-insensitive unique Title match
	got, err = entry.ResolveMetadataSelector(items, "gitlab")
	if err != nil || got.ID != id3 {
		t.Fatalf("expected case-insensitive title match id3, got %+v, err=%v", got, err)
	}

	// 3. Unique ShortID / UUID prefix match (even when sharing first 13 timestamp chars!)
	got, err = entry.ResolveMetadataSelector(items, id1.String()[:18])
	if err != nil || got.ID != id1 {
		t.Fatalf("expected 18-char ShortID prefix match id1, got %+v, err=%v", got, err)
	}

	// 4. Duplicate Title produces AmbiguousSelectorError with matching candidates
	_, err = entry.ResolveMetadataSelector(items, "github")
	var ambErr *entry.AmbiguousSelectorError
	if !errors.As(err, &ambErr) {
		t.Fatalf("expected *entry.AmbiguousSelectorError for duplicate title, got %v", err)
	}
	if len(ambErr.Matches) != 2 {
		t.Fatalf("expected 2 disambiguation matches, got %d", len(ambErr.Matches))
	}

	// 5. Shared short prefix produces AmbiguousSelectorError
	_, err = entry.ResolveMetadataSelector(items, "0193a111")
	if !errors.As(err, &ambErr) || len(ambErr.Matches) != 2 {
		t.Fatalf("expected *entry.AmbiguousSelectorError with 2 matches for shared prefix, got %v", err)
	}

	// 6. Non-existent selector returns ErrEntryNotFound
	if _, err := entry.ResolveMetadataSelector(items, "bitbucket"); !errors.Is(err, entry.ErrEntryNotFound) {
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
		Title: &emptyTitle,
		Login: &entry.LoginUpdate{Notes: &attemptedNotes},
		Now:   t1.Add(time.Minute),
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
		Login: &entry.LoginUpdate{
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

func (stubNonLoginSecret) Kind() secret.Kind { return secret.KindSecureNote }
func (stubNonLoginSecret) Validate() error   { return nil }
func (stubNonLoginSecret) Zero()             {}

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
		Login: &entry.LoginUpdate{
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

	note1, _ := secret.NewSecureNote(secret.NewString("line 1\nline 2"))
	defer note1.Zero()

	if _, err := entry.New(entry.NewParams{
		ID:       eid,
		Title:    "Wi-Fi Note",
		Username: "andrew",
		Secret:   note1,
		Now:      t0,
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata for Username, got %v", err)
	}

	if _, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "Wi-Fi Note",
		PrimaryURL: "https://router.local",
		Secret:     note1,
		Now:        t0,
	}); !errors.Is(err, entry.ErrSecureNoteDisallowsCredentialMetadata) {
		t.Fatalf("expected ErrSecureNoteDisallowsCredentialMetadata for PrimaryURL, got %v", err)
	}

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
		SecureNote: &entry.SecureNoteUpdate{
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

func TestAPITokenEntry_UpdateAutoClearsExpiryOnTokenRotationUnlessProvidedAndPreservesOnSameToken(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(t0, rand.Reader)
	initialExp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	tok, err := secret.NewAPIToken(
		secret.NewString("ghp_initial"),
		[]string{"repo", "read:org"},
		&initialExp,
		"deploy token",
	)
	if err != nil {
		t.Fatalf("NewAPIToken: %v", err)
	}
	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "GitHub Deploy",
		Username:   "ci-bot",
		PrimaryURL: "https://api.github.com",
		Secret:     tok,
		Now:        t0,
	})
	if err != nil {
		t.Fatalf("entry.New APIToken: %v", err)
	}
	defer e.Zero()

	// 1. Supplying the identical token value does NOT rotate and does NOT clear ExpiresAt.
	if err := e.Update(entry.UpdateParams{
		APIToken: &entry.APITokenUpdate{
			NewToken: secret.NewString("ghp_initial"),
		},
		Now: t0.Add(time.Minute),
	}); err != nil {
		t.Fatalf("Update identical token failed: %v", err)
	}
	gotTok := e.Secret.(*secret.APIToken)
	if gotTok.ExpiresAt == nil || !gotTok.ExpiresAt.Equal(initialExp) || len(gotTok.History) != 0 {
		t.Fatalf("expected ExpiresAt preserved and 0 history on identical token, got exp=%v hist=%d", gotTok.ExpiresAt, len(gotTok.History))
	}

	// 2. Rotating to a distinct token WITHOUT supplying ExpiresAt clears the stale ExpiresAt while preserving Scopes and Notes!
	t1 := t0.Add(10 * time.Minute)
	if err := e.Update(entry.UpdateParams{
		APIToken: &entry.APITokenUpdate{
			NewToken: secret.NewString("ghp_rotated_1"),
		},
		Now: t1,
	}); err != nil {
		t.Fatalf("Update distinct token failed: %v", err)
	}
	if gotTok.ExpiresAt != nil {
		t.Fatalf("expected stale ExpiresAt automatically cleared on token rotation, got %v", gotTok.ExpiresAt)
	}
	if !reflect.DeepEqual(gotTok.Scopes, []string{"repo", "read:org"}) || gotTok.Notes != "deploy token" {
		t.Fatalf("expected Scopes and Notes preserved on rotation, got scopes=%v notes=%q", gotTok.Scopes, gotTok.Notes)
	}
	if len(gotTok.History) != 1 || gotTok.History[0].Value.UnsafeString() != "ghp_initial" {
		t.Fatalf("expected ghp_initial in Rotation History, got %+v", gotTok.History)
	}

	// 3. Rotating to a distinct token WITH a new ExpiresAt sets the new ExpiresAt!
	newExp := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	if err := e.Update(entry.UpdateParams{
		APIToken: &entry.APITokenUpdate{
			NewToken:  secret.NewString("ghp_rotated_2"),
			ExpiresAt: &newExp,
		},
		Now: t0.Add(20 * time.Minute),
	}); err != nil {
		t.Fatalf("Update distinct token with new ExpiresAt failed: %v", err)
	}
	if gotTok.ExpiresAt == nil || !gotTok.ExpiresAt.Equal(newExp) {
		t.Fatalf("expected new ExpiresAt %v, got %v", newExp, gotTok.ExpiresAt)
	}

	// 4. Updating Scopes and explicitly clearing ExpiresAt without touching Token leaves History length at 2.
	nextScopes := []string{"  Write.All ", "repo", "Write.All"}
	if err := e.Update(entry.UpdateParams{
		APIToken: &entry.APITokenUpdate{
			Scopes:         &nextScopes,
			ClearExpiresAt: true,
		},
		Now: t0.Add(30 * time.Minute),
	}); err != nil {
		t.Fatalf("Update Scopes + ClearExpiresAt failed: %v", err)
	}
	if gotTok.ExpiresAt != nil || !reflect.DeepEqual(gotTok.Scopes, []string{"Write.All", "repo"}) || len(gotTok.History) != 2 {
		t.Fatalf("unexpected state after Scopes + ClearExpiresAt: exp=%v scopes=%v hist=%d", gotTok.ExpiresAt, gotTok.Scopes, len(gotTok.History))
	}
}

func TestSSHKeyEntry_UpdateNotesAloneOrReplaceKeyMaterialInPlace(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)
	eid, _ := id.NewV7(t0, rand.Reader)

	rawPriv1 := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ninitial\n-----END OPENSSH PRIVATE KEY-----")
	material1, err := secret.NewSSHKeyMaterial(
		secret.TakeBytes(rawPriv1),
		nil,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEluaXRpYWw=",
		"SHA256:initialFP12345",
	)
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial: %v", err)
	}
	sshSec, err := secret.NewSSHKey(material1, "prod bastion")
	if err != nil {
		t.Fatalf("NewSSHKey: %v", err)
	}
	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "Prod SSH",
		Username:   "ubuntu",
		PrimaryURL: "ssh://bastion.prod.internal",
		Secret:     sshSec,
		Now:        t0,
	})
	if err != nil {
		t.Fatalf("entry.New SSHKey: %v", err)
	}
	defer e.Zero()

	// 1. Updating Notes alone leaves key material untouched.
	newNotes := "rotated bastion host"
	if err := e.Update(entry.UpdateParams{
		SSHKey: &entry.SSHKeyUpdate{Notes: &newNotes},
		Now:    t0.Add(time.Minute),
	}); err != nil {
		t.Fatalf("Update Notes failed: %v", err)
	}
	gotSSH := e.Secret.(*secret.SSHKey)
	if gotSSH.Notes != "rotated bastion host" || gotSSH.Fingerprint != "SHA256:initialFP12345" {
		t.Fatalf("unexpected SSHKey after notes update: notes=%q fp=%q", gotSSH.Notes, gotSSH.Fingerprint)
	}

	// 2. Replacing key material wipes outgoing private key and updates PublicKey + Fingerprint.
	material2, err := secret.NewSSHKeyMaterial(
		secret.NewString("-----BEGIN OPENSSH PRIVATE KEY-----\nsecond\n-----END OPENSSH PRIVATE KEY-----"),
		secret.NewString("new-pass"),
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNlY29uZA==",
		"SHA256:secondFP67890",
	)
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial: %v", err)
	}
	if err := e.Update(entry.UpdateParams{
		SSHKey: &entry.SSHKeyUpdate{Replacement: &material2},
		Now:    t0.Add(5 * time.Minute),
	}); err != nil {
		t.Fatalf("Update SSHKey replacement failed: %v", err)
	}
	for i, b := range rawPriv1 {
		if b != 0 {
			t.Fatalf("expected replaced initial private key byte %d wiped, got %d", i, b)
		}
	}
	if gotSSH.Fingerprint != "SHA256:secondFP67890" || gotSSH.Passphrase.UnsafeString() != "new-pass" {
		t.Fatalf("unexpected SSHKey after replacement: fp=%q pass=%q", gotSSH.Fingerprint, gotSSH.Passphrase.UnsafeString())
	}
}
