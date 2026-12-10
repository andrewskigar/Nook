package secret_test

import (
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSecureNote_ValidationInPlaceReplacementAndZeroing(t *testing.T) {
	for _, bad := range []*secret.Bytes{nil, secret.NewString(""), secret.NewString("   \n\t  ")} {
		if _, err := secret.NewSecureNote(bad); !errors.Is(err, secret.ErrEmptySecureNoteContent) {
			t.Fatalf("expected ErrEmptySecureNoteContent, got %v", err)
		}
	}

	rawInitial := []byte("backup-code-1\nbackup-code-2")
	note, err := secret.NewSecureNote(secret.TakeBytes(rawInitial))
	if err != nil {
		t.Fatalf("NewSecureNote failed: %v", err)
	}
	if note.Kind() != secret.KindSecureNote {
		t.Fatalf("expected kind %q, got %q", secret.KindSecureNote, note.Kind())
	}

	// Empty replacement fails without mutating existing content.
	if err := note.ReplaceContent(secret.NewString("  \n ")); !errors.Is(err, secret.ErrEmptySecureNoteContent) {
		t.Fatalf("expected ErrEmptySecureNoteContent on empty replacement, got %v", err)
	}
	if note.Content.UnsafeString() != "backup-code-1\nbackup-code-2" {
		t.Fatalf("expected existing content preserved on failed replacement, got %q", note.Content.UnsafeString())
	}

	// Valid replacement overwrites in place and immediately zeroes the previous buffer (no Rotation History).
	rawUpdated := []byte("new-recovery-key-alpha\nnew-recovery-key-beta")
	if err := note.ReplaceContent(secret.TakeBytes(rawUpdated)); err != nil {
		t.Fatalf("ReplaceContent failed: %v", err)
	}
	for i, b := range rawInitial {
		if b != 0 {
			t.Fatalf("expected replaced initial note byte %d wiped immediately, got %d", i, b)
		}
	}
	if note.Content.UnsafeString() != "new-recovery-key-alpha\nnew-recovery-key-beta" {
		t.Fatalf("unexpected replaced content: %q", note.Content.UnsafeString())
	}

	note.Zero()
	if !note.Content.IsZeroed() {
		t.Fatal("expected note Content zeroed")
	}
	for i, b := range rawUpdated {
		if b != 0 {
			t.Fatalf("expected updated note byte %d wiped on Zero(), got %d", i, b)
		}
	}
}

func TestSecureNoteChange_ReplacesContentAndRejectsBlankContent(t *testing.T) {
	note, err := secret.NewSecureNote(secret.NewString("original"))
	if err != nil {
		t.Fatalf("NewSecureNote: %v", err)
	}
	defer note.Zero()

	if !(secret.SecureNoteChange{}).IsEmpty() {
		t.Fatal("expected a SecureNoteChange with no content to be empty")
	}

	rawBlank := []byte("  \n ")
	if err := secret.Apply(note, secret.SecureNoteChange{NewContent: secret.TakeBytes(rawBlank)}, time.Time{}); !errors.Is(err, secret.ErrEmptySecureNoteContent) {
		t.Fatalf("expected ErrEmptySecureNoteContent, got %v", err)
	}
	if note.Content.UnsafeString() != "original" {
		t.Fatalf("expected content untouched after rejected change, got %q", note.Content.UnsafeString())
	}

	if err := secret.Apply(note, secret.SecureNoteChange{NewContent: secret.NewString("replaced")}, time.Time{}); err != nil {
		t.Fatalf("Apply SecureNoteChange: %v", err)
	}
	if note.Content.UnsafeString() != "replaced" {
		t.Fatalf("expected replaced content, got %q", note.Content.UnsafeString())
	}
}
