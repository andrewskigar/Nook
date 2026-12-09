package id_test

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
)

func TestUUID_NewV7OrderingAndRoundTripParse(t *testing.T) {
	t1 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(15 * time.Millisecond)

	u1, err := id.NewV7(t1, rand.Reader)
	if err != nil {
		t.Fatalf("unexpected error generating u1: %v", err)
	}
	u2, err := id.NewV7(t2, rand.Reader)
	if err != nil {
		t.Fatalf("unexpected error generating u2: %v", err)
	}

	if u1.IsZero() || u2.IsZero() {
		t.Fatal("expected generated UUIDv7 values to be non-zero")
	}
	if u1.String() >= u2.String() {
		t.Fatalf("expected UUIDv7 lexicographic time order %q < %q", u1.String(), u2.String())
	}
	if u1.String()[14] != '7' {
		t.Fatalf("expected version nibble '7' at index 14, got %q", u1.String())
	}

	parsed, err := id.Parse(u1.String())
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if parsed != u1 {
		t.Fatalf("expected parsed UUID %v to equal %v", parsed, u1)
	}

	if _, err := id.Parse("not-a-valid-uuid"); err == nil {
		t.Fatal("expected error parsing invalid UUID string")
	}
}
