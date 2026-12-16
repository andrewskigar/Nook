package id_test

import (
	"bytes"
	"crypto/rand"
	"errors"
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
	if raw := u1.Bytes(); raw != [16]byte(u1) {
		t.Fatalf("Bytes() = %x, want %x", raw, [16]byte(u1))
	}

	parsed, err := id.Parse(u1.String())
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if parsed != u1 {
		t.Fatalf("expected parsed UUID %v to equal %v", parsed, u1)
	}

	for _, bad := range []string{
		"not-a-valid-uuid",
		"0193a111_2222-7333-8444-555566667777",
		"zzzzzzzz-2222-7333-8444-555566667777",
	} {
		if _, err := id.Parse(bad); !errors.Is(err, id.ErrInvalidUUID) {
			t.Fatalf("Parse(%q): err = %v, want ErrInvalidUUID", bad, err)
		}
	}
}

func TestUUID_NewV7RejectsMissingOrShortEntropy(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if _, err := id.NewV7(now, nil); err == nil {
		t.Fatal("expected error for nil entropy")
	}
	if _, err := id.NewV7(now, bytes.NewReader([]byte{1, 2, 3})); err == nil {
		t.Fatal("expected error for short entropy reader")
	}
}

func TestNormalizeHexPrefix(t *testing.T) {
	got, ok := id.NormalizeHexPrefix("0193A111-2222-7333", 8)
	if !ok || got != "0193a11122227333" {
		t.Fatalf("NormalizeHexPrefix = %q, %v; want 0193a11122227333, true", got, ok)
	}
	if _, ok := id.NormalizeHexPrefix("0193a", 8); ok {
		t.Fatal("expected too-short hex prefix to fail")
	}
	if _, ok := id.NormalizeHexPrefix("0193g111", 4); ok {
		t.Fatal("expected non-hex character to fail")
	}
}
