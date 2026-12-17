package secret_test

import (
	"fmt"
	"testing"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestBytes_ZeroWipesBackingMemory(t *testing.T) {
	raw := []byte("correct-horse-battery-staple")
	s := secret.TakeBytes(raw)

	s.Zero()

	for i, b := range raw {
		if b != 0 {
			t.Fatalf("expected byte %d to be wiped to 0, got %d", i, b)
		}
	}
	if !s.IsZeroed() {
		t.Fatal("expected IsZeroed() to report true after Zero()")
	}
	if s.Len() != 0 {
		t.Fatalf("expected Len() to be 0 after Zero(), got %d", s.Len())
	}
}

func TestBytes_ClonesInputRedactsFormattingAndHandlesNilSafely(t *testing.T) {
	input := []byte("hunter2")
	s := secret.NewBytes(input)
	input[0] = 'X'

	if got := s.UnsafeString(); got != "hunter2" {
		t.Fatalf("expected defensive copy 'hunter2', got %q", got)
	}
	if got := fmt.Sprintf("%s|%v|%#v", s, s, s); got != "[REDACTED]|[REDACTED]|[REDACTED]" {
		t.Fatalf("expected formatting to redact secret, got %q", got)
	}

	var nilBytes *secret.Bytes
	nilBytes.Zero()
	if !nilBytes.IsZeroed() || nilBytes.UnsafeString() != "" {
		t.Fatal("expected nil *Bytes to behave safely as empty/zeroed")
	}
}

func TestBytes_ZeroWipesFullBackingCapacityOnSubslice(t *testing.T) {
	backing := []byte("0123456789abcdef")
	sub := backing[:4]
	s := secret.TakeBytes(sub)

	s.Zero()

	for i, b := range backing {
		if b != 0 {
			t.Fatalf("expected backing byte %d (beyond len %d) to be wiped to 0, got %d", i, len(sub), b)
		}
	}
}

func TestBytes_TakeTransfersOwnershipAndEqualComparesConstantTime(t *testing.T) {
	raw := []byte("transfer-me")
	orig := secret.TakeBytes(raw)
	moved := orig.Take()

	if !orig.IsZeroed() || orig.Len() != 0 {
		t.Fatalf("expected original Bytes detached after Take, got len=%d", orig.Len())
	}
	if moved.UnsafeString() != "transfer-me" {
		t.Fatalf("expected moved Bytes to retain plaintext, got %q", moved.UnsafeString())
	}
	// Zeroing the detached original must not wipe the moved buffer.
	orig.Zero()
	if moved.UnsafeString() != "transfer-me" {
		t.Fatalf("Zero on detached original mutated moved Bytes: %q", moved.UnsafeString())
	}

	other := secret.NewString("transfer-me")
	diff := secret.NewString("transfer-no")
	defer other.Zero()
	defer diff.Zero()

	if !moved.Equal(other) {
		t.Fatal("expected Equal to return true for identical secrets")
	}
	if moved.Equal(diff) {
		t.Fatal("expected Equal to return false for different secrets")
	}
	var nilBytes *secret.Bytes
	if !nilBytes.Equal(secret.NewBytes(nil)) || !nilBytes.Equal(nil) {
		t.Fatal("expected nil and empty Bytes to compare equal")
	}
	if moved.Equal(nilBytes) || nilBytes.Equal(moved) {
		t.Fatal("expected non-empty and nil Bytes to compare unequal")
	}
	if nilBytes.Take() != nil {
		t.Fatal("expected Take on nil Bytes to return nil")
	}

	moved.Zero()
	for i, b := range raw {
		if b != 0 {
			t.Fatalf("expected Zero on moved Bytes to wipe original backing byte %d, got %d", i, b)
		}
	}
}
