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
