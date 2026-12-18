package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestPromptYesNo_NoReadAheadAndEnforcesSizeCap(t *testing.T) {
	var errOut bytes.Buffer
	r := strings.NewReader("yes\nremaining")
	ok, err := promptYesNo(t.Context(), &errOut, r, "Continue? ")
	if err != nil || !ok {
		t.Fatalf("promptYesNo = (%v, %v), want (true, nil)", ok, err)
	}
	rem, _ := io.ReadAll(r)
	if string(rem) != "remaining" {
		t.Fatalf("promptYesNo consumed past newline: remaining=%q", string(rem))
	}

	over := strings.Repeat("y", maxConfirmLineBytes+1) + "\n"
	if _, err := promptYesNo(t.Context(), &errOut, strings.NewReader(over), "Continue? "); !errors.Is(err, secret.ErrTooLarge) {
		t.Fatalf("oversized confirmation err = %v, want secret.ErrTooLarge", err)
	}
}

func TestPromptYesNo_ReturnsWhenCancelledWhileWaiting(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	stdin, typed := io.Pipe()
	t.Cleanup(func() { _ = typed.Close() })

	result := make(chan error, 1)
	go func() {
		_, err := promptYesNo(ctx, io.Discard, stdin, "Continue? ")
		result <- err
	}()
	// The pipe hands this over only once the prompt is reading, and without a newline it keeps waiting for more.
	if _, err := typed.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for an answer after cancellation")
	}
}
