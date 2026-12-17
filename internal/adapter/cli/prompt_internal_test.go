package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestReadSecretLine_NoReadAheadAndEnforcesSizeCap(t *testing.T) {
	// Reading line 1 must leave line 2 untouched on the underlying io.Reader (no bufio read-ahead).
	r := strings.NewReader("master-pw\r\nsecond-line-for-child\n")
	line1, err := readSecretLine(r)
	if err != nil {
		t.Fatalf("readSecretLine 1: %v", err)
	}
	if line1.UnsafeString() != "master-pw" {
		t.Fatalf("line1 = %q, want %q", line1.UnsafeString(), "master-pw")
	}
	line1.Zero()

	rem, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read remaining: %v", err)
	}
	if string(rem) != "second-line-for-child\n" {
		t.Fatalf("remaining = %q, want %q", string(rem), "second-line-for-child\n")
	}

	// Exact limit + CRLF succeeds.
	exact := strings.Repeat("a", maxSecretLineBytes) + "\r\n"
	gotExact, err := readSecretLine(strings.NewReader(exact))
	if err != nil {
		t.Fatalf("exact maxSecretLineBytes failed: %v", err)
	}
	if gotExact.Len() != maxSecretLineBytes {
		t.Fatalf("gotExact.Len() = %d, want %d", gotExact.Len(), maxSecretLineBytes)
	}
	gotExact.Zero()

	// Exceeding maxSecretLineBytes fails cleanly with errSecretInputTooLarge.
	over := strings.Repeat("b", maxSecretLineBytes+1) + "\n"
	if _, err := readSecretLine(strings.NewReader(over)); !errors.Is(err, errSecretInputTooLarge) {
		t.Fatalf("oversized line err = %v, want errSecretInputTooLarge", err)
	}
}

func TestReadSecretMultiLineAndFile_EnforceSizeCapAndRejectDir(t *testing.T) {
	// Exact multi-line cap + LF succeeds.
	exact := strings.Repeat("x", maxMultiLineSecretBytes) + "\n"
	got, err := readSecretUntilEOF(strings.NewReader(exact))
	if err != nil {
		t.Fatalf("exact maxMultiLineSecretBytes failed: %v", err)
	}
	if got.Len() != maxMultiLineSecretBytes {
		t.Fatalf("got.Len() = %d, want %d", got.Len(), maxMultiLineSecretBytes)
	}
	got.Zero()

	// Exceeding multi-line cap fails with errSecretInputTooLarge.
	over := strings.Repeat("y", maxMultiLineSecretBytes+1)
	if _, err := readSecretUntilEOF(strings.NewReader(over)); !errors.Is(err, errSecretInputTooLarge) {
		t.Fatalf("oversized multi-line err = %v, want errSecretInputTooLarge", err)
	}

	dir := t.TempDir()
	if _, err := readSecretFile(dir); err == nil {
		t.Fatal("expected error reading directory as secret file")
	}

	bigPath := filepath.Join(dir, "huge.bin")
	if err := os.WriteFile(bigPath, make([]byte, maxMultiLineSecretBytes+3), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(bigPath); !errors.Is(err, errSecretInputTooLarge) {
		t.Fatalf("oversized secret file err = %v, want errSecretInputTooLarge", err)
	}
}

func TestPromptYesNo_NoReadAheadAndEnforcesSizeCap(t *testing.T) {
	var errOut bytes.Buffer
	r := strings.NewReader("yes\nremaining")
	ok, err := promptYesNo(&errOut, r, "Continue? ")
	if err != nil || !ok {
		t.Fatalf("promptYesNo = (%v, %v), want (true, nil)", ok, err)
	}
	rem, _ := io.ReadAll(r)
	if string(rem) != "remaining" {
		t.Fatalf("promptYesNo consumed past newline: remaining=%q", string(rem))
	}

	over := strings.Repeat("y", maxConfirmLineBytes+1) + "\n"
	if _, err := promptYesNo(&errOut, strings.NewReader(over), "Continue? "); !errors.Is(err, errSecretInputTooLarge) {
		t.Fatalf("oversized confirmation err = %v, want errSecretInputTooLarge", err)
	}
}

func TestRunCancelableTerminalRead_RestoresStateAndWipesOnCancel(t *testing.T) {
	t.Run("pre-cancelled context skips read and restores", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		var restored, closed, readCalled bool
		_, err := runCancelableTerminalRead(
			ctx,
			&bytes.Buffer{},
			func() {},
			func() { restored = true },
			func() { closed = true },
			func() (*secret.Bytes, error) {
				readCalled = true
				return nil, nil
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if readCalled || !restored || !closed {
			t.Fatalf("readCalled=%v restored=%v closed=%v", readCalled, restored, closed)
		}
	})

	t.Run("cancel unblocks read, wipes partial secret, and restores terminal", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		unblock := make(chan struct{})
		raw := []byte("partial-secret")
		var restored, closed bool

		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()

		_, err := runCancelableTerminalRead(
			ctx,
			&bytes.Buffer{},
			sync.OnceFunc(func() { close(unblock) }), // cancellation may reach it from two goroutines at once
			func() { restored = true },
			func() { closed = true },
			func() (*secret.Bytes, error) {
				<-unblock
				return secret.TakeBytes(raw), nil
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if !restored || !closed {
			t.Fatalf("expected restored=%v closed=%v both true", restored, closed)
		}
		for i, b := range raw {
			if b != 0 {
				t.Fatalf("partial secret byte %d not wiped on cancel: %d", i, b)
			}
		}
	})

	t.Run("stuck reader ignoring cancel still restores echo promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		release := make(chan struct{})
		defer close(release)
		var restored bool

		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()

		_, err := runCancelableTerminalRead(
			ctx,
			&bytes.Buffer{},
			func() {},
			func() { restored = true },
			func() {},
			func() (*secret.Bytes, error) {
				<-release
				return nil, nil
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if !restored {
			t.Fatal("expected terminal state restored even when blocked reader ignores cancel")
		}
	})
}
