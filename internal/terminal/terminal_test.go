package terminal

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestRunCancelableRead_RestoresStateAndWipesOnCancel(t *testing.T) {
	t.Run("pre-cancelled context skips read and restores", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		var restored, closed, readCalled bool
		_, err := runCancelableRead(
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

		_, err := runCancelableRead(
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

		_, err := runCancelableRead(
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
