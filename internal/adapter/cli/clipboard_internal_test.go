package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestDefaultSleepAndWaitAndClearClipboard_Synctest(t *testing.T) {
	t.Run("clears after full duration expires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			var errOut bytes.Buffer
			cleared := false

			err := waitAndClearClipboard(t.Context(), &errOut, defaultSleep, 30*time.Second, func() (bool, error) {
				cleared = true
				return true, nil
			})
			if err != nil {
				t.Fatalf("waitAndClearClipboard: %v", err)
			}
			if !cleared {
				t.Fatal("expected clearFn to be invoked after timer expiry")
			}
			if elapsed := time.Since(start); elapsed != 30*time.Second {
				t.Fatalf("virtual elapsed = %v, want 30s", elapsed)
			}
			if !strings.Contains(errOut.String(), "Cleared clipboard.") {
				t.Fatalf("expected cleared message, got %q", errOut.String())
			}
		})
	})

	t.Run("canceling context clears immediately before duration elapses", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			var errOut bytes.Buffer
			cleared := false
			done := make(chan error, 1)

			go func() {
				done <- waitAndClearClipboard(ctx, &errOut, defaultSleep, 60*time.Second, func() (bool, error) {
					cleared = true
					return false, nil
				})
			}()

			time.Sleep(5 * time.Second)
			cancel()
			synctest.Wait()

			if err := <-done; err != nil {
				t.Fatalf("waitAndClearClipboard on cancel: %v", err)
			}
			if !cleared {
				t.Fatal("expected clearFn to run on Ctrl+C cancellation")
			}
			if !strings.Contains(errOut.String(), "Clipboard changed; skipped clearing.") {
				t.Fatalf("expected skipped-clearing message, got %q", errOut.String())
			}
		})
	})

	t.Run("propagates deadline exceeded and clearFn errors", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()

			var errOut bytes.Buffer
			err := waitAndClearClipboard(ctx, &errOut, defaultSleep, 30*time.Second, func() (bool, error) {
				t.Fatal("clearFn must not run on DeadlineExceeded")
				return false, nil
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected context.DeadlineExceeded, got %v", err)
			}
		})

		synctest.Test(t, func(t *testing.T) {
			var errOut bytes.Buffer
			wantErr := errors.New("clipboard locked")
			err := waitAndClearClipboard(t.Context(), &errOut, defaultSleep, time.Second, func() (bool, error) {
				return false, wantErr
			})
			if !errors.Is(err, wantErr) {
				t.Fatalf("expected wrapped clear error, got %v", err)
			}
		})
	})
}
