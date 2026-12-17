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

	t.Run("clears clipboard even on deadline exceeded and propagates errors", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()

			var errOut bytes.Buffer
			cleared := false
			err := waitAndClearClipboard(ctx, &errOut, defaultSleep, 30*time.Second, func() (bool, error) {
				cleared = true
				return true, nil
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected context.DeadlineExceeded, got %v", err)
			}
			if !cleared {
				t.Fatal("expected clearFn to still wipe clipboard on DeadlineExceeded")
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

	t.Run("copyToClipboard wipes value immediately and clears on stderr failure", func(t *testing.T) {
		raw := []byte("ephemeral-clipboard-secret")
		var cleared bool
		var afterWriteRan bool
		var sleepRan bool

		clip := funcClipboard(func(v []byte, sensitive bool) (func() (bool, error), error) {
			if !sensitive || string(v) != "ephemeral-clipboard-secret" {
				t.Fatalf("unexpected Write(%q, %v)", v, sensitive)
			}
			return func() (bool, error) {
				cleared = true
				return true, nil
			}, nil
		})

		// Verify value is wiped before Sleep starts and AfterWrite runs before Sleep.
		var errOut bytes.Buffer
		err := copyToClipboard(t.Context(), Dependencies{
			Clipboard: clip,
			Sleep: func(_ context.Context, _ time.Duration) error {
				sleepRan = true
				for i, b := range raw {
					if b != 0 {
						t.Fatalf("expected value byte %d wiped before Sleep, got %d", i, b)
					}
				}
				if !afterWriteRan {
					t.Fatal("expected AfterWrite to run before Sleep")
				}
				return nil
			},
		}, &errOut, clipboardCopyOptions{
			Value:         raw,
			Sensitive:     true,
			ErrSubject:    "password",
			StatusMessage: "Copied password to clipboard.",
			ClearAfter:    5 * time.Second,
			AfterWrite:    func() { afterWriteRan = true },
		})
		if err != nil {
			t.Fatalf("copyToClipboard: %v", err)
		}
		if !sleepRan || !cleared {
			t.Fatalf("expected sleepRan=%v cleared=%v both true", sleepRan, cleared)
		}

		// When writing status to stderr fails and ClearAfter > 0, clearFn still runs!
		cleared = false
		raw2 := []byte("secret-stderr-fail")
		wantWriteErr := errors.New("broken pipe")
		err = copyToClipboard(t.Context(), Dependencies{
			Clipboard: funcClipboard(func([]byte, bool) (func() (bool, error), error) {
				return func() (bool, error) {
					cleared = true
					return true, nil
				}, nil
			}),
		}, errWriter{err: wantWriteErr}, clipboardCopyOptions{
			Value:         raw2,
			Sensitive:     true,
			ErrSubject:    "password",
			StatusMessage: "Copied password to clipboard.",
			ClearAfter:    5 * time.Second,
		})
		if !errors.Is(err, wantWriteErr) {
			t.Fatalf("expected stderr write error, got %v", err)
		}
		if !cleared {
			t.Fatal("expected clearFn to run when status write to stderr fails")
		}
	})
}

type funcClipboard func(value []byte, sensitive bool) (func() (bool, error), error)

func (f funcClipboard) Write(value []byte, sensitive bool) (func() (bool, error), error) {
	return f(value, sensitive)
}

type errWriter struct {
	err error
}

func (w errWriter) Write([]byte) (int, error) {
	return 0, w.err
}
