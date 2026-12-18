package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

func defaultSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func validateClearAfterFlag(clearAfterSet, clip bool, d time.Duration) error {
	if !clearAfterSet {
		return nil
	}
	if !clip {
		return errors.New("flag --clear-after requires --clip")
	}
	if d <= 0 {
		return errors.New("flag --clear-after must be a positive duration")
	}
	return nil
}

type clipboardCopyOptions struct {
	Value         []byte
	Sensitive     bool
	ErrSubject    string
	StatusMessage string
	ClearAfter    time.Duration
	AfterWrite    func()
}

// copyToClipboard writes opts.Value to the OS clipboard, immediately wipes opts.Value, runs opts.AfterWrite
// (e.g., to zero Entry secrets and close the VaultSession before waiting), prints the status message, and
// guarantees clearFn runs whenever ClearAfter > 0 (even on stderr write failure, Ctrl+C, or SIGTERM).
func copyToClipboard(
	ctx context.Context,
	clip Clipboard,
	sleep func(context.Context, time.Duration) error,
	errOut io.Writer,
	opts clipboardCopyOptions,
) error {
	defer wipeBytes(opts.Value)

	if clip == nil {
		if opts.AfterWrite != nil {
			opts.AfterWrite()
		}
		return errors.New("clipboard is not available")
	}

	clearFn, err := clip.Write(opts.Value, opts.Sensitive)
	wipeBytes(opts.Value)
	if opts.AfterWrite != nil {
		opts.AfterWrite()
	}
	if err != nil {
		return fmt.Errorf("copy %s to clipboard: %w", opts.ErrSubject, err)
	}

	if _, err := fmt.Fprintln(errOut, opts.StatusMessage); err != nil {
		if opts.ClearAfter > 0 && clearFn != nil {
			if _, clearErr := clearFn(); clearErr != nil {
				return errors.Join(err, fmt.Errorf("clear clipboard: %w", clearErr))
			}
		}
		return err
	}

	if opts.ClearAfter > 0 {
		return waitAndClearClipboard(ctx, errOut, sleep, opts.ClearAfter, clearFn)
	}
	return nil
}

func waitAndClearClipboard(
	ctx context.Context,
	errOut io.Writer,
	sleep func(context.Context, time.Duration) error,
	d time.Duration,
	clearFn func() (bool, error),
) error {
	if _, err := fmt.Fprintf(errOut, "Clearing clipboard in %s (press Ctrl+C to clear now)...\n", d); err != nil {
		if clearFn != nil {
			if _, clearErr := clearFn(); clearErr != nil {
				return errors.Join(err, fmt.Errorf("clear clipboard: %w", clearErr))
			}
		}
		return err
	}

	sleepErr := sleep(ctx, d)
	if clearFn == nil {
		if sleepErr != nil && !errors.Is(sleepErr, context.Canceled) {
			return sleepErr
		}
		return nil
	}

	cleared, clearErr := clearFn()
	if sleepErr != nil && !errors.Is(sleepErr, context.Canceled) {
		if clearErr != nil {
			return errors.Join(sleepErr, fmt.Errorf("clear clipboard: %w", clearErr))
		}
		return sleepErr
	}
	if clearErr != nil {
		return fmt.Errorf("clear clipboard: %w", clearErr)
	}
	if cleared {
		_, err := fmt.Fprintln(errOut, "Cleared clipboard.")
		return err
	}
	_, err := fmt.Fprintln(errOut, "Clipboard changed; skipped clearing.")
	return err
}

func wipeBytes(b []byte) {
	if b != nil {
		clear(b[:cap(b)])
	}
}
