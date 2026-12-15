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

func waitAndClearClipboard(
	ctx context.Context,
	errOut io.Writer,
	sleep func(context.Context, time.Duration) error,
	d time.Duration,
	clearFn func() (bool, error),
) error {
	if _, err := fmt.Fprintf(errOut, "Clearing clipboard in %s (press Ctrl+C to clear now)...\n", d); err != nil {
		return err
	}
	if err := sleep(ctx, d); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	if clearFn == nil {
		return nil
	}
	cleared, clearErr := clearFn()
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
