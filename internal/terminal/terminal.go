// Package terminal asks for Secrets on the user's terminal with echo turned off.
package terminal

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/secretio"
)

// cancelGracePeriod is how long a cancelled read may take to stop before the terminal is restored without it.
const cancelGracePeriod = 50 * time.Millisecond

// Prompter reads echo-disabled secrets from an interactive OS terminal file descriptor.
type Prompter struct {
	in     *os.File
	errOut io.Writer
}

// NewPrompter constructs a Prompter writing prompts to errOut.
func NewPrompter(in *os.File, errOut io.Writer) *Prompter {
	return &Prompter{in: in, errOut: errOut}
}

// PromptSecret prints prompt to stderr and reads hidden input without terminal echo,
// interrupting the read and restoring terminal state if ctx is cancelled.
func (p *Prompter) PromptSecret(ctx context.Context, prompt string) (*secret.Bytes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tty, closeTTY, err := p.resolveTerminalFile()
	if err != nil {
		return nil, err
	}

	if p.errOut != nil && prompt != "" {
		if _, err := fmt.Fprint(p.errOut, prompt); err != nil {
			closeTTY()
			return nil, err
		}
	}

	cancelRead, restoreTerm := prepareTerminalInterrupt(tty)
	return runCancelableRead(ctx, p.errOut, cancelRead, restoreTerm, closeTTY, func() (*secret.Bytes, error) {
		raw, err := term.ReadPassword(int(tty.Fd()))
		if err != nil {
			clear(raw[:cap(raw)])
			return nil, fmt.Errorf("read hidden terminal input: %w", err)
		}
		if len(raw) > int(secret.LineLimit) {
			clear(raw[:cap(raw)])
			return nil, fmt.Errorf("read hidden terminal input: %w", secret.LineLimit.Exceeded())
		}
		return secret.TakeBytes(raw), nil
	})
}

// PromptMultiLineSecret prints prompt to stderr and reads multi-line input from the interactive terminal
// with echo disabled until EOF (capped at 1 MiB) so pasted Secure Notes and SSH private keys stay out
// of terminal scrollback, restoring terminal echo cleanly even if ctx is cancelled.
func (p *Prompter) PromptMultiLineSecret(ctx context.Context, prompt string) (*secret.Bytes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tty, closeTTY, err := p.resolveTerminalFile()
	if err != nil {
		return nil, err
	}

	if p.errOut != nil && prompt != "" {
		if _, err := fmt.Fprint(p.errOut, prompt); err != nil {
			closeTTY()
			return nil, err
		}
	}

	cancelRead, restoreTerm := prepareTerminalInterrupt(tty)
	restoreEcho, err := disableTerminalEcho(tty.Fd())
	if err != nil {
		closeTTY()
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}
	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() {
			restoreEcho()
			restoreTerm()
		})
	}

	return runCancelableRead(ctx, p.errOut, cancelRead, restore, closeTTY, func() (*secret.Bytes, error) {
		return secretio.ReadAll(tty, secret.TextLimit, "multi-line terminal input")
	})
}

type readResult struct {
	val *secret.Bytes
	err error
}

func runCancelableRead(
	ctx context.Context,
	errOut io.Writer,
	cancelRead func(),
	restore func(),
	closeTTY func(),
	readFn func() (*secret.Bytes, error),
) (*secret.Bytes, error) {
	if err := ctx.Err(); err != nil {
		restore()
		closeTTY()
		return nil, err
	}

	stopCancel := context.AfterFunc(ctx, cancelRead)
	defer stopCancel()

	ch := make(chan readResult, 1)
	go func() {
		val, err := readFn()
		ch <- readResult{val: val, err: err}
	}()

	select {
	case res := <-ch:
		restore()
		closeTTY()
		if errOut != nil {
			_, _ = fmt.Fprintln(errOut)
		}
		if err := ctx.Err(); err != nil {
			res.val.Zero()
			return nil, err
		}
		if res.err != nil {
			res.val.Zero()
			return nil, res.err
		}
		return res.val, nil

	case <-ctx.Done():
		cancelRead()
		t := time.NewTimer(cancelGracePeriod)
		select {
		case res := <-ch:
			t.Stop()
			res.val.Zero()
			restore()
			closeTTY()
		case <-t.C:
			// Restore terminal echo immediately even if the OS tty read does not honor deadlines.
			restore()
		}
		if errOut != nil {
			_, _ = fmt.Fprintln(errOut)
		}
		return nil, ctx.Err()
	}
}

// resolveTerminalFile returns standard input when it is a terminal, and otherwise the terminal the process belongs to, so
// that a prompt still works while data is piped in.
func (p *Prompter) resolveTerminalFile() (*os.File, func(), error) {
	if p != nil && p.in != nil && term.IsTerminal(int(p.in.Fd())) {
		return p.in, func() {}, nil
	}

	ttyPath := "/dev/tty"
	if runtime.GOOS == "windows" {
		ttyPath = "CONIN$"
	}
	f, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err == nil {
		if term.IsTerminal(int(f.Fd())) {
			return f, func() { _ = f.Close() }, nil
		}
		_ = f.Close()
	}

	return nil, nil, secretio.ErrNoTerminal
}
