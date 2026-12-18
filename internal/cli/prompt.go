package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

const (
	maxConfirmLineBytes = 4 * 1024

	promptCancelGracePeriod = 50 * time.Millisecond
)

// SecretPrompter reads sensitive input interactively with terminal echo disabled.
type SecretPrompter interface {
	PromptSecret(ctx context.Context, prompt string) (*secret.Bytes, error)
}

// MultiLineSecretPrompter reads multi-line sensitive input interactively until EOF.
type MultiLineSecretPrompter interface {
	PromptMultiLineSecret(ctx context.Context, prompt string) (*secret.Bytes, error)
}

// TerminalPrompter reads echo-disabled secrets from an interactive OS terminal file descriptor.
type TerminalPrompter struct {
	in     *os.File
	errOut io.Writer
}

// NewTerminalPrompter constructs a TerminalPrompter writing prompts to errOut.
func NewTerminalPrompter(in *os.File, errOut io.Writer) *TerminalPrompter {
	return &TerminalPrompter{in: in, errOut: errOut}
}

// PromptSecret prints prompt to stderr and reads hidden input without terminal echo,
// interrupting the read and restoring terminal state if ctx is cancelled.
func (p *TerminalPrompter) PromptSecret(ctx context.Context, prompt string) (*secret.Bytes, error) {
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
	return runCancelableTerminalRead(ctx, p.errOut, cancelRead, restoreTerm, closeTTY, func() (*secret.Bytes, error) {
		raw, err := term.ReadPassword(int(tty.Fd()))
		if err != nil {
			wipeBytes(raw)
			return nil, fmt.Errorf("read hidden terminal input: %w", err)
		}
		if len(raw) > int(secret.LineLimit) {
			wipeBytes(raw)
			return nil, fmt.Errorf("read hidden terminal input: %w", secret.LineLimit.Exceeded())
		}
		return secret.TakeBytes(raw), nil
	})
}

// PromptMultiLineSecret prints prompt to stderr and reads multi-line input from the interactive terminal
// with echo disabled until EOF (capped at 1 MiB) so pasted Secure Notes and SSH private keys stay out
// of terminal scrollback, restoring terminal echo cleanly even if ctx is cancelled.
func (p *TerminalPrompter) PromptMultiLineSecret(ctx context.Context, prompt string) (*secret.Bytes, error) {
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

	return runCancelableTerminalRead(ctx, p.errOut, cancelRead, restore, closeTTY, func() (*secret.Bytes, error) {
		return readBoundedSecret(tty, secret.TextLimit, "multi-line terminal input")
	})
}

type termReadResult struct {
	val *secret.Bytes
	err error
}

func runCancelableTerminalRead(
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

	ch := make(chan termReadResult, 1)
	go func() {
		val, err := readFn()
		ch <- termReadResult{val: val, err: err}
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
		t := time.NewTimer(promptCancelGracePeriod)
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

func promptMultiLineSecret(ctx context.Context, p SecretPrompter, prompt string) (*secret.Bytes, error) {
	if p == nil {
		return nil, errors.New("interactive secret prompter is not configured; use --from-file or --secret-stdin")
	}
	if mlp, ok := p.(MultiLineSecretPrompter); ok {
		return mlp.PromptMultiLineSecret(ctx, prompt)
	}
	return p.PromptSecret(ctx, prompt)
}

func (p *TerminalPrompter) resolveTerminalFile() (*os.File, func(), error) {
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

	return nil, nil, errors.New("standard input is not an interactive terminal; use --password-stdin or --master-password-stdin")
}

// readSecretLine reads a single line directly from r without buffering ahead past '\n',
// stripping one trailing \r?\n into a zeroing secret.Bytes capped at secret.LineLimit.
func readSecretLine(r io.Reader) (*secret.Bytes, error) {
	if r == nil {
		return nil, errors.New("standard input is not available")
	}

	var (
		buf        []byte
		one        [1]byte
		emptyReads int
	)
	defer clear(one[:])

	for {
		n, err := r.Read(one[:])
		if n > 0 {
			emptyReads = 0
			buf = appendSecretByte(buf, one[0])
			if one[0] == '\n' {
				break
			}
			if len(buf) > int(secret.LineLimit)+2 {
				wipeBytes(buf)
				return nil, fmt.Errorf("read secret from stdin: %w", secret.LineLimit.Exceeded())
			}
		} else if err == nil {
			emptyReads++
			if emptyReads > 100 {
				wipeBytes(buf)
				return nil, fmt.Errorf("read secret from stdin: %w", io.ErrNoProgress)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			wipeBytes(buf)
			return nil, fmt.Errorf("read secret from stdin: %w", err)
		}
	}

	trimmedLen := trimmedTrailingNewlineLen(buf)
	if trimmedLen > int(secret.LineLimit) {
		wipeBytes(buf)
		return nil, fmt.Errorf("read secret from stdin: %w", secret.LineLimit.Exceeded())
	}
	return takeTrimmedTrailingNewline(buf), nil
}

func readSecretUntilEOF(r io.Reader) (*secret.Bytes, error) {
	return readBoundedSecret(r, secret.TextLimit, "multi-line secret from stdin")
}

func readSecretFile(path string) (*secret.Bytes, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("read secret file: %q is a directory", path)
	}
	if info.Mode().IsRegular() && info.Size() > int64(secret.TextLimit)+2 {
		return nil, fmt.Errorf("read secret file: %w", secret.TextLimit.Exceeded())
	}
	return readBoundedSecret(f, secret.TextLimit, "secret file")
}

func readBoundedSecret(r io.Reader, limit secret.SizeLimit, what string) (*secret.Bytes, error) {
	if r == nil {
		return nil, errors.New("standard input is not available")
	}

	var (
		buf        []byte
		chunk      [4096]byte
		emptyReads int
	)
	defer clear(chunk[:])

	for {
		n, err := r.Read(chunk[:])
		if n > 0 {
			emptyReads = 0
			if len(buf)+n > int(limit)+2 {
				wipeBytes(buf)
				return nil, fmt.Errorf("read %s: %w", what, limit.Exceeded())
			}
			buf = appendSecretChunk(buf, chunk[:n])
		} else if err == nil {
			emptyReads++
			if emptyReads > 100 {
				wipeBytes(buf)
				return nil, fmt.Errorf("read %s: %w", what, io.ErrNoProgress)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			wipeBytes(buf)
			return nil, fmt.Errorf("read %s: %w", what, err)
		}
	}

	if trimmedTrailingNewlineLen(buf) > int(limit) {
		wipeBytes(buf)
		return nil, fmt.Errorf("read %s: %w", what, limit.Exceeded())
	}
	return takeTrimmedTrailingNewline(buf), nil
}

// promptYesNo prints prompt to errOut and reads a bounded confirmation line directly from r without read-ahead.
// It returns as soon as ctx is cancelled. A read from r cannot be interrupted, so that read is then left to end on its own.
func promptYesNo(ctx context.Context, errOut io.Writer, r io.Reader, prompt string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if errOut != nil {
		if _, err := fmt.Fprint(errOut, prompt); err != nil {
			return false, err
		}
	}
	if r == nil {
		return false, errors.New("standard input is not available")
	}

	type answer struct {
		yes bool
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		yes, err := readYesNo(r)
		ch <- answer{yes: yes, err: err}
	}()

	select {
	case a := <-ch:
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return a.yes, a.err
	case <-ctx.Done():
		if errOut != nil {
			_, _ = fmt.Fprintln(errOut)
		}
		return false, ctx.Err()
	}
}

func readYesNo(r io.Reader) (bool, error) {
	var (
		buf        []byte
		one        [1]byte
		emptyReads int
	)
	for {
		n, err := r.Read(one[:])
		if n > 0 {
			emptyReads = 0
			buf = append(buf, one[0])
			if one[0] == '\n' {
				break
			}
			if len(buf) > maxConfirmLineBytes {
				return false, fmt.Errorf("read confirmation: %w", secret.SizeLimit(maxConfirmLineBytes).Exceeded())
			}
		} else if err == nil {
			emptyReads++
			if emptyReads > 100 {
				return false, fmt.Errorf("read confirmation: %w", io.ErrNoProgress)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return false, err
		}
	}
	ans := strings.ToLower(strings.TrimSpace(string(buf)))
	return ans == "y" || ans == "yes", nil
}

func appendSecretByte(buf []byte, b byte) []byte {
	if len(buf) == cap(buf) {
		nextCap := max(128, cap(buf)*2)
		next := make([]byte, len(buf), nextCap)
		copy(next, buf)
		wipeBytes(buf)
		buf = next
	}
	return append(buf, b)
}

func appendSecretChunk(buf, chunk []byte) []byte {
	need := len(buf) + len(chunk)
	if need > cap(buf) {
		nextCap := max(need, cap(buf)*2, 256)
		next := make([]byte, len(buf), nextCap)
		copy(next, buf)
		wipeBytes(buf)
		buf = next
	}
	return append(buf, chunk...)
}

func trimmedTrailingNewlineLen(raw []byte) int {
	n := len(raw)
	if n > 0 && raw[n-1] == '\n' {
		n--
	}
	if n > 0 && raw[n-1] == '\r' {
		n--
	}
	return n
}

func takeTrimmedTrailingNewline(raw []byte) *secret.Bytes {
	trimmedLen := trimmedTrailingNewlineLen(raw)
	if raw != nil {
		clear(raw[trimmedLen:cap(raw)])
	}
	return secret.TakeBytes(raw[:trimmedLen])
}
