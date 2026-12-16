package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"golang.org/x/term"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// SecretPrompter reads sensitive input interactively with terminal echo disabled.
type SecretPrompter interface {
	PromptSecret(prompt string) (*secret.Bytes, error)
}

// MultiLineSecretPrompter reads multi-line sensitive input interactively until EOF.
type MultiLineSecretPrompter interface {
	PromptMultiLineSecret(prompt string) (*secret.Bytes, error)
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

// PromptSecret prints prompt to stderr and reads hidden input without terminal echo.
func (p *TerminalPrompter) PromptSecret(prompt string) (*secret.Bytes, error) {
	tty, closeTTY, err := p.resolveTerminalFile()
	if err != nil {
		return nil, err
	}
	defer closeTTY()

	if p.errOut != nil && prompt != "" {
		if _, err := fmt.Fprint(p.errOut, prompt); err != nil {
			return nil, err
		}
	}
	raw, err := term.ReadPassword(int(tty.Fd()))
	if p.errOut != nil {
		_, _ = fmt.Fprintln(p.errOut)
	}
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("read hidden terminal input: %w", err)
	}
	return secret.TakeBytes(raw), nil
}

// PromptMultiLineSecret prints prompt to stderr and reads multi-line input from the interactive terminal
// with echo disabled until EOF so pasted Secure Notes and SSH private keys stay out of terminal scrollback.
func (p *TerminalPrompter) PromptMultiLineSecret(prompt string) (*secret.Bytes, error) {
	tty, closeTTY, err := p.resolveTerminalFile()
	if err != nil {
		return nil, err
	}
	defer closeTTY()

	if p.errOut != nil && prompt != "" {
		if _, err := fmt.Fprint(p.errOut, prompt); err != nil {
			return nil, err
		}
	}
	restoreEcho, err := disableTerminalEcho(tty.Fd())
	if err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}
	defer restoreEcho()

	raw, err := io.ReadAll(tty)
	if p.errOut != nil {
		_, _ = fmt.Fprintln(p.errOut)
	}
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("read multi-line terminal input: %w", err)
	}
	return takeTrimmedTrailingNewline(raw), nil
}

func promptMultiLineSecret(p SecretPrompter, prompt string) (*secret.Bytes, error) {
	if p == nil {
		return nil, errors.New("interactive secret prompter is not configured; use --from-file or --secret-stdin")
	}
	if mlp, ok := p.(MultiLineSecretPrompter); ok {
		return mlp.PromptMultiLineSecret(prompt)
	}
	return p.PromptSecret(prompt)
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

	return nil, nil, errors.New("standard input is not an interactive terminal; use --password-stdin")
}

// readSecretLine reads a single line from r (stripping only trailing \r?\n) into a zeroing secret.Bytes.
func readSecretLine(r io.Reader) (*secret.Bytes, error) {
	if r == nil {
		return nil, errors.New("standard input is not available")
	}
	if br, ok := r.(*bufio.Reader); ok {
		return readSecretLineBuffered(br)
	}
	return readSecretLineBuffered(bufio.NewReader(r))
}

func readSecretLineBuffered(br *bufio.Reader) (*secret.Bytes, error) {
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		clear(line)
		return nil, fmt.Errorf("read secret from stdin: %w", err)
	}

	trimmedLen := len(line)
	if trimmedLen > 0 && line[trimmedLen-1] == '\n' {
		trimmedLen--
	}
	if trimmedLen > 0 && line[trimmedLen-1] == '\r' {
		trimmedLen--
	}

	// Wipe any trailing newline bytes in the slice capacity before shrinking.
	clear(line[trimmedLen:])
	return secret.TakeBytes(line[:trimmedLen]), nil
}

func readSecretUntilEOFBuffered(br *bufio.Reader) (*secret.Bytes, error) {
	if br == nil {
		return nil, errors.New("standard input is not available")
	}
	raw, err := io.ReadAll(br)
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("read multi-line secret from stdin: %w", err)
	}
	return takeTrimmedTrailingNewline(raw), nil
}

func readSecretFile(path string) (*secret.Bytes, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	return takeTrimmedTrailingNewline(raw), nil
}

func takeTrimmedTrailingNewline(raw []byte) *secret.Bytes {
	trimmedLen := len(raw)
	if trimmedLen > 0 && raw[trimmedLen-1] == '\n' {
		trimmedLen--
	}
	if trimmedLen > 0 && raw[trimmedLen-1] == '\r' {
		trimmedLen--
	}
	clear(raw[trimmedLen:])
	return secret.TakeBytes(raw[:trimmedLen])
}
