package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

const maxConfirmLineBytes = 4 * 1024

// SecretPrompter reads sensitive input interactively with terminal echo disabled. It reports secretio.ErrNoTerminal when
// there is nobody to ask.
type SecretPrompter interface {
	PromptSecret(ctx context.Context, prompt string) (*secret.Bytes, error)
}

// MultiLineSecretPrompter reads multi-line sensitive input interactively until EOF.
type MultiLineSecretPrompter interface {
	PromptMultiLineSecret(ctx context.Context, prompt string) (*secret.Bytes, error)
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
