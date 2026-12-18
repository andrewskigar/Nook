// Package secretio reads Secrets from streams and files into memory that can be wiped. It never reads past what it
// returns, stops at a size limit, and wipes every buffer it abandons.
package secretio

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// ErrNoTerminal reports that a Secret cannot be asked for, because the process has no interactive terminal.
var ErrNoTerminal = errors.New("standard input is not an interactive terminal")

// ReadLine reads a single line directly from r without buffering ahead past '\n',
// stripping one trailing \r?\n into a zeroing secret.Bytes capped at secret.LineLimit.
func ReadLine(r io.Reader) (*secret.Bytes, error) {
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
			buf = appendByte(buf, one[0])
			if one[0] == '\n' {
				break
			}
			if len(buf) > int(secret.LineLimit)+2 {
				wipe(buf)
				return nil, fmt.Errorf("read secret from stdin: %w", secret.LineLimit.Exceeded())
			}
		} else if err == nil {
			emptyReads++
			if emptyReads > 100 {
				wipe(buf)
				return nil, fmt.Errorf("read secret from stdin: %w", io.ErrNoProgress)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			wipe(buf)
			return nil, fmt.Errorf("read secret from stdin: %w", err)
		}
	}

	trimmedLen := trimmedTrailingNewlineLen(buf)
	if trimmedLen > int(secret.LineLimit) {
		wipe(buf)
		return nil, fmt.Errorf("read secret from stdin: %w", secret.LineLimit.Exceeded())
	}
	return takeTrimmedTrailingNewline(buf), nil
}

// ReadFile reads the whole file at path, capped at secret.TextLimit, without one trailing line break.
func ReadFile(path string) (*secret.Bytes, error) {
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
	return ReadAll(f, secret.TextLimit, "secret file")
}

// ReadAll reads r to its end, capped at limit, without one trailing line break. what names the input in errors.
func ReadAll(r io.Reader, limit secret.SizeLimit, what string) (*secret.Bytes, error) {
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
				wipe(buf)
				return nil, fmt.Errorf("read %s: %w", what, limit.Exceeded())
			}
			buf = appendChunk(buf, chunk[:n])
		} else if err == nil {
			emptyReads++
			if emptyReads > 100 {
				wipe(buf)
				return nil, fmt.Errorf("read %s: %w", what, io.ErrNoProgress)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			wipe(buf)
			return nil, fmt.Errorf("read %s: %w", what, err)
		}
	}

	if trimmedTrailingNewlineLen(buf) > int(limit) {
		wipe(buf)
		return nil, fmt.Errorf("read %s: %w", what, limit.Exceeded())
	}
	return takeTrimmedTrailingNewline(buf), nil
}

func appendByte(buf []byte, b byte) []byte {
	if len(buf) == cap(buf) {
		nextCap := max(128, cap(buf)*2)
		next := make([]byte, len(buf), nextCap)
		copy(next, buf)
		wipe(buf)
		buf = next
	}
	return append(buf, b)
}

func appendChunk(buf, chunk []byte) []byte {
	need := len(buf) + len(chunk)
	if need > cap(buf) {
		nextCap := max(need, cap(buf)*2, 256)
		next := make([]byte, len(buf), nextCap)
		copy(next, buf)
		wipe(buf)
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

func wipe(b []byte) { clear(b[:cap(b)]) }
