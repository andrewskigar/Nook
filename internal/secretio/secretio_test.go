package secretio_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/secretio"
)

func readText(r io.Reader) (*secret.Bytes, error) {
	return secretio.ReadAll(r, secret.TextLimit, "text")
}

func TestReadLine_NoReadAheadAndEnforcesSizeCap(t *testing.T) {
	// Reading line 1 must leave line 2 untouched on the underlying io.Reader (no bufio read-ahead).
	r := strings.NewReader("master-pw\r\nsecond-line-for-child\n")
	line1, err := secretio.ReadLine(r)
	if err != nil {
		t.Fatalf("ReadLine 1: %v", err)
	}
	if line1.UnsafeString() != "master-pw" {
		t.Fatalf("line1 = %q, want %q", line1.UnsafeString(), "master-pw")
	}
	line1.Zero()

	rem, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read remaining: %v", err)
	}
	if string(rem) != "second-line-for-child\n" {
		t.Fatalf("remaining = %q, want %q", string(rem), "second-line-for-child\n")
	}

	// Exact limit + CRLF succeeds.
	exact := strings.Repeat("a", int(secret.LineLimit)) + "\r\n"
	gotExact, err := secretio.ReadLine(strings.NewReader(exact))
	if err != nil {
		t.Fatalf("exact int(secret.LineLimit) failed: %v", err)
	}
	if gotExact.Len() != int(secret.LineLimit) {
		t.Fatalf("gotExact.Len() = %d, want %d", gotExact.Len(), int(secret.LineLimit))
	}
	gotExact.Zero()

	// Exceeding int(secret.LineLimit) fails cleanly with secret.ErrTooLarge.
	over := strings.Repeat("b", int(secret.LineLimit)+1) + "\n"
	if _, err := secretio.ReadLine(strings.NewReader(over)); !errors.Is(err, secret.ErrTooLarge) {
		t.Fatalf("oversized line err = %v, want secret.ErrTooLarge", err)
	}
}

func TestReadAllAndReadFile_EnforceSizeCapAndRejectDir(t *testing.T) {
	// Exact multi-line cap + LF succeeds.
	exact := strings.Repeat("x", int(secret.TextLimit)) + "\n"
	got, err := readText(strings.NewReader(exact))
	if err != nil {
		t.Fatalf("exact int(secret.TextLimit) failed: %v", err)
	}
	if got.Len() != int(secret.TextLimit) {
		t.Fatalf("got.Len() = %d, want %d", got.Len(), int(secret.TextLimit))
	}
	got.Zero()

	// Exceeding multi-line cap fails with secret.ErrTooLarge.
	over := strings.Repeat("y", int(secret.TextLimit)+1)
	if _, err := readText(strings.NewReader(over)); !errors.Is(err, secret.ErrTooLarge) {
		t.Fatalf("oversized multi-line err = %v, want secret.ErrTooLarge", err)
	}

	dir := t.TempDir()
	if _, err := secretio.ReadFile(dir); err == nil {
		t.Fatal("expected error reading directory as secret file")
	}

	bigPath := filepath.Join(dir, "huge.bin")
	if err := os.WriteFile(bigPath, make([]byte, int(secret.TextLimit)+3), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := secretio.ReadFile(bigPath); !errors.Is(err, secret.ErrTooLarge) {
		t.Fatalf("oversized secret file err = %v, want secret.ErrTooLarge", err)
	}
}

func TestReadAllAndReadFile_StripOneTrailingLineBreak(t *testing.T) {
	// ReadAll strips trailing CRLF cleanly.
	eofSec, err := readText(strings.NewReader("line1\r\nline2\r\n"))
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if got := eofSec.UnsafeString(); got != "line1\r\nline2" {
		t.Fatalf("ReadAll = %q, want %q", got, "line1\r\nline2")
	}
	eofSec.Zero()

	// ReadFile rejects missing file and reads real file cleanly.
	dir := t.TempDir()
	if _, err := secretio.ReadFile(filepath.Join(dir, "absent.key")); err == nil {
		t.Fatal("expected error reading missing secret file")
	}
	fPath := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(fPath, []byte("secret-file-body\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileSec, err := secretio.ReadFile(fPath)
	if err != nil || fileSec.UnsafeString() != "secret-file-body" {
		t.Fatalf("ReadFile = %q, %v", fileSec.UnsafeString(), err)
	}
	fileSec.Zero()
}
