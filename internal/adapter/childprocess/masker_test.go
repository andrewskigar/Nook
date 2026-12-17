package childprocess

import (
	"bytes"
	"testing"
)

func TestSecretMasker_ChunkBoundariesOverlappingAndMultiline(t *testing.T) {
	// 1. Byte-by-byte streaming catches a secret split across every Write call.
	var dst bytes.Buffer
	m := newSecretMasker(&dst, [][]byte{[]byte("super-secret-token")})
	input := "prefix super-secret-token suffix"
	for i := range len(input) {
		if _, err := m.Write([]byte{input[i]}); err != nil {
			t.Fatalf("Write byte %d: %v", i, err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := dst.String(); got != "prefix [REDACTED] suffix" {
		t.Fatalf("byte-by-byte masking got %q, want %q", got, "prefix [REDACTED] suffix")
	}

	// 2. Overlapping prefix/longer secret prefers longest match so no tail leaks.
	dst.Reset()
	m = newSecretMasker(&dst, [][]byte{[]byte("alpha"), []byte("alpha-beta")})
	_, _ = m.Write([]byte("val=alpha-beta and alpha!"))
	_ = m.Close()
	if got := dst.String(); got != "val=[REDACTED] and [REDACTED]!" {
		t.Fatalf("longest-first masking got %q", got)
	}

	// 2b. Prefix secret split across Write calls must wait for the longer secret instead of leaking its tail.
	dst.Reset()
	m = newSecretMasker(&dst, [][]byte{[]byte("alpha"), []byte("alpha-beta")})
	_, _ = m.Write([]byte("prefix alpha"))
	_, _ = m.Write([]byte("-beta suffix"))
	_ = m.Close()
	if got := dst.String(); got != "prefix [REDACTED] suffix" {
		t.Fatalf("split prefix-overlap masking got %q, want %q", got, "prefix [REDACTED] suffix")
	}

	// 2c. Shorter prefix secret still redacts cleanly when the next chunk does NOT complete the longer secret.
	dst.Reset()
	m = newSecretMasker(&dst, [][]byte{[]byte("alpha"), []byte("alpha-beta")})
	_, _ = m.Write([]byte("prefix alpha"))
	_, _ = m.Write([]byte(" plain"))
	_ = m.Close()
	if got := dst.String(); got != "prefix [REDACTED] plain" {
		t.Fatalf("split shorter secret masking got %q, want %q", got, "prefix [REDACTED] plain")
	}

	// 3. Multi-line LF secret redacts both LF and CRLF output forms.
	dst.Reset()
	m = newSecretMasker(&dst, [][]byte{[]byte("line1\nline2\nline3")})
	_, _ = m.Write([]byte("before line1\r\nline2\r\nline3 after"))
	_ = m.Close()
	if got := dst.String(); got != "before [REDACTED] after" {
		t.Fatalf("CRLF multiline masking got %q", got)
	}

	// 4. Non-matching partial prefix flushes cleanly on Close without losing bytes.
	dst.Reset()
	m = newSecretMasker(&dst, [][]byte{[]byte("secret999")})
	_, _ = m.Write([]byte("almost secret99"))
	_ = m.Close()
	if got := dst.String(); got != "almost secret99" {
		t.Fatalf("partial prefix flush got %q, want %q", got, "almost secret99")
	}

	// 5. Non-matching output streams immediately even when a large secret (e.g. 3 KiB private key) is registered.
	dst.Reset()
	largeSecret := bytes.Repeat([]byte("K"), 3072)
	m = newSecretMasker(&dst, [][]byte{largeSecret})
	if _, err := m.Write([]byte("step 1 done\n")); err != nil {
		t.Fatalf("Write log line: %v", err)
	}
	if got := dst.String(); got != "step 1 done\n" {
		t.Fatalf("expected non-matching output flushed immediately before Close, got %q", got)
	}
	_ = m.Close()
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestSecretMasker_EmptyPatternsEmptyWriteAndWriterError(t *testing.T) {
	// Empty pattern list passes output through unchanged.
	var dst bytes.Buffer
	m := newSecretMasker(&dst, nil)
	if n, err := m.Write(nil); err != nil || n != 0 {
		t.Fatalf("empty write = %d, %v", n, err)
	}
	if _, err := m.Write([]byte("plain text\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if dst.String() != "plain text\n" {
		t.Fatalf("got %q, want %q", dst.String(), "plain text\n")
	}

	// Underlying writer errors propagate from Write and Close.
	wantErr := bytes.ErrTooLarge
	mErr := newSecretMasker(failingWriter{err: wantErr}, [][]byte{[]byte("secret-xyz")})
	if _, err := mErr.Write([]byte("prefix secret-xyz suffix")); err == nil {
		t.Fatal("expected writer error from Write")
	}
	mErrClose := newSecretMasker(failingWriter{err: wantErr}, [][]byte{[]byte("secret-xyz")})
	_, _ = mErrClose.Write([]byte("sec"))
	if err := mErrClose.Close(); err == nil {
		t.Fatal("expected writer error from Close when flushing buffered prefix")
	}
}

func TestSecretMasker_OverlappingTailsNoGlobalStallAndNoDuplicateOnPartialWriteError(t *testing.T) {
	// 1. Overlapping distinct secrets ("foo123" + "123secret_token") must collapse into one redaction
	// without leaking "secret_token", both in single-shot and byte-by-byte streaming.
	for _, byteByByte := range []bool{false, true} {
		var dst bytes.Buffer
		m := newSecretMasker(&dst, [][]byte{[]byte("foo123"), []byte("123secret_token")})
		input := "pre foo123secret_token post"
		if byteByByte {
			for i := range len(input) {
				if _, err := m.Write([]byte{input[i]}); err != nil {
					t.Fatalf("byte %d: %v", i, err)
				}
			}
		} else {
			if _, err := m.Write([]byte(input)); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
		if err := m.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := dst.String(); got != "pre [REDACTED] post" {
			t.Fatalf("byteByByte=%v: got %q, want %q", byteByByte, got, "pre [REDACTED] post")
		}
	}

	// 2. Three-way overlapping chain split across chunks collapses into one redaction.
	var dst bytes.Buffer
	m := newSecretMasker(&dst, [][]byte{[]byte("abcd"), []byte("cdef"), []byte("efgh")})
	_, _ = m.Write([]byte("Xabcd"))
	_, _ = m.Write([]byte("ef"))
	_, _ = m.Write([]byte("ghY"))
	_ = m.Close()
	if got := dst.String(); got != "X[REDACTED]Y" {
		t.Fatalf("3-way chain got %q, want %q", got, "X[REDACTED]Y")
	}

	// 3. Adjacent non-overlapping secrets stay two redactions.
	dst.Reset()
	m = newSecretMasker(&dst, [][]byte{[]byte("aaa"), []byte("bbb")})
	_, _ = m.Write([]byte("aaabbb"))
	_ = m.Close()
	if got := dst.String(); got != "[REDACTED][REDACTED]" {
		t.Fatalf("adjacent secrets got %q, want %q", got, "[REDACTED][REDACTED]")
	}

	// 4. Short match flushes immediately even when an unrelated 3 KiB secret is registered (no global maxPatLen stall).
	dst.Reset()
	largeSecret := bytes.Repeat([]byte("K"), 3072)
	m = newSecretMasker(&dst, [][]byte{[]byte("foo"), largeSecret})
	if _, err := m.Write([]byte("pre foo post\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := dst.String(); got != "pre [REDACTED] post\n" {
		t.Fatalf("expected immediate flush before Close despite 3 KiB secret, got %q", got)
	}
	_ = m.Close()

	// 5. Partial writer failure (2nd Write fails) must never duplicate the already-emitted prefix on Close.
	fw := &failNthWriter{failOn: 2, err: bytes.ErrTooLarge}
	m = newSecretMasker(fw, [][]byte{[]byte("secret")})
	if _, err := m.Write([]byte("pre secret post")); err == nil {
		t.Fatal("expected error on 2nd dst.Write")
	}
	_ = m.Close()
	if got := fw.buf.String(); got != "pre [REDACTED] post" {
		t.Fatalf("after retry on Close, got %q, want %q (no duplicate 'pre ')", got, "pre [REDACTED] post")
	}
	if m.nodes != nil || m.buf != nil {
		t.Fatal("expected Close to wipe and release automaton nodes and buffer")
	}
}

type failNthWriter struct {
	calls  int
	failOn int
	err    error
	buf    bytes.Buffer
}

func (w *failNthWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.failOn {
		return 0, w.err
	}
	return w.buf.Write(p)
}
