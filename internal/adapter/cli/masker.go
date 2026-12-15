package cli

import (
	"bytes"
	"cmp"
	"io"
	"slices"
)

var redactedMarker = []byte("[REDACTED]")

// secretMasker is a chunk-safe streaming io.WriteCloser that replaces any occurrence of configured
// sensitive byte sequences (including splits across Write boundaries) with "[REDACTED]".
type secretMasker struct {
	dst       io.Writer
	patterns  [][]byte
	maxPatLen int
	buf       []byte
}

func newSecretMasker(dst io.Writer, secrets [][]byte) *secretMasker {
	var patterns [][]byte
	addPattern := func(p []byte) {
		if len(p) == 0 {
			return
		}
		for _, existing := range patterns {
			if bytes.Equal(existing, p) {
				return
			}
		}
		patterns = append(patterns, bytes.Clone(p))
	}

	for _, s := range secrets {
		if len(s) == 0 {
			continue
		}
		addPattern(s)
		// Also cover LF <-> CRLF normalization for multi-line secrets across platforms.
		if bytes.Contains(s, []byte("\n")) {
			lf := bytes.ReplaceAll(s, []byte("\r\n"), []byte("\n"))
			crlf := bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))
			addPattern(lf)
			addPattern(crlf)
			clear(lf)
			clear(crlf)
		}
	}

	// Sort longest-first so ties at the same match offset prefer the longest matching secret.
	slices.SortFunc(patterns, func(a, b []byte) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return bytes.Compare(a, b)
	})

	maxLen := 0
	if len(patterns) > 0 {
		maxLen = len(patterns[0])
	}

	return &secretMasker{
		dst:       dst,
		patterns:  patterns,
		maxPatLen: maxLen,
	}
}

func (m *secretMasker) Write(p []byte) (int, error) {
	if len(m.patterns) == 0 {
		return m.dst.Write(p)
	}
	if len(p) == 0 {
		return 0, nil
	}

	m.buf = append(m.buf, p...)
	if err := m.flush(false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close flushes any buffered trailing bytes after running a final redaction pass, then wipes secret patterns.
func (m *secretMasker) Close() error {
	var err error
	if len(m.patterns) > 0 {
		err = m.flush(true)
	}
	clear(m.buf)
	m.buf = nil
	for i := range m.patterns {
		clear(m.patterns[i])
	}
	m.patterns = nil
	return err
}

func (m *secretMasker) flush(final bool) error {
	deferredPos := -1
	for {
		pos, patLen := m.findEarliestMatch(m.buf)
		if pos < 0 {
			break
		}
		// Before Close(), defer committing a match if a longer secret starting at or before pos
		// could still complete with bytes from a subsequent Write call.
		if !final && pos+m.maxPatLen > len(m.buf) {
			deferredPos = pos
			break
		}
		if pos > 0 {
			if _, err := m.dst.Write(m.buf[:pos]); err != nil {
				return err
			}
		}
		if _, err := m.dst.Write(redactedMarker); err != nil {
			return err
		}
		// Advance buffer past the matched secret and zero consumed prefix.
		consumed := pos + patLen
		remaining := copy(m.buf, m.buf[consumed:])
		clear(m.buf[remaining:])
		m.buf = m.buf[:remaining]
	}

	if final {
		if len(m.buf) > 0 {
			_, err := m.dst.Write(m.buf)
			clear(m.buf)
			m.buf = m.buf[:0]
			return err
		}
		return nil
	}

	keep := m.longestPrefixSuffix(m.buf)
	if deferredPos >= 0 {
		keep = max(keep, len(m.buf)-deferredPos)
	}
	if len(m.buf) > keep {
		emit := len(m.buf) - keep
		if _, err := m.dst.Write(m.buf[:emit]); err != nil {
			return err
		}
		remaining := copy(m.buf, m.buf[emit:])
		clear(m.buf[remaining:])
		m.buf = m.buf[:remaining]
	}
	return nil
}

// longestPrefixSuffix returns the length of the longest trailing suffix of data that is a
// proper prefix of any configured secret pattern, so non-matching streaming output flushes immediately.
func (m *secretMasker) longestPrefixSuffix(data []byte) int {
	best := 0
	for _, pat := range m.patterns {
		limit := min(len(data), len(pat)-1)
		if limit <= best {
			continue
		}
		start := len(data) - limit
		end := len(data) - best
		for off := start; off < end; {
			idx := bytes.IndexByte(data[off:end], pat[0])
			if idx < 0 {
				break
			}
			candOff := off + idx
			suffixLen := len(data) - candOff
			if bytes.Equal(data[candOff:], pat[:suffixLen]) {
				best = suffixLen
				break
			}
			off = candOff + 1
		}
	}
	return best
}

func (m *secretMasker) findEarliestMatch(data []byte) (pos, patLen int) {
	bestPos := -1
	bestLen := 0
	for _, pat := range m.patterns {
		idx := bytes.Index(data, pat)
		if idx < 0 {
			continue
		}
		if bestPos < 0 || idx < bestPos || (idx == bestPos && len(pat) > bestLen) {
			bestPos = idx
			bestLen = len(pat)
		}
	}
	return bestPos, bestLen
}
