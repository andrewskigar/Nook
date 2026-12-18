package childprocess

import (
	"bytes"
	"io"
)

var redactedMarker = []byte("[REDACTED]")

type acEdge struct {
	b  byte
	to int
}

type acNode struct {
	edges           []acEdge
	fail            int
	depth           int
	maxMatch        int
	properPrefixLen int
}

type matchSpan struct {
	start int
	end   int
}

// secretMasker is a linear-time, chunk-safe streaming io.WriteCloser backed by an Aho-Corasick
// automaton and union-interval span merging. It replaces any occurrence or overlapping chain of
// configured sensitive byte sequences (including splits across Write boundaries) with "[REDACTED]"
// without stalling unrelated output on long patterns or abandoning unzeroed buffers.
type secretMasker struct {
	dst      io.Writer
	nodes    []acNode
	rootNext [256]int
	state    int
	buf      []byte
	spans    []matchSpan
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

	m := &secretMasker{dst: dst}
	if len(patterns) > 0 {
		m.buildAutomaton(patterns)
		for i := range patterns {
			clear(patterns[i])
		}
	}
	return m
}

func (m *secretMasker) buildAutomaton(patterns [][]byte) {
	m.nodes = []acNode{{}}
	for _, pat := range patterns {
		cur := 0
		for _, b := range pat {
			next := m.findEdge(cur, b)
			if next < 0 {
				next = len(m.nodes)
				m.nodes = append(m.nodes, acNode{depth: m.nodes[cur].depth + 1})
				m.nodes[cur].edges = append(m.nodes[cur].edges, acEdge{b: b, to: next})
			}
			cur = next
		}
		m.nodes[cur].maxMatch = max(m.nodes[cur].maxMatch, len(pat))
	}

	// BFS to build failure links, dictionary maxMatch propagation, properPrefixLen, and O(1) root dispatch.
	queue := make([]int, 0, len(m.nodes))
	for _, e := range m.nodes[0].edges {
		m.rootNext[e.b] = e.to
		if len(m.nodes[e.to].edges) > 0 {
			m.nodes[e.to].properPrefixLen = m.nodes[e.to].depth
		}
		queue = append(queue, e.to)
	}

	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for _, e := range m.nodes[u].edges {
			v := e.to
			f := m.nodes[u].fail
			for f != 0 && m.findEdge(f, e.b) < 0 {
				f = m.nodes[f].fail
			}
			if to := m.findEdge(f, e.b); to >= 0 && to != v {
				m.nodes[v].fail = to
			}
			failNode := m.nodes[m.nodes[v].fail]
			m.nodes[v].maxMatch = max(m.nodes[v].maxMatch, failNode.maxMatch)
			if len(m.nodes[v].edges) > 0 {
				m.nodes[v].properPrefixLen = m.nodes[v].depth
			} else {
				m.nodes[v].properPrefixLen = failNode.properPrefixLen
			}
			queue = append(queue, v)
		}
	}
}

func (m *secretMasker) findEdge(state int, b byte) int {
	for _, e := range m.nodes[state].edges {
		if e.b == b {
			return e.to
		}
	}
	return -1
}

func (m *secretMasker) step(state int, b byte) int {
	for state != 0 {
		if to := m.findEdge(state, b); to >= 0 {
			return to
		}
		state = m.nodes[state].fail
	}
	return m.rootNext[b]
}

func (m *secretMasker) Write(p []byte) (int, error) {
	if len(m.nodes) == 0 {
		return m.dst.Write(p)
	}
	if len(p) == 0 {
		return 0, nil
	}

	oldLen := len(m.buf)
	m.buf = appendWiping(m.buf, p)
	for i := oldLen; i < len(m.buf); i++ {
		m.state = m.step(m.state, m.buf[i])
		if ml := m.nodes[m.state].maxMatch; ml > 0 {
			m.addMatchSpan(i+1-ml, i+1)
		}
	}

	if err := m.flush(false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close flushes any buffered trailing bytes after running a final redaction pass, then wipes all buffers and trie state.
func (m *secretMasker) Close() error {
	var err error
	if len(m.nodes) > 0 {
		err = m.flush(true)
	}
	clear(m.buf[:cap(m.buf)])
	m.buf = nil
	m.spans = nil
	clear(m.rootNext[:])
	for i := range m.nodes {
		clear(m.nodes[i].edges)
		m.nodes[i].edges = nil
	}
	clear(m.nodes)
	m.nodes = nil
	m.state = 0
	return err
}

// addMatchSpan inserts [start, end) (arriving in non-decreasing end order) and merges any strictly overlapping spans
// so overlapping secrets like "foo123" + "123secret" collapse into one redaction without leaking tails.
func (m *secretMasker) addMatchSpan(start, end int) {
	for len(m.spans) > 0 && m.spans[len(m.spans)-1].end > start {
		start = min(start, m.spans[len(m.spans)-1].start)
		m.spans = m.spans[:len(m.spans)-1]
	}
	m.spans = append(m.spans, matchSpan{start: start, end: end})
}

func (m *secretMasker) flush(final bool) error {
	safe := len(m.buf)
	if !final {
		safe -= m.nodes[m.state].properPrefixLen
	}

	cursor := 0
	consumedSpans := 0
	var writeErr error

	for consumedSpans < len(m.spans) && m.spans[consumedSpans].end <= safe {
		sp := m.spans[consumedSpans]
		if sp.start > cursor {
			if err := writeAll(m.dst, m.buf[cursor:sp.start]); err != nil {
				writeErr = err
				break
			}
			cursor = sp.start
		}
		if err := writeAll(m.dst, redactedMarker); err != nil {
			writeErr = err
			break
		}
		cursor = sp.end
		consumedSpans++
	}

	if writeErr == nil {
		plainEnd := safe
		if consumedSpans < len(m.spans) {
			plainEnd = min(plainEnd, m.spans[consumedSpans].start)
		}
		if plainEnd > cursor {
			if err := writeAll(m.dst, m.buf[cursor:plainEnd]); err != nil {
				writeErr = err
			} else {
				cursor = plainEnd
			}
		}
	}

	if consumedSpans > 0 {
		remainingSpans := copy(m.spans, m.spans[consumedSpans:])
		m.spans = m.spans[:remainingSpans]
	}
	if cursor > 0 {
		remaining := copy(m.buf, m.buf[cursor:])
		clear(m.buf[remaining:cap(m.buf)])
		m.buf = m.buf[:remaining]
		for i := range m.spans {
			m.spans[i].start -= cursor
			m.spans[i].end -= cursor
		}
	}

	return writeErr
}

// appendWiping appends chunk to buf, wiping the old backing array when it has to grow, since buf may hold part of a secret.
func appendWiping(buf, chunk []byte) []byte {
	if need := len(buf) + len(chunk); need > cap(buf) {
		next := make([]byte, len(buf), max(need, cap(buf)*2, 256))
		copy(next, buf)
		clear(buf[:cap(buf)])
		buf = next
	}
	return append(buf, chunk...)
}

func writeAll(w io.Writer, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	n, err := w.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

var _ io.WriteCloser = (*secretMasker)(nil)
