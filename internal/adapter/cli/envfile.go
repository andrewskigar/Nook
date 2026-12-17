package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const (
	maxEnvLineBytes = 1024 * 1024     // 1 MiB per line
	maxEnvFileBytes = 4 * 1024 * 1024 // 4 MiB total dotenv file size cap
)

type envPair struct {
	key   string
	value string
}

type envMap struct {
	order           []string
	values          map[string]string
	caseInsensitive bool
	// caseIndex maps lowercased key -> canonical stored key when caseInsensitive is true (Windows).
	caseIndex map[string]string
}

func newEnvMap(initial []string) *envMap {
	return newEnvMapWithCase(initial, runtime.GOOS == "windows")
}

func newEnvMapWithCase(initial []string, caseInsensitive bool) *envMap {
	m := &envMap{
		values:          make(map[string]string, len(initial)),
		caseInsensitive: caseInsensitive,
	}
	if caseInsensitive {
		m.caseIndex = make(map[string]string, len(initial))
	}
	for _, raw := range initial {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || k == "" {
			continue
		}
		m.set(k, v)
	}
	return m
}

func (m *envMap) set(key, value string) {
	if m.caseInsensitive {
		low := strings.ToLower(key)
		if prev, ok := m.caseIndex[low]; ok {
			if prev != key {
				delete(m.values, prev)
				for i, k := range m.order {
					if k == prev {
						m.order[i] = key
						break
					}
				}
			}
			m.caseIndex[low] = key
			m.values[key] = value
			return
		}
		m.caseIndex[low] = key
	}
	if _, exists := m.values[key]; !exists {
		m.order = append(m.order, key)
	}
	m.values[key] = value
}

func (m *envMap) hasSecretReference() bool {
	for _, v := range m.values {
		if entry.IsSecretReference(v) {
			return true
		}
	}
	return false
}

func (m *envMap) vars() []app.EnvVar {
	out := make([]app.EnvVar, 0, len(m.order))
	for _, k := range m.order {
		out = append(out, app.EnvVar{Name: k, Value: m.values[k]})
	}
	return out
}

func parseInlineEnv(raw string) (envPair, error) {
	key, val, ok := strings.Cut(raw, "=")
	if !ok {
		return envPair{}, errors.New("invalid --env binding: expected KEY=VALUE")
	}
	if err := validateEnvKey(key); err != nil {
		return envPair{}, fmt.Errorf("invalid --env binding: %w", err)
	}
	return envPair{key: key, value: val}, nil
}

func loadEnvFile(path string) ([]envPair, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open env file %q: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat env file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("open env file %q: path is a directory", path)
	}
	if info.Mode().IsRegular() && info.Size() > maxEnvFileBytes {
		return nil, fmt.Errorf("parse env file %q: %w (limit %d bytes)", path, secret.ErrTooLarge, maxEnvFileBytes)
	}
	pairs, err := parseEnvFile(f)
	if err != nil {
		return nil, fmt.Errorf("parse env file %q: %w", path, err)
	}
	return pairs, nil
}

type limitedEnvReader struct {
	r       io.Reader
	limit   int64
	read    int64
	tooLong bool
}

func (l *limitedEnvReader) Read(p []byte) (int, error) {
	if l.tooLong {
		return 0, fmt.Errorf("%w (limit %d bytes)", secret.ErrTooLarge, l.limit)
	}
	remain := l.limit + 1 - l.read
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.tooLong = true
		return 0, fmt.Errorf("%w (limit %d bytes)", secret.ErrTooLarge, l.limit)
	}
	return n, err
}

// parseEnvFile parses a safe dotenv subset (UTF-8 BOM, blank lines, # comments, optional leading "export ",
// single- or double-quoted values) with zero shell expansion or command substitution, capped at maxEnvFileBytes.
func parseEnvFile(r io.Reader) ([]envPair, error) {
	lr := &limitedEnvReader{r: r, limit: maxEnvFileBytes}
	scanner := bufio.NewScanner(lr)
	// Support large values (e.g. PEM keys or long tokens) up to 1 MiB per line.
	scanner.Buffer(make([]byte, 0, 64*1024), maxEnvLineBytes)

	var pairs []envPair
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimRight(scanner.Text(), "\r")
		if lineNum == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
			trimmed = strings.TrimLeft(trimmed[len("export"):], " \t")
		}

		key, rawVal, ok := strings.Cut(trimmed, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: missing '='", lineNum)
		}
		key = strings.TrimSpace(key)
		if err := validateEnvKey(key); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}

		val, err := parseDotenvValue(rawVal)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		pairs = append(pairs, envPair{key: key, value: val})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return pairs, nil
}

func validateEnvKey(key string) error {
	if key == "" {
		return errors.New("empty variable name")
	}
	if strings.ContainsAny(key, " \t\r\n=\x00") {
		return fmt.Errorf("variable name %q contains invalid whitespace, NUL, or '='", key)
	}
	return nil
}

func parseDotenvValue(raw string) (string, error) {
	s := strings.TrimLeft(raw, " \t")
	if s == "" {
		return "", nil
	}

	switch s[0] {
	case '\'':
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", errors.New("unterminated single-quoted value")
		}
		val := s[1 : 1+end]
		rest := strings.TrimSpace(s[2+end:])
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return "", errors.New("unexpected trailing characters after closing single quote")
		}
		return val, nil

	case '"':
		var b strings.Builder
		escaped := false
		closed := -1
		for i := 1; i < len(s); i++ {
			c := s[i]
			if escaped {
				switch c {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				default:
					b.WriteByte('\\')
					b.WriteByte(c)
				}
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				closed = i
				break
			}
			b.WriteByte(c)
		}
		if closed < 0 {
			return "", errors.New("unterminated double-quoted value")
		}
		rest := strings.TrimSpace(s[closed+1:])
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return "", errors.New("unexpected trailing characters after closing double quote")
		}
		return b.String(), nil

	default:
		return strings.TrimRight(s, " \t"), nil
	}
}
