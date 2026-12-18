package secret

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// PolicyKind distinguishes character-set passwords from word-based Passphrases.
type PolicyKind string

const (
	PolicyKindCharacters PolicyKind = "characters"
	PolicyKindPassphrase PolicyKind = "passphrase"
)

const (
	DefaultCharacterLength       = 24
	MinCharacterLength           = 8
	MaxCharacterLength           = 512
	DefaultPassphraseWords       = 5
	MinPassphraseWords           = 3
	MaxPassphraseWords           = 32
	DefaultPassphraseSeparator   = "-"
	MaxPassphraseSeparatorLength = 16

	upperChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerChars     = "abcdefghijklmnopqrstuvwxyz"
	digitChars     = "0123456789"
	symbolChars    = "!@#$%^&*()-_=+[]{}|;:,.<>?/~"
	ambiguousChars = "0Oo1lI|"
)

var (
	ErrInvalidPolicyKind     = errors.New("invalid password policy kind")
	ErrInvalidPasswordLength = fmt.Errorf("password length must be between %d and %d characters", MinCharacterLength, MaxCharacterLength)
	ErrNoCharacterClasses    = errors.New("password policy must enable at least one character class")
	ErrInvalidWordCount      = fmt.Errorf("passphrase word count must be between %d and %d words", MinPassphraseWords, MaxPassphraseWords)
	ErrInvalidSeparator      = fmt.Errorf("passphrase separator must be at most %d bytes and contain no newlines", MaxPassphraseSeparatorLength)
	ErrMissingEntropy        = errors.New("entropy source is required")
)

// CharacterPolicy defines character-set rules for generating random passwords.
type CharacterPolicy struct {
	Length           int
	Uppercase        bool
	Lowercase        bool
	Digits           bool
	Symbols          bool
	ExcludeAmbiguous bool
}

// PassphrasePolicy defines word-count, separator, and formatting rules for Passphrase generation.
type PassphrasePolicy struct {
	Words         int
	Separator     string
	Capitalize    bool
	IncludeNumber bool
}

// PasswordPolicy defines the domain rules governing secret generation.
type PasswordPolicy struct {
	Kind       PolicyKind
	Characters CharacterPolicy
	Passphrase PassphrasePolicy
}

// DefaultCharacterPolicy returns the default 24-character PasswordPolicy across all character classes.
func DefaultCharacterPolicy() PasswordPolicy {
	return PasswordPolicy{
		Kind: PolicyKindCharacters,
		Characters: CharacterPolicy{
			Length:    DefaultCharacterLength,
			Uppercase: true,
			Lowercase: true,
			Digits:    true,
			Symbols:   true,
		},
	}
}

// NewCharacterPolicy validates and builds a character-set PasswordPolicy.
func NewCharacterPolicy(cfg CharacterPolicy) (PasswordPolicy, error) {
	p := PasswordPolicy{
		Kind:       PolicyKindCharacters,
		Characters: cfg,
	}
	if err := p.Validate(); err != nil {
		return PasswordPolicy{}, err
	}
	return p, nil
}

// DefaultPassphrasePolicy returns the default 5-word hyphen-separated Passphrase policy.
func DefaultPassphrasePolicy() PasswordPolicy {
	return PasswordPolicy{
		Kind: PolicyKindPassphrase,
		Passphrase: PassphrasePolicy{
			Words:     DefaultPassphraseWords,
			Separator: DefaultPassphraseSeparator,
		},
	}
}

// NewPassphrasePolicy validates and builds a Passphrase PasswordPolicy.
func NewPassphrasePolicy(cfg PassphrasePolicy) (PasswordPolicy, error) {
	p := PasswordPolicy{
		Kind:       PolicyKindPassphrase,
		Passphrase: cfg,
	}
	if err := p.Validate(); err != nil {
		return PasswordPolicy{}, err
	}
	return p, nil
}

// Validate enforces domain bounds on a PasswordPolicy.
func (p PasswordPolicy) Validate() error {
	switch p.Kind {
	case PolicyKindCharacters:
		if p.Characters.Length < MinCharacterLength || p.Characters.Length > MaxCharacterLength {
			return fmt.Errorf("%w: got %d", ErrInvalidPasswordLength, p.Characters.Length)
		}
		if !p.Characters.Uppercase && !p.Characters.Lowercase && !p.Characters.Digits && !p.Characters.Symbols {
			return ErrNoCharacterClasses
		}
		return nil
	case PolicyKindPassphrase:
		if p.Passphrase.Words < MinPassphraseWords || p.Passphrase.Words > MaxPassphraseWords {
			return fmt.Errorf("%w: got %d", ErrInvalidWordCount, p.Passphrase.Words)
		}
		if len(p.Passphrase.Separator) > MaxPassphraseSeparatorLength || strings.ContainsAny(p.Passphrase.Separator, "\r\n") {
			return ErrInvalidSeparator
		}
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidPolicyKind, p.Kind)
	}
}

// EntropyBits returns the theoretical cryptographic entropy in bits for a valid PasswordPolicy,
// or 0 if the policy is invalid.
func (p PasswordPolicy) EntropyBits() float64 {
	if p.Validate() != nil {
		return 0
	}
	switch p.Kind {
	case PolicyKindCharacters:
		return characterEntropyBits(characterClasses(p.Characters), p.Characters.Length)
	case PolicyKindPassphrase:
		words := effWords()
		if len(words) == 0 {
			return 0
		}
		bits := float64(p.Passphrase.Words) * math.Log2(float64(len(words)))
		if p.Passphrase.IncludeNumber {
			bits += math.Log2(float64(10 * p.Passphrase.Words))
		}
		return bits
	default:
		return 0
	}
}

// characterEntropyBits returns the Shannon entropy of what generateCharacters produces. Because one character of every
// class is guaranteed, that is a little less than length * log2(alphabet).
//
// Let k be the number of classes, n_i the size of class i, N their sum, and c_i how many characters of class i a password
// has. The k guaranteed characters end up at random positions, so a password comes up with probability
//
//	(c_1 * ... * c_k) / (length * (length-1) * ... * (length-k+1) * n_1 * ... * n_k * N^(length-k))
//
// and the entropy is the mean of -log2 of that.
func characterEntropyBits(classes []string, length int) float64 {
	alphabetSize := 0
	for _, cls := range classes {
		alphabetSize += len(cls)
	}
	free := length - len(classes)
	bits := float64(free) * math.Log2(float64(alphabetSize))
	for i, cls := range classes {
		size := float64(len(cls))
		bits += math.Log2(float64(length-i)) + math.Log2(size) - meanLog2Count(free, size/float64(alphabetSize))
	}
	return bits
}

// meanLog2Count returns the mean of log2(1+x), where x counts the successes in n trials that each succeed with chance p.
func meanLog2Count(n int, p float64) float64 {
	if p >= 1 {
		return math.Log2(float64(1 + n))
	}
	logFactorial := func(v int) float64 {
		lg, _ := math.Lgamma(float64(v + 1))
		return lg
	}
	var mean float64
	for x := range n + 1 {
		// In logarithms, because the plain powers underflow for long passwords.
		logChance := logFactorial(n) - logFactorial(x) - logFactorial(n-x) +
			float64(x)*math.Log(p) + float64(n-x)*math.Log1p(-p)
		mean += math.Exp(logChance) * math.Log2(float64(1+x))
	}
	return mean
}

// Generate creates a new secret wrapped in a zeroing Bytes container using entropy.
func (p PasswordPolicy) Generate(entropy io.Reader) (*Bytes, error) {
	if entropy == nil {
		return nil, ErrMissingEntropy
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	switch p.Kind {
	case PolicyKindPassphrase:
		return generatePassphrase(p.Passphrase, entropy)
	case PolicyKindCharacters:
		return generateCharacters(p.Characters, entropy)
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidPolicyKind, p.Kind)
	}
}

func characterClasses(cfg CharacterPolicy) []string {
	var classes []string
	addClass := func(chars string) {
		if cfg.ExcludeAmbiguous {
			chars = stripChars(chars, ambiguousChars)
		}
		if len(chars) > 0 {
			classes = append(classes, chars)
		}
	}
	if cfg.Uppercase {
		addClass(upperChars)
	}
	if cfg.Lowercase {
		addClass(lowerChars)
	}
	if cfg.Digits {
		addClass(digitChars)
	}
	if cfg.Symbols {
		addClass(symbolChars)
	}
	return classes
}

func generateCharacters(cfg CharacterPolicy, entropy io.Reader) (*Bytes, error) {
	classes := characterClasses(cfg)

	var alphabet []byte
	for _, cls := range classes {
		alphabet = append(alphabet, cls...)
	}

	buf := make([]byte, cfg.Length)
	for i, cls := range classes {
		idx, err := uniformIndex(entropy, len(cls))
		if err != nil {
			clear(buf)
			return nil, err
		}
		buf[i] = cls[idx]
	}

	for i := len(classes); i < cfg.Length; i++ {
		idx, err := uniformIndex(entropy, len(alphabet))
		if err != nil {
			clear(buf)
			return nil, err
		}
		buf[i] = alphabet[idx]
	}

	for i := len(buf) - 1; i > 0; i-- {
		j, err := uniformIndex(entropy, i+1)
		if err != nil {
			clear(buf)
			return nil, err
		}
		buf[i], buf[j] = buf[j], buf[i]
	}

	return TakeBytes(buf), nil
}

func generatePassphrase(cfg PassphrasePolicy, entropy io.Reader) (*Bytes, error) {
	words := effWords()

	numWordIdx := -1
	var numDigit byte
	if cfg.IncludeNumber {
		idx, err := uniformIndex(entropy, cfg.Words)
		if err != nil {
			return nil, err
		}
		digit, err := uniformIndex(entropy, 10)
		if err != nil {
			return nil, err
		}
		numWordIdx = idx
		numDigit = byte('0' + digit)
	}

	// Pick all word indices first so buf can be allocated to its exact final byte length
	// with zero slice reallocations (never abandoning partial Passphrases on the heap).
	picked := make([]string, cfg.Words)
	totalLen := (cfg.Words - 1) * len(cfg.Separator)
	if cfg.IncludeNumber {
		totalLen++
	}
	for i := range cfg.Words {
		idx, err := uniformIndex(entropy, len(words))
		if err != nil {
			return nil, err
		}
		picked[i] = words[idx]
		totalLen += len(picked[i])
	}

	buf := make([]byte, 0, totalLen)
	for i, w := range picked {
		if i > 0 {
			buf = append(buf, cfg.Separator...)
		}
		if cfg.Capitalize && len(w) > 0 {
			first := w[0]
			if first >= 'a' && first <= 'z' {
				first -= 'a' - 'A'
			}
			buf = append(buf, first)
			buf = append(buf, w[1:]...)
		} else {
			buf = append(buf, w...)
		}
		if cfg.IncludeNumber && i == numWordIdx {
			buf = append(buf, numDigit)
		}
	}
	clear(picked)
	return TakeBytes(buf), nil
}

// uniformIndex selects an integer in [0, n) without modulo bias using 16-bit rejection sampling.
func uniformIndex(entropy io.Reader, n int) (int, error) {
	if n <= 1 {
		return 0, nil
	}
	const space = 65536
	if n > space {
		return 0, fmt.Errorf("uniformIndex range %d exceeds 16-bit sampling space %d", n, space)
	}
	limit := uint32((space / n) * n)
	var raw [2]byte
	for {
		if _, err := io.ReadFull(entropy, raw[:]); err != nil {
			return 0, err
		}
		v := uint32(raw[0])<<8 | uint32(raw[1])
		if v < limit {
			return int(v % uint32(n)), nil
		}
	}
}

func stripChars(s, cutset string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		if strings.IndexByte(cutset, s[i]) < 0 {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
