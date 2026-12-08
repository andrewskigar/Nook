package secret

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// PolicyKind distinguishes character-set passwords from word-based Passphrases.
type PolicyKind string

const (
	PolicyKindCharacters PolicyKind = "characters"
	PolicyKindPassphrase PolicyKind = "passphrase"
)

const (
	DefaultCharacterLength     = 24
	MinCharacterLength         = 8
	MaxCharacterLength         = 512
	DefaultPassphraseWords     = 5
	MinPassphraseWords         = 3
	MaxPassphraseWords         = 32
	DefaultPassphraseSeparator = "-"

	upperChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerChars     = "abcdefghijklmnopqrstuvwxyz"
	digitChars     = "0123456789"
	symbolChars    = "!@#$%^&*()-_=+[]{}|;:,.<>?/~"
	ambiguousChars = "0Oo1lI|"
)

var (
	ErrInvalidPolicyKind     = errors.New("invalid password policy kind")
	ErrInvalidPasswordLength = errors.New("password length must be between 8 and 512 characters")
	ErrNoCharacterClasses    = errors.New("password policy must enable at least one character class")
	ErrInvalidWordCount      = errors.New("passphrase word count must be between 3 and 32 words")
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

// PassphrasePolicy defines word-count and separator rules for Passphrase generation.
type PassphrasePolicy struct {
	Words     int
	Separator string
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
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidPolicyKind, p.Kind)
	}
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

func generateCharacters(cfg CharacterPolicy, entropy io.Reader) (*Bytes, error) {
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
	buf := make([]byte, 0, cfg.Words*10)
	for i := range cfg.Words {
		if i > 0 {
			buf = append(buf, cfg.Separator...)
		}
		idx, err := uniformIndex(entropy, len(words))
		if err != nil {
			clear(buf)
			return nil, err
		}
		buf = append(buf, words[idx]...)
	}
	return TakeBytes(buf), nil
}

// uniformIndex selects an integer in [0, n) without modulo bias using 16-bit rejection sampling.
func uniformIndex(entropy io.Reader, n int) (int, error) {
	if n <= 1 {
		return 0, nil
	}
	const space = 65536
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
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(cutset, s[i]) < 0 {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
