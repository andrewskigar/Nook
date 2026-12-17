package secret_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestPasswordPolicy_DefaultCharacterGeneration(t *testing.T) {
	policy := secret.DefaultCharacterPolicy()

	generated, err := policy.Generate(rand.Reader)
	if err != nil {
		t.Fatalf("unexpected error generating default password: %v", err)
	}
	defer generated.Zero()

	val := generated.UnsafeString()
	if len(val) != 24 {
		t.Fatalf("expected default password length 24, got %d (%q)", len(val), val)
	}
	if !strings.ContainsAny(val, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		t.Fatalf("expected at least one uppercase letter in %q", val)
	}
	if !strings.ContainsAny(val, "abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("expected at least one lowercase letter in %q", val)
	}
	if !strings.ContainsAny(val, "0123456789") {
		t.Fatalf("expected at least one digit in %q", val)
	}
	if !strings.ContainsAny(val, "!@#$%^&*()-_=+[]{}|;:,.<>?/~") {
		t.Fatalf("expected at least one symbol in %q", val)
	}
}

func TestPasswordPolicy_CharacterClassTogglesAndAmbiguousExclusion(t *testing.T) {
	policy, err := secret.NewCharacterPolicy(secret.CharacterPolicy{
		Length:           64,
		Uppercase:        true,
		Lowercase:        true,
		Digits:           true,
		Symbols:          false,
		ExcludeAmbiguous: true,
	})
	if err != nil {
		t.Fatalf("unexpected policy error: %v", err)
	}

	for range 25 {
		generated, err := policy.Generate(rand.Reader)
		if err != nil {
			t.Fatalf("unexpected generation error: %v", err)
		}
		val := generated.UnsafeString()
		generated.Zero()

		if len(val) != 64 {
			t.Fatalf("expected length 64, got %d", len(val))
		}
		if strings.ContainsAny(val, "!@#$%^&*()-_=+[]{}|;:,.<>?/~") {
			t.Fatalf("expected no symbols when disabled, got %q", val)
		}
		if strings.ContainsAny(val, "0Oo1lI|") {
			t.Fatalf("expected ambiguous characters excluded, got %q", val)
		}
	}
}

func TestPasswordPolicy_PassphraseGeneration(t *testing.T) {
	defaultPolicy := secret.DefaultPassphrasePolicy()
	defGen, err := defaultPolicy.Generate(rand.Reader)
	if err != nil {
		t.Fatalf("unexpected default passphrase error: %v", err)
	}
	defer defGen.Zero()

	defWords := strings.Split(defGen.UnsafeString(), "-")
	if len(defWords) != 5 {
		t.Fatalf("expected 5 hyphen-separated words by default, got %d (%q)", len(defWords), defGen.UnsafeString())
	}

	customPolicy, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:     6,
		Separator: ".",
	})
	if err != nil {
		t.Fatalf("unexpected custom passphrase policy error: %v", err)
	}
	custGen, err := customPolicy.Generate(rand.Reader)
	if err != nil {
		t.Fatalf("unexpected custom passphrase generation error: %v", err)
	}
	defer custGen.Zero()

	parts := strings.Split(custGen.UnsafeString(), ".")
	if len(parts) != 6 {
		t.Fatalf("expected 6 dot-separated words, got %d (%q)", len(parts), custGen.UnsafeString())
	}
	for i, w := range parts {
		if len(w) < 3 {
			t.Fatalf("expected word %d to be a valid EFF word, got %q", i, w)
		}
	}
}

func TestPasswordPolicy_RejectsInvalidPolicyInputs(t *testing.T) {
	if _, err := secret.NewCharacterPolicy(secret.CharacterPolicy{
		Length:    7,
		Lowercase: true,
	}); !errors.Is(err, secret.ErrInvalidPasswordLength) {
		t.Fatalf("expected ErrInvalidPasswordLength for length 7, got %v", err)
	}

	if _, err := secret.NewCharacterPolicy(secret.CharacterPolicy{
		Length:    513,
		Lowercase: true,
	}); !errors.Is(err, secret.ErrInvalidPasswordLength) {
		t.Fatalf("expected ErrInvalidPasswordLength for length 513, got %v", err)
	}

	if _, err := secret.NewCharacterPolicy(secret.CharacterPolicy{
		Length: 16,
	}); !errors.Is(err, secret.ErrNoCharacterClasses) {
		t.Fatalf("expected ErrNoCharacterClasses when all classes disabled, got %v", err)
	}

	if _, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:     2,
		Separator: "-",
	}); !errors.Is(err, secret.ErrInvalidWordCount) {
		t.Fatalf("expected ErrInvalidWordCount for 2 words, got %v", err)
	}

	if _, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:     33,
		Separator: "-",
	}); !errors.Is(err, secret.ErrInvalidWordCount) {
		t.Fatalf("expected ErrInvalidWordCount for 33 words, got %v", err)
	}

	if _, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:     5,
		Separator: strings.Repeat("-", secret.MaxPassphraseSeparatorLength+1),
	}); !errors.Is(err, secret.ErrInvalidSeparator) {
		t.Fatalf("expected ErrInvalidSeparator for oversized separator, got %v", err)
	}

	for _, badSep := range []string{"\n", "\r", "-\n-"} {
		if _, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
			Words:     5,
			Separator: badSep,
		}); !errors.Is(err, secret.ErrInvalidSeparator) {
			t.Fatalf("expected ErrInvalidSeparator for %q, got %v", badSep, err)
		}
	}

	multiSepPolicy, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:         5,
		Separator:     " -- ",
		Capitalize:    true,
		IncludeNumber: true,
	})
	if err != nil {
		t.Fatalf("multi-byte separator policy failed: %v", err)
	}
	multiGen, err := multiSepPolicy.Generate(rand.Reader)
	if err != nil {
		t.Fatalf("multi-byte separator Generate failed: %v", err)
	}
	defer multiGen.Zero()
	if parts := strings.Split(multiGen.UnsafeString(), " -- "); len(parts) != 5 {
		t.Fatalf("expected 5 parts separated by \" -- \", got %d (%q)", len(parts), multiGen.UnsafeString())
	}

	var zeroPolicy secret.PasswordPolicy
	if _, err := zeroPolicy.Generate(rand.Reader); !errors.Is(err, secret.ErrInvalidPolicyKind) {
		t.Fatalf("expected ErrInvalidPolicyKind on zero-value PasswordPolicy, got %v", err)
	}
}

func TestPasswordPolicy_PassphraseCapitalizeAndIncludeNumber(t *testing.T) {
	capPolicy, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:      5,
		Separator:  ".",
		Capitalize: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	capGen, err := capPolicy.Generate(rand.Reader)
	if err != nil {
		t.Fatalf("unexpected generation error: %v", err)
	}
	defer capGen.Zero()

	capParts := strings.Split(capGen.UnsafeString(), ".")
	if len(capParts) != 5 {
		t.Fatalf("expected 5 parts, got %d (%q)", len(capParts), capGen.UnsafeString())
	}
	for i, w := range capParts {
		if w[0] < 'A' || w[0] > 'Z' {
			t.Fatalf("expected word %d to start with uppercase ASCII letter, got %q", i, w)
		}
		if w[1:] != strings.ToLower(w[1:]) {
			t.Fatalf("expected word %d remainder to be lowercase, got %q", i, w)
		}
		if strings.ContainsAny(w, "0123456789") {
			t.Fatalf("expected no digits without IncludeNumber, got %q", w)
		}
	}

	bothPolicy, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:         5,
		Separator:     ".",
		Capitalize:    true,
		IncludeNumber: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	seenPositions := make(map[int]bool)
	seenDigits := make(map[byte]bool)
	for range 80 {
		g, err := bothPolicy.Generate(rand.Reader)
		if err != nil {
			t.Fatalf("unexpected generation error: %v", err)
		}
		val := g.UnsafeString()
		g.Zero()

		parts := strings.Split(val, ".")
		if len(parts) != 5 {
			t.Fatalf("expected 5 parts with IncludeNumber, got %d (%q)", len(parts), val)
		}
		digitCount := 0
		for i, w := range parts {
			if w[0] < 'A' || w[0] > 'Z' {
				t.Fatalf("expected Title-Case word %d, got %q", i, w)
			}
			last := w[len(w)-1]
			if last >= '0' && last <= '9' {
				digitCount++
				seenPositions[i] = true
				seenDigits[last] = true
				if strings.ContainsAny(w[:len(w)-1], "0123456789") {
					t.Fatalf("expected digit only at end of word %q", w)
				}
			} else if strings.ContainsAny(w, "0123456789") {
				t.Fatalf("unexpected internal digit in word %q", w)
			}
		}
		if digitCount != 1 {
			t.Fatalf("expected exactly one word ending with a digit in %q, got %d", val, digitCount)
		}
	}
	if len(seenPositions) < 3 {
		t.Fatalf("expected digit position to vary across words, saw %v", seenPositions)
	}
	if len(seenDigits) < 5 {
		t.Fatalf("expected digit value to vary across 0-9, saw %v", seenDigits)
	}

	// Empty separator still produces exactly one digit cleanly.
	noSepPolicy, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:         4,
		Separator:     "",
		IncludeNumber: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	noSepGen, err := noSepPolicy.Generate(rand.Reader)
	if err != nil {
		t.Fatalf("unexpected generation error: %v", err)
	}
	defer noSepGen.Zero()
	digits := 0
	for _, b := range []byte(noSepGen.UnsafeString()) {
		if b >= '0' && b <= '9' {
			digits++
		}
	}
	if digits != 1 {
		t.Fatalf("expected exactly 1 digit with empty separator, got %d in %q", digits, noSepGen.UnsafeString())
	}

	// Exhausted entropy fails cleanly with IncludeNumber enabled.
	if _, err := bothPolicy.Generate(bytes.NewReader(nil)); err == nil {
		t.Fatal("expected error when entropy is exhausted")
	}
}

func TestPasswordPolicy_EntropyBits(t *testing.T) {
	assertApprox := func(name string, got, want float64) {
		t.Helper()
		if math.Abs(got-want) > 1e-9 {
			t.Fatalf("%s: got %.12f bits, want %.12f bits", name, got, want)
		}
	}

	// Default character policy: 26 + 26 + 10 + 28 = 90 chars, length 24.
	defChar := secret.DefaultCharacterPolicy()
	assertApprox("default char", defChar.EntropyBits(), 24*math.Log2(90))

	// Lowercase + digits with ExcludeAmbiguous: (26-2) + (10-2) = 32 chars, length 16.
	reducedChar, err := secret.NewCharacterPolicy(secret.CharacterPolicy{
		Length:           16,
		Lowercase:        true,
		Digits:           true,
		ExcludeAmbiguous: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertApprox("reduced char exclude ambiguous", reducedChar.EntropyBits(), 16*math.Log2(32))

	// Default 5-word passphrase: 5 * log2(7776).
	defPass := secret.DefaultPassphrasePolicy()
	wantBase := 5 * math.Log2(7776)
	assertApprox("default passphrase", defPass.EntropyBits(), wantBase)

	// Capitalize adds 0 bits.
	capPass, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:      5,
		Separator:  "-",
		Capitalize: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertApprox("capitalize passphrase", capPass.EntropyBits(), wantBase)

	// IncludeNumber adds log2(10 * words) bits.
	numPass, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:         5,
		Separator:     "-",
		Capitalize:    true,
		IncludeNumber: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertApprox("include-number passphrase", numPass.EntropyBits(), wantBase+math.Log2(50))

	// Zero-value and invalid policies return 0.
	var zeroPolicy secret.PasswordPolicy
	assertApprox("zero policy", zeroPolicy.EntropyBits(), 0)
	invalidChar := secret.PasswordPolicy{Kind: secret.PolicyKindCharacters, Characters: secret.CharacterPolicy{Length: 4, Lowercase: true}}
	assertApprox("invalid char policy", invalidChar.EntropyBits(), 0)
}
