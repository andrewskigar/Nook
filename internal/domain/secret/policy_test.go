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
	assertApprox("default char", defChar.EntropyBits(), enumeratedEntropyBits([]int{26, 26, 10, 28}, 24))

	// With a single class nothing is constrained, so every password is equally likely.
	digits, err := secret.NewCharacterPolicy(secret.CharacterPolicy{Length: 12, Digits: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertApprox("single class", digits.EntropyBits(), 12*math.Log2(10))

	// The shortest password loses the most to the guaranteed classes, and the longest must not underflow.
	for _, length := range []int{secret.MinCharacterLength, secret.MaxCharacterLength} {
		policy := secret.DefaultCharacterPolicy()
		policy.Characters.Length = length
		unconstrained := float64(length) * math.Log2(90)
		if got := policy.EntropyBits(); got >= unconstrained || got < unconstrained-1.5 {
			t.Fatalf("length %d: got %.3f bits, want a little under %.3f", length, got, unconstrained)
		}
	}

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
	assertApprox("reduced char exclude ambiguous", reducedChar.EntropyBits(), enumeratedEntropyBits([]int{24, 8}, 16))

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

// enumeratedEntropyBits computes the entropy of a password with at least one character of every class directly from its
// definition: it sums -p*log2(p) over every way to divide length among the classes.
func enumeratedEntropyBits(sizes []int, length int) float64 {
	alphabet := 0
	for _, n := range sizes {
		alphabet += n
	}
	logFactorial := func(n int) float64 {
		lg, _ := math.Lgamma(float64(n + 1))
		return lg
	}
	// log of 1 / (length!/(length-k)! * n_1...n_k * alphabet^(length-k)), the part all passwords share.
	k := len(sizes)
	shared := logFactorial(length-k) - logFactorial(length) - float64(length-k)*math.Log(float64(alphabet))
	for _, n := range sizes {
		shared -= math.Log(float64(n))
	}

	var bits, total float64
	var divide func(class, left int, logPasswords, logChance float64)
	divide = func(class, left int, logPasswords, logChance float64) {
		if class == k {
			if left == 0 {
				chance := math.Exp(logPasswords + logChance)
				total += chance
				bits -= chance * logChance / math.Ln2
			}
			return
		}
		for count := 1; count <= left; count++ {
			divide(class+1, left-count,
				logPasswords-logFactorial(count)+float64(count)*math.Log(float64(sizes[class])),
				logChance+math.Log(float64(count)))
		}
	}
	divide(0, length, logFactorial(length), shared)
	if math.Abs(total-1) > 1e-9 {
		panic("the chances of all passwords must add up to 1")
	}
	return bits
}
