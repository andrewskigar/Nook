package secret_test

import (
	"crypto/rand"
	"errors"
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

	var zeroPolicy secret.PasswordPolicy
	if _, err := zeroPolicy.Generate(rand.Reader); !errors.Is(err, secret.ErrInvalidPolicyKind) {
		t.Fatalf("expected ErrInvalidPolicyKind on zero-value PasswordPolicy, got %v", err)
	}
}
