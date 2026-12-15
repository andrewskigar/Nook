package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestGeneratePassword_GeneratesDefaultCharacterPasswordAndPassphrase(t *testing.T) {
	action := app.NewGeneratePassword(rand.Reader)

	charOut, err := action.Execute(context.Background(), app.GeneratePasswordInput{})
	if err != nil {
		t.Fatalf("unexpected error for default policy: %v", err)
	}
	defer charOut.Secret.Zero()

	if charOut.Kind != secret.PolicyKindCharacters {
		t.Fatalf("expected kind %q, got %q", secret.PolicyKindCharacters, charOut.Kind)
	}
	if charOut.Secret.Len() != 24 {
		t.Fatalf("expected 24-char secret, got %d", charOut.Secret.Len())
	}
	if charOut.EntropyBits <= 150 {
		t.Fatalf("expected default character entropy > 150 bits, got %.2f", charOut.EntropyBits)
	}

	passPolicy, err := secret.NewPassphrasePolicy(secret.PassphrasePolicy{
		Words:         4,
		Separator:     "_",
		Capitalize:    true,
		IncludeNumber: true,
	})
	if err != nil {
		t.Fatalf("unexpected policy error: %v", err)
	}

	passOut, err := action.Execute(context.Background(), app.GeneratePasswordInput{
		Policy: passPolicy,
	})
	if err != nil {
		t.Fatalf("unexpected error for passphrase policy: %v", err)
	}
	defer passOut.Secret.Zero()

	if passOut.Kind != secret.PolicyKindPassphrase {
		t.Fatalf("expected kind %q, got %q", secret.PolicyKindPassphrase, passOut.Kind)
	}
	if words := strings.Split(passOut.Secret.UnsafeString(), "_"); len(words) != 4 {
		t.Fatalf("expected 4 underscore-separated words, got %q", passOut.Secret.UnsafeString())
	}
	if passOut.EntropyBits != passPolicy.EntropyBits() {
		t.Fatalf("expected EntropyBits %.4f, got %.4f", passPolicy.EntropyBits(), passOut.EntropyBits)
	}
}

func TestGeneratePassword_PropagatesContextCancellationAndEntropyFailure(t *testing.T) {
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	action := app.NewGeneratePassword(rand.Reader)
	if _, err := action.Execute(cancelledCtx, app.GeneratePasswordInput{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	exhaustedAction := app.NewGeneratePassword(bytes.NewReader(nil))
	if _, err := exhaustedAction.Execute(context.Background(), app.GeneratePasswordInput{}); err == nil {
		t.Fatal("expected error when entropy source is exhausted")
	}
}
