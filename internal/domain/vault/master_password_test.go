package vault_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func TestNewMasterPassword_RejectsEmptyAndTakesOwnership(t *testing.T) {
	for name, raw := range map[string]*secret.Bytes{"nil": nil, "empty": secret.NewString("")} {
		if _, err := vault.NewMasterPassword(raw); !errors.Is(err, vault.ErrEmptyMasterPassword) {
			t.Errorf("%s: err = %v, want ErrEmptyMasterPassword", name, err)
		}
	}

	buf := []byte("correct-horse")
	raw := secret.TakeBytes(buf)
	p, err := vault.NewMasterPassword(raw)
	if err != nil {
		t.Fatalf("NewMasterPassword: %v", err)
	}
	if !raw.IsZeroed() {
		t.Fatal("the caller's container must be emptied")
	}
	got, err := p.CloneBytes()
	if err != nil || string(got) != "correct-horse" {
		t.Fatalf("CloneBytes = %q, %v", got, err)
	}
	p.Zero()
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatal("Zero must wipe the original buffer")
	}
}

func TestMasterPassword_CannotBeReadOnceWipedOrIfNeverConstructed(t *testing.T) {
	wiped := vaulttest.MasterPassword("correct-horse")
	sameBuffer := wiped
	wiped.Zero()
	for name, p := range map[string]vault.MasterPassword{"never constructed": {}, "wiped": wiped, "copy of a wiped one": sameBuffer} {
		if raw, err := p.CloneBytes(); !errors.Is(err, vault.ErrEmptyMasterPassword) || raw != nil {
			t.Errorf("%s: CloneBytes = %q, %v, want ErrEmptyMasterPassword", name, raw, err)
		}
		if !p.IsZeroed() {
			t.Errorf("%s: IsZeroed = false", name)
		}
	}
}

func TestMasterPassword_EqualAndShort(t *testing.T) {
	p := vaulttest.MasterPassword("correct-horse")
	if !p.Equal(vaulttest.MasterPassword("correct-horse")) || p.Equal(vaulttest.MasterPassword("correct-house")) || p.Equal(vault.MasterPassword{}) {
		t.Fatal("Equal must compare contents")
	}
	// The recommendation counts characters, not bytes: "é" takes two bytes.
	for s, want := range map[string]bool{
		strings.Repeat("a", 11): true,
		strings.Repeat("a", 12): false,
		strings.Repeat("é", 11): true,
		strings.Repeat("é", 12): false,
	} {
		if got := vaulttest.MasterPassword(s).IsShort(); got != want {
			t.Errorf("IsShort(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestNewMasterPassword_EnforcesLineLimit(t *testing.T) {
	if _, err := vault.NewMasterPassword(secret.NewString(strings.Repeat("a", int(secret.LineLimit)))); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	over := bytes.Repeat([]byte("a"), int(secret.LineLimit)+1)
	if _, err := vault.NewMasterPassword(secret.TakeBytes(over)); !errors.Is(err, secret.ErrTooLarge) {
		t.Fatalf("over the limit: err = %v, want ErrTooLarge", err)
	}
	if !bytes.Equal(over, make([]byte, len(over))) {
		t.Fatal("a rejected Master Password must be wiped")
	}
}
