package app_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// authFixture is a Vault enrolled with a Master Password Key Slot ("master-pw-1") and one Passkey Key Slot ("Windows Hello").
type authFixture struct {
	path     string
	vaultID  string
	store    *sqlite.Store
	env      *crypto.Envelope
	passkeys *fakePasskeyProvider
	clk      *manualClock
	auth     *app.VaultKeyAuthenticator
}

func newAuthFixture(t *testing.T) *authFixture {
	t.Helper()
	f := &authFixture{
		path:  filepath.Join(t.TempDir(), "auth-vault.nook"),
		store: sqlite.NewStore(),
		env: crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
			MemoryKiB:   vault.MinArgon2MemoryKiB,
			Iterations:  1,
			Parallelism: 1,
		})),
		passkeys: newFakePasskeyProvider(),
		clk:      &manualClock{now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)},
	}
	initOut, err := app.NewInitVault(f.store, f.env, rand.Reader, f.clk, app.WithInitPasskey(f.env, f.passkeys)).
		Execute(t.Context(), app.InitVaultInput{
			Path:           f.path,
			MasterPassword: secret.NewString("master-pw-1"),
			EnrollPasskey:  true,
			PasskeyLabel:   "Windows Hello",
		})
	if err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	f.vaultID = initOut.VaultID.String()
	f.auth = app.NewVaultKeyAuthenticator(f.store, f.env, app.WithPasskeyAuthentication(f.env, f.passkeys))
	return f
}

func TestVaultKeyAuthenticator_MasterPasswordOpensItsKeySlotAndRejectsWrongOrEmptyPasswords(t *testing.T) {
	f := newAuthFixture(t)

	got, err := f.auth.Authenticate(t.Context(), f.path, app.MasterPasswordCredential{Password: secret.NewString("master-pw-1")})
	if err != nil {
		t.Fatalf("Authenticate with correct Master Password: %v", err)
	}
	defer got.Zero()
	if got.Header.ID.String() != f.vaultID {
		t.Fatalf("Header.ID = %s, want %s", got.Header.ID, f.vaultID)
	}
	if got.Matched.Kind != vault.SlotKindMasterPassword {
		t.Fatalf("Matched.Kind = %q, want master password slot", got.Matched.Kind)
	}
	if len(got.Slots) != 2 {
		t.Fatalf("len(Slots) = %d, want 2 (Master Password + Passkey)", len(got.Slots))
	}
	if got.VaultKey.Len() != vault.VaultKeyLength {
		t.Fatalf("VaultKey length = %d, want %d", got.VaultKey.Len(), vault.VaultKeyLength)
	}

	_, err = f.auth.Authenticate(t.Context(), f.path, app.MasterPasswordCredential{Password: secret.NewString("wrong-pw")})
	if !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("wrong Master Password: err = %v, want ErrInvalidUnlockCredential", err)
	}

	_, err = f.auth.Authenticate(t.Context(), f.path, app.MasterPasswordCredential{})
	if !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("empty Master Password: err = %v, want ErrEmptyMasterPassword", err)
	}
}

func TestVaultKeyAuthenticator_PasskeyRecoversTheSameVaultKeyAsTheMasterPassword(t *testing.T) {
	f := newAuthFixture(t)

	byPassword, err := f.auth.Authenticate(t.Context(), f.path, app.MasterPasswordCredential{Password: secret.NewString("master-pw-1")})
	if err != nil {
		t.Fatalf("Authenticate with Master Password: %v", err)
	}
	defer byPassword.Zero()

	byPasskey, err := f.auth.Authenticate(t.Context(), f.path, app.PasskeyCredential{})
	if err != nil {
		t.Fatalf("Authenticate with the only Passkey: %v", err)
	}
	defer byPasskey.Zero()

	if byPasskey.Matched.Kind != vault.SlotKindPasskey || byPasskey.Matched.Label != "Windows Hello" {
		t.Fatalf("Matched = %+v, want the Windows Hello Passkey Key Slot", byPasskey.Matched.Summary())
	}
	if !bytes.Equal(byPassword.VaultKey.CloneBytes(), byPasskey.VaultKey.CloneBytes()) {
		t.Fatal("Master Password and Passkey Key Slots must wrap the same Vault Key")
	}
}

func TestVaultKeyAuthenticator_PasskeySelectionAndFailures(t *testing.T) {
	f := newAuthFixture(t)
	addPasskey := app.NewAddPasskeySlot(f.auth, f.store, f.env, f.passkeys, rand.Reader, f.clk)
	if _, err := addPasskey.Execute(t.Context(), app.AddPasskeySlotInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("master-pw-1")},
		Label:      "YubiKey 5C",
	}); err != nil {
		t.Fatalf("enroll second Passkey: %v", err)
	}

	t.Run("several Passkeys and no selector is ambiguous", func(t *testing.T) {
		_, err := f.auth.Authenticate(t.Context(), f.path, app.PasskeyCredential{})
		if _, ok := errors.AsType[*vault.AmbiguousKeySlotError](err); !ok {
			t.Fatalf("err = %v, want *vault.AmbiguousKeySlotError", err)
		}
	})

	t.Run("selector picks the named Passkey Key Slot", func(t *testing.T) {
		got, err := f.auth.Authenticate(t.Context(), f.path, app.PasskeyCredential{Selector: "YubiKey 5C"})
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		defer got.Zero()
		if got.Matched.Label != "YubiKey 5C" {
			t.Fatalf("Matched.Label = %q, want YubiKey 5C", got.Matched.Label)
		}
	})

	t.Run("unknown selector", func(t *testing.T) {
		_, err := f.auth.Authenticate(t.Context(), f.path, app.PasskeyCredential{Selector: "Pixel"})
		if !errors.Is(err, vault.ErrKeySlotNotFound) {
			t.Fatalf("err = %v, want ErrKeySlotNotFound", err)
		}
	})

	t.Run("selector naming the Master Password Key Slot is not a Passkey", func(t *testing.T) {
		_, err := f.auth.Authenticate(t.Context(), f.path, app.PasskeyCredential{Selector: vault.DefaultPasswordSlotLabel})
		if !errors.Is(err, vault.ErrKeySlotNotFound) {
			t.Fatalf("err = %v, want ErrKeySlotNotFound", err)
		}
	})

	t.Run("wrong PRF output", func(t *testing.T) {
		f.passkeys.corruptPRF = true
		defer func() { f.passkeys.corruptPRF = false }()
		_, err := f.auth.Authenticate(t.Context(), f.path, app.PasskeyCredential{Selector: "Windows Hello"})
		if !errors.Is(err, app.ErrInvalidUnlockCredential) {
			t.Fatalf("err = %v, want ErrInvalidUnlockCredential", err)
		}
	})

	t.Run("Passkey support not configured", func(t *testing.T) {
		passwordOnly := app.NewVaultKeyAuthenticator(f.store, f.env)
		_, err := passwordOnly.Authenticate(t.Context(), f.path, app.PasskeyCredential{Selector: "Windows Hello"})
		if err == nil || errors.Is(err, app.ErrInvalidUnlockCredential) {
			t.Fatalf("err = %v, want a configuration error distinct from ErrInvalidUnlockCredential", err)
		}
	})
}

func TestVaultKeyAuthenticator_CredentialWithNoKeySlotOfItsKind(t *testing.T) {
	f := newAuthFixture(t)

	// Revoke the Master Password Key Slot, leaving only the Passkey.
	opened, err := f.auth.Authenticate(t.Context(), f.path, app.PasskeyCredential{})
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	cipher, err := f.env.NewEntryCipher(opened.Header, opened.VaultKey)
	opened.Zero()
	if err != nil {
		t.Fatalf("NewEntryCipher: %v", err)
	}
	sess, err := f.store.OpenSession(t.Context(), f.path, cipher)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	for _, s := range opened.Slots {
		if s.Kind == vault.SlotKindMasterPassword {
			if err := sess.RemoveKeySlot(t.Context(), s.ID); err != nil {
				t.Fatalf("RemoveKeySlot: %v", err)
			}
		}
	}
	_ = sess.Close()

	_, err = f.auth.Authenticate(t.Context(), f.path, app.MasterPasswordCredential{Password: secret.NewString("master-pw-1")})
	if !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("err = %v, want ErrInvalidUnlockCredential", err)
	}
}

func TestVaultKeyAuthenticator_RejectsMissingCredentialAndPathBeforeReadingTheVault(t *testing.T) {
	f := newAuthFixture(t)

	if _, err := f.auth.Authenticate(t.Context(), f.path, nil); !errors.Is(err, app.ErrMissingUnlockCredential) {
		t.Fatalf("nil credential: err = %v, want ErrMissingUnlockCredential", err)
	}
	if _, err := f.auth.Authenticate(t.Context(), "  ", app.PasskeyCredential{}); err == nil {
		t.Fatal("blank path: want error")
	}
	missing := filepath.Join(t.TempDir(), "absent.nook")
	if _, err := f.auth.Authenticate(t.Context(), missing, app.PasskeyCredential{}); !errors.Is(err, sqlite.ErrVaultNotFound) {
		t.Fatalf("absent vault: err = %v, want ErrVaultNotFound", err)
	}
}

func TestChangeMasterPassword_ViaPasskeyKeepsTheReplacedMasterPasswordSlotLabel(t *testing.T) {
	f := newAuthFixture(t)
	changePw := app.NewChangeMasterPassword(f.auth, f.store, f.env, f.clk)

	if _, err := changePw.Execute(t.Context(), app.ChangeMasterPasswordInput{
		Path:              f.path,
		Credential:        app.MasterPasswordCredential{Password: secret.NewString("master-pw-1")},
		NewMasterPassword: secret.NewString("master-pw-2"),
		Label:             "Work laptop",
	}); err != nil {
		t.Fatalf("rotate with Master Password and a label: %v", err)
	}

	out, err := changePw.Execute(t.Context(), app.ChangeMasterPasswordInput{
		Path:              f.path,
		Credential:        app.PasskeyCredential{},
		NewMasterPassword: secret.NewString("master-pw-3"),
	})
	if err != nil {
		t.Fatalf("rotate with Passkey and no label: %v", err)
	}
	if out.KeySlot.Label != "Work laptop" {
		t.Fatalf("rotated slot label = %q, want the replaced slot's label %q", out.KeySlot.Label, "Work laptop")
	}
}
