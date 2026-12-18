package app_test

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/vaultfile"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

// authFixture is a Vault enrolled with a Master Password Key Slot ("master-pw-1") and one Passkey Key Slot ("Windows Hello").
type authFixture struct {
	path     string
	store    *vaultfile.Store
	env      *crypto.Envelope
	passkeys *fakePasskeyProvider
	clk      *manualClock
	nook     *app.Nook
}

func newAuthFixture(t *testing.T) *authFixture {
	t.Helper()
	f := &authFixture{
		path:  filepath.Join(t.TempDir(), "auth-vault.nook"),
		store: vaultfile.NewStore(rand.Reader),
		env: crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
			MemoryKiB:   vault.MinArgon2MemoryKiB,
			Iterations:  1,
			Parallelism: 1,
		})),
		passkeys: newFakePasskeyProvider(),
		clk:      &manualClock{now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)},
	}
	f.nook = app.New(app.Config{
		Store:    f.store,
		Crypto:   f.env,
		Passkeys: f.passkeys,
		Clock:    f.clk,
	})
	if _, err := f.nook.InitVault(t.Context(), app.InitVaultInput{
		Path:           f.path,
		MasterPassword: vaulttest.MasterPassword("master-pw-1"),
		EnrollPasskey:  true,
		PasskeyLabel:   "Windows Hello",
	}); err != nil {
		t.Fatalf("InitVault: %v", err)
	}
	return f
}

func TestUnlockVault_MasterPasswordOpensVaultAndRejectsWrongOrEmptyPasswords(t *testing.T) {
	f := newAuthFixture(t)

	sess, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-pw-1")},
	})
	if err != nil {
		t.Fatalf("UnlockVault with correct Master Password: %v", err)
	}
	defer func() { _ = sess.Close() }()

	slots, err := sess.ListKeySlots(t.Context())
	if err != nil {
		t.Fatalf("ListKeySlots: %v", err)
	}
	if len(slots) != 2 {
		t.Fatalf("len(slots) = %d, want 2 (Master Password + Passkey)", len(slots))
	}

	_, err = f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("wrong-pw")},
	})
	if !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("wrong Master Password: err = %v, want ErrInvalidUnlockCredential", err)
	}

	_, err = f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{},
	})
	if !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("empty Master Password: err = %v, want ErrEmptyMasterPassword", err)
	}
}

func TestUnlockVault_PasskeyRecoversSameVaultKeyAsMasterPassword(t *testing.T) {
	f := newAuthFixture(t)

	byPassword, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-pw-1")},
	})
	if err != nil {
		t.Fatalf("UnlockVault with Master Password: %v", err)
	}
	if _, err := byPassword.AddEntry(t.Context(), app.AddEntryInput{
		Title:  "Shared",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("same-vault-key")}},
	}); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	_ = byPassword.Close()

	byPasskey, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.PasskeyCredential{},
	})
	if err != nil {
		t.Fatalf("UnlockVault with the only Passkey: %v", err)
	}
	defer func() { _ = byPasskey.Close() }()

	ent, err := byPasskey.GetEntry(t.Context(), app.GetEntryInput{Selector: "Shared"})
	if err != nil {
		t.Fatalf("GetEntry via Passkey session: %v", err)
	}
	defer ent.Zero()
	if reveal(t, ent, "password") != "same-vault-key" {
		t.Fatal("Master Password and Passkey Key Slots must wrap the same Vault Key")
	}
}

func TestUnlockVault_PasskeySelectionAndFailures(t *testing.T) {
	f := newAuthFixture(t)
	if _, err := f.nook.AddPasskeySlot(t.Context(), app.AddPasskeySlotInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-pw-1")},
		Label:      "YubiKey 5C",
	}); err != nil {
		t.Fatalf("enroll second Passkey: %v", err)
	}

	t.Run("several Passkeys and no selector is ambiguous", func(t *testing.T) {
		_, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
			Path:       f.path,
			Credential: app.PasskeyCredential{},
		})
		if _, ok := errors.AsType[*vault.AmbiguousKeySlotError](err); !ok {
			t.Fatalf("err = %v, want *vault.AmbiguousKeySlotError", err)
		}
	})

	t.Run("selector picks the named Passkey Key Slot", func(t *testing.T) {
		sess, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
			Path:       f.path,
			Credential: app.PasskeyCredential{Selector: "YubiKey 5C"},
		})
		if err != nil {
			t.Fatalf("UnlockVault: %v", err)
		}
		_ = sess.Close()
	})

	t.Run("unknown selector", func(t *testing.T) {
		_, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
			Path:       f.path,
			Credential: app.PasskeyCredential{Selector: "Pixel"},
		})
		if !errors.Is(err, vault.ErrKeySlotNotFound) {
			t.Fatalf("err = %v, want ErrKeySlotNotFound", err)
		}
	})

	t.Run("selector naming the Master Password Key Slot is not a Passkey", func(t *testing.T) {
		_, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
			Path:       f.path,
			Credential: app.PasskeyCredential{Selector: vault.DefaultPasswordSlotLabel},
		})
		if !errors.Is(err, vault.ErrKeySlotNotFound) {
			t.Fatalf("err = %v, want ErrKeySlotNotFound", err)
		}
	})

	t.Run("wrong PRF output", func(t *testing.T) {
		f.passkeys.corruptPRF = true
		defer func() { f.passkeys.corruptPRF = false }()
		_, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
			Path:       f.path,
			Credential: app.PasskeyCredential{Selector: "Windows Hello"},
		})
		if !errors.Is(err, app.ErrInvalidUnlockCredential) {
			t.Fatalf("err = %v, want ErrInvalidUnlockCredential", err)
		}
	})

	t.Run("Passkey support not configured", func(t *testing.T) {
		passwordOnly := app.New(app.Config{Store: f.store, Crypto: f.env})
		_, err := passwordOnly.UnlockVault(t.Context(), app.UnlockVaultInput{
			Path:       f.path,
			Credential: app.PasskeyCredential{Selector: "Windows Hello"},
		})
		if err == nil || errors.Is(err, app.ErrInvalidUnlockCredential) {
			t.Fatalf("err = %v, want a configuration error distinct from ErrInvalidUnlockCredential", err)
		}
	})
}

func TestUnlockVault_CredentialWithNoKeySlotOfItsKind(t *testing.T) {
	f := newAuthFixture(t)

	// Revoke the Master Password Key Slot, leaving only the Passkey.
	sess, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.PasskeyCredential{},
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	if _, err := sess.RemoveKeySlot(t.Context(), app.RemoveKeySlotInput{Selector: vault.DefaultPasswordSlotLabel}); err != nil {
		t.Fatalf("RemoveKeySlot: %v", err)
	}
	_ = sess.Close()

	_, err = f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-pw-1")},
	})
	if !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("err = %v, want ErrInvalidUnlockCredential", err)
	}
}

func TestUnlockVault_RejectsMissingCredentialAndPathBeforeReadingTheVault(t *testing.T) {
	f := newAuthFixture(t)

	if _, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{Path: f.path}); !errors.Is(err, app.ErrMissingUnlockCredential) {
		t.Fatalf("nil credential: err = %v, want ErrMissingUnlockCredential", err)
	}
	if _, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{Path: "  ", Credential: app.PasskeyCredential{}}); err == nil {
		t.Fatal("blank path: want error")
	}
	missing := filepath.Join(t.TempDir(), "absent.nook")
	if _, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{Path: missing, Credential: app.PasskeyCredential{}}); !errors.Is(err, vaultfile.ErrVaultNotFound) {
		t.Fatalf("absent vault: err = %v, want ErrVaultNotFound", err)
	}
}

func TestChangeMasterPassword_ViaPasskeyKeepsTheReplacedMasterPasswordSlotLabel(t *testing.T) {
	f := newAuthFixture(t)

	if _, err := f.nook.ChangeMasterPassword(t.Context(), app.ChangeMasterPasswordInput{
		Path:              f.path,
		Credential:        app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-pw-1")},
		NewMasterPassword: vaulttest.MasterPassword("master-pw-2"),
		Label:             "Work laptop",
	}); err != nil {
		t.Fatalf("rotate with Master Password and a label: %v", err)
	}

	out, err := f.nook.ChangeMasterPassword(t.Context(), app.ChangeMasterPasswordInput{
		Path:              f.path,
		Credential:        app.PasskeyCredential{},
		NewMasterPassword: vaulttest.MasterPassword("master-pw-3"),
	})
	if err != nil {
		t.Fatalf("rotate with Passkey and no label: %v", err)
	}
	if out.KeySlot.Label != "Work laptop" {
		t.Fatalf("rotated slot label = %q, want the replaced slot's label %q", out.KeySlot.Label, "Work laptop")
	}
}

func TestInitVaultAndChangeMasterPassword_AdviseWhenMasterPasswordIsShort(t *testing.T) {
	for password, wantShort := range map[string]bool{"short-pw": true, "long-enough-password": false} {
		nook, _, _ := newTestNook(time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC))
		path := filepath.Join(t.TempDir(), "v.nook")
		created, err := nook.InitVault(t.Context(), app.InitVaultInput{Path: path, MasterPassword: vaulttest.MasterPassword(password)})
		if err != nil || created.ShortMasterPassword != wantShort {
			t.Errorf("InitVault(%q): short = %v, err = %v, want %v", password, created.ShortMasterPassword, err, wantShort)
		}
		changed, err := nook.ChangeMasterPassword(t.Context(), app.ChangeMasterPasswordInput{
			Path:              path,
			Credential:        app.MasterPasswordCredential{Password: vaulttest.MasterPassword(password)},
			NewMasterPassword: vaulttest.MasterPassword(password),
		})
		if err != nil || changed.ShortMasterPassword != wantShort {
			t.Errorf("ChangeMasterPassword(%q): short = %v, err = %v, want %v", password, changed.ShortMasterPassword, err, wantShort)
		}
	}
}

func TestChangeMasterPassword_WipedNewPasswordLeavesTheVaultUnchanged(t *testing.T) {
	f := newAuthFixture(t)
	wiped := vaulttest.MasterPassword("master-pw-2")
	wiped.Zero()
	if _, err := f.nook.ChangeMasterPassword(t.Context(), app.ChangeMasterPasswordInput{
		Path:              f.path,
		Credential:        app.PasskeyCredential{},
		NewMasterPassword: wiped,
	}); !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("err = %v, want ErrEmptyMasterPassword", err)
	}
	sess, err := f.nook.UnlockVault(t.Context(), app.UnlockVaultInput{
		Path:       f.path,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-pw-1")},
	})
	if err != nil {
		t.Fatalf("the old Master Password must still work: %v", err)
	}
	_ = sess.Close()
}
