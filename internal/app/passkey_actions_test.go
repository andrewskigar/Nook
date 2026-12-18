package app_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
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

type fakePasskeyProvider struct {
	counter     int
	deviceSeeds map[string][]byte
	corruptPRF  bool
}

func newFakePasskeyProvider() *fakePasskeyProvider {
	return &fakePasskeyProvider{
		deviceSeeds: make(map[string][]byte),
	}
}

func (f *fakePasskeyProvider) Enroll(_ context.Context, req app.PasskeyRegistration) (app.PasskeyEnrollment, error) {
	f.counter++
	credID := []byte(fmt.Sprintf("fake-fido2-cred-%d", f.counter))
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	f.deviceSeeds[string(credID)] = seed

	prf := computeHMACPRF(seed, req.Salt)
	return app.PasskeyEnrollment{
		CredentialID: credID,
		PRFSecret:    secret.TakeBytes(prf),
	}, nil
}

func (f *fakePasskeyProvider) AssertPRF(_ context.Context, req app.PasskeyAssertion) (*secret.Bytes, error) {
	seed, ok := f.deviceSeeds[string(req.CredentialID)]
	if !ok {
		return nil, errors.New("unknown passkey credential ID")
	}
	prf := computeHMACPRF(seed, req.Salt)
	if f.corruptPRF {
		prf[0] ^= 0xFF
	}
	return secret.TakeBytes(prf), nil
}

func computeHMACPRF(seed, salt []byte) []byte {
	mac := hmac.New(sha256.New, seed)
	mac.Write(salt)
	return mac.Sum(nil)
}

func TestPasskeyActions_InitWithPasskeyMultiPasskeySelectionRevocationLockoutAndWrongPRF(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC)
	clk := &manualClock{now: t0}

	store := vaultfile.NewStore(rand.Reader)
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	passkeys := newFakePasskeyProvider()
	nook := app.New(app.Config{
		Store:    store,
		Crypto:   env,
		Passkeys: passkeys,
		Clock:    clk,
	})

	vaultPath := filepath.Join(t.TempDir(), "passkey-vault.nook")

	// 1. InitVault with --with-passkey creates both Master Password KeySlot and initial Passkey KeySlot!
	initOut, err := nook.InitVault(ctx, app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: vaulttest.MasterPassword("master-pw-1"),
		EnrollPasskey:  true,
		PasskeyLabel:   "Windows Hello",
	})
	if err != nil {
		t.Fatalf("InitVault --with-passkey failed: %v", err)
	}
	if initOut.PasskeySlotID == nil || initOut.PasskeySlotID.IsZero() {
		t.Fatalf("expected non-zero PasskeySlotID in InitVaultOutput: %+v", initOut)
	}

	// Add an Entry while unlocked via Master Password.
	pwSess, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: vaulttest.MasterPassword("master-pw-1")},
	})
	if err != nil {
		t.Fatalf("UnlockVault via Master Password: %v", err)
	}
	if _, err := pwSess.AddEntry(ctx, app.AddEntryInput{
		Title:    "GitHub",
		Username: "andrew",
		Secret:   &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("shared-vault-secret-99")}},
	}); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	_ = pwSess.Close()

	// 2. Unlock via Passkey (single Passkey enrolled -> auto-selected!) and verify identical Entry decrypts!
	pkSess, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
	})
	if err != nil {
		t.Fatalf("UnlockVault via single Passkey failed: %v", err)
	}
	got, err := pkSess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub"})
	if err != nil {
		t.Fatalf("GetEntry via Passkey session failed: %v", err)
	}
	if reveal(t, got, "password") != "shared-vault-secret-99" {
		t.Fatal("expected Passkey unlock to decrypt identical Entry Secret")
	}
	got.Zero()
	_ = pkSess.Close()

	// 3. Wrong PRF secret output from authenticator must fail cleanly with ErrInvalidUnlockCredential!
	passkeys.corruptPRF = true
	if _, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected ErrInvalidUnlockCredential on wrong PRF output, got %v", err)
	}
	passkeys.corruptPRF = false

	// 4. Enroll a second Passkey ("YubiKey 5C") while authenticating via the first Passkey!
	clk.now = t0.Add(5 * time.Minute)
	secondPK, err := nook.AddPasskeySlot(ctx, app.AddPasskeySlotInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
		Label:      "YubiKey 5C",
	})
	if err != nil {
		t.Fatalf("AddPasskeySlot second Passkey failed: %v", err)
	}

	// With 2 Passkeys enrolled, unlocking with a PasskeyCredential and no Selector returns AmbiguousKeySlotError;
	// specifying a Selector by label or ShortID unlocks cleanly!
	_, err = nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
	})
	if ambSlotErr, ok := errors.AsType[*vault.AmbiguousKeySlotError](err); !ok || len(ambSlotErr.Matches) != 2 {
		t.Fatalf("expected AmbiguousKeySlotError when 2 Passkey slots exist without selector, got %v", err)
	}

	yubiSess, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{Selector: "yubikey 5c"},
	})
	if err != nil {
		t.Fatalf("UnlockVault with Passkey Selector failed: %v", err)
	}

	// 5. Revoke "Windows Hello", then revoke "Master Password", leaving ONLY "YubiKey 5C":
	//    - revoked "Windows Hello" and revoked "Master Password" both fail unlock,
	//    - attempting to remove "YubiKey 5C" (now the last remaining Key Slot!) fails with ErrLastKeySlot!
	if _, err := yubiSess.RemoveKeySlot(ctx, app.RemoveKeySlotInput{Selector: "Windows Hello"}); err != nil {
		t.Fatalf("RemoveKeySlot Windows Hello failed: %v", err)
	}
	if _, err := nook.UnlockVault(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{Selector: "Windows Hello"},
	}); err == nil {
		t.Fatal("expected revoked Windows Hello Passkey slot to fail unlock")
	}

	if _, err := yubiSess.RemoveKeySlot(ctx, app.RemoveKeySlotInput{Selector: initOut.KeySlotID.String()}); err != nil {
		t.Fatalf("RemoveKeySlot Master Password failed: %v", err)
	}
	if _, err := yubiSess.RemoveKeySlot(ctx, app.RemoveKeySlotInput{Selector: secondPK.ShortID()}); !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("expected ErrLastKeySlot removing sole remaining Passkey slot, got %v", err)
	}
	_ = yubiSess.Close()

	// InitVault --with-passkey on an existing Vault path must fail BEFORE enrolling a new Passkey on the authenticator.
	beforeEnrollCount := passkeys.counter
	if _, err := nook.InitVault(ctx, app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: vaulttest.MasterPassword("master-pw-dup"),
		EnrollPasskey:  true,
		PasskeyLabel:   "Should Not Enroll",
	}); !errors.Is(err, vault.ErrVaultAlreadyExists) {
		t.Fatalf("InitVault --with-passkey on existing vault: err = %v, want ErrVaultAlreadyExists", err)
	}
	if passkeys.counter != beforeEnrollCount {
		t.Fatalf("PasskeyProvider.Enroll was called %d time(s) for an already-existing Vault path", passkeys.counter-beforeEnrollCount)
	}
}
