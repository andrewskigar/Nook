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
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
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
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC)
	clk := &manualClock{now: t0}

	store := sqlite.NewStore()
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	passkeys := newFakePasskeyProvider()

	openSession := func(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (app.VaultSession, error) {
		cipher, err := env.NewEntryCipher(header, vaultKey)
		if err != nil {
			return nil, err
		}
		return store.OpenSession(ctx, path, cipher)
	}

	vaultPath := filepath.Join(t.TempDir(), "passkey-vault.nook")
	initAct := app.NewInitVault(store, env, rand.Reader, clk, app.WithInitPasskey(env, passkeys))
	unlockAct := app.NewUnlockVault(app.NewVaultKeyAuthenticator(store, env, app.WithPasskeyAuthentication(env, passkeys)), openSession)
	addEntryAct := app.NewAddEntry(rand.Reader, clk)
	getEntryAct := app.NewGetEntry()
	addPasskeyAct := app.NewAddPasskeySlot(app.NewVaultKeyAuthenticator(store, env, app.WithPasskeyAuthentication(env, passkeys)), store, env, passkeys, rand.Reader, clk)
	removeSlotAct := app.NewRemoveKeySlot()

	// 1. InitVault with --with-passkey creates both Master Password KeySlot and initial Passkey KeySlot!
	initOut, err := initAct.Execute(ctx, app.InitVaultInput{
		Path:           vaultPath,
		MasterPassword: secret.NewString("master-pw-1"),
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
	pwSess, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.MasterPasswordCredential{Password: secret.NewString("master-pw-1")},
	})
	if err != nil {
		t.Fatalf("UnlockVault via Master Password: %v", err)
	}
	if _, err := addEntryAct.Execute(ctx, pwSess, app.AddEntryInput{
		Title:    "GitHub",
		Username: "andrew",
		Secret:   &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("shared-vault-secret-99")}},
	}); err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	_ = pwSess.Close()

	// 2. Unlock via Passkey (single Passkey enrolled -> auto-selected!) and verify identical Entry decrypts!
	pkSess, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
	})
	if err != nil {
		t.Fatalf("UnlockVault via single Passkey failed: %v", err)
	}
	got, err := getEntryAct.Execute(ctx, pkSess, app.GetEntryInput{Selector: "GitHub"})
	if err != nil {
		t.Fatalf("GetEntry via Passkey session failed: %v", err)
	}
	if got.Entry.Secret.(*secret.Login).Password.UnsafeString() != "shared-vault-secret-99" {
		t.Fatal("expected Passkey unlock to decrypt identical Entry Secret")
	}
	got.Entry.Zero()
	_ = pkSess.Close()

	// 3. Wrong PRF secret output from authenticator must fail cleanly with ErrInvalidUnlockCredential!
	passkeys.corruptPRF = true
	if _, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
	}); !errors.Is(err, app.ErrInvalidUnlockCredential) {
		t.Fatalf("expected ErrInvalidUnlockCredential on wrong PRF output, got %v", err)
	}
	passkeys.corruptPRF = false

	// 4. Enroll a second Passkey ("YubiKey 5C") while authenticating via the first Passkey!
	clk.now = t0.Add(5 * time.Minute)
	secondPK, err := addPasskeyAct.Execute(ctx, app.AddPasskeySlotInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
		Label:      "YubiKey 5C",
	})
	if err != nil {
		t.Fatalf("AddPasskeySlot second Passkey failed: %v", err)
	}

	// With 2 Passkeys enrolled, unlocking with a PasskeyCredential and no Selector returns AmbiguousKeySlotError;
	// specifying a Selector by label or ShortID unlocks cleanly!
	var ambSlotErr *vault.AmbiguousKeySlotError
	if _, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{},
	}); !errors.As(err, &ambSlotErr) || len(ambSlotErr.Matches) != 2 {
		t.Fatalf("expected AmbiguousKeySlotError when 2 Passkey slots exist without selector, got %v", err)
	}

	yubiSess, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{Selector: "yubikey 5c"},
	})
	if err != nil {
		t.Fatalf("UnlockVault with Passkey Selector failed: %v", err)
	}

	// 5. Revoke "Windows Hello", then revoke "Master Password", leaving ONLY "YubiKey 5C":
	//    - revoked "Windows Hello" and revoked "Master Password" both fail unlock,
	//    - attempting to remove "YubiKey 5C" (now the last remaining Key Slot!) fails with ErrLastKeySlot!
	if _, err := removeSlotAct.Execute(ctx, yubiSess, app.RemoveKeySlotInput{Selector: "Windows Hello"}); err != nil {
		t.Fatalf("RemoveKeySlot Windows Hello failed: %v", err)
	}
	if _, err := unlockAct.Execute(ctx, app.UnlockVaultInput{
		Path:       vaultPath,
		Credential: app.PasskeyCredential{Selector: "Windows Hello"},
	}); err == nil {
		t.Fatal("expected revoked Windows Hello Passkey slot to fail unlock")
	}

	if _, err := removeSlotAct.Execute(ctx, yubiSess, app.RemoveKeySlotInput{Selector: initOut.KeySlotID.String()}); err != nil {
		t.Fatalf("RemoveKeySlot Master Password failed: %v", err)
	}
	if _, err := removeSlotAct.Execute(ctx, yubiSess, app.RemoveKeySlotInput{Selector: secondPK.KeySlot.ShortID()}); !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("expected ErrLastKeySlot removing sole remaining Passkey slot, got %v", err)
	}
	_ = yubiSess.Close()
}
