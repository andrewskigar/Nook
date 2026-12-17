package crypto_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func fastTestArgon2() vault.Argon2Params {
	return vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}
}

func TestEnvelope_WrapAndUnwrapMasterPasswordSlotRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(fastTestArgon2()))

	header, err := vault.NewHeader(now, rand.Reader)
	if err != nil {
		t.Fatalf("new header: %v", err)
	}
	vaultKey, err := vault.NewVaultKey(rand.Reader)
	if err != nil {
		t.Fatalf("new vault key: %v", err)
	}
	defer vaultKey.Zero()

	masterPw := vaulttest.MasterPassword("correct-horse-battery-staple")
	defer masterPw.Zero()

	slot, err := env.WrapMasterPasswordSlot(header, vaultKey, masterPw, "Master Password", now)
	if err != nil {
		t.Fatalf("wrap slot: %v", err)
	}

	if slot.Argon2 == nil || len(slot.Argon2.Salt) != vault.DefaultSaltLength {
		t.Fatalf("expected 16-byte random salt stored in slot, got %+v", slot.Argon2)
	}

	unwrapped, err := env.UnwrapMasterPasswordSlot(header, slot, masterPw)
	if err != nil {
		t.Fatalf("unwrap slot: %v", err)
	}
	defer unwrapped.Zero()

	if !bytes.Equal(unwrapped.CloneBytes(), vaultKey.CloneBytes()) {
		t.Fatal("expected unwrapped Vault Key to match original 256-bit Vault Key")
	}
}

func TestEnvelope_RejectsWrongPasswordCiphertextTamperingAndAADMismatch(t *testing.T) {
	now := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(fastTestArgon2()))

	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()
	masterPw := vaulttest.MasterPassword("my-strong-master-password")
	defer masterPw.Zero()

	slot, err := env.WrapMasterPasswordSlot(header, vaultKey, masterPw, "Master Password", now)
	if err != nil {
		t.Fatalf("wrap slot: %v", err)
	}

	wrongPw := vaulttest.MasterPassword("wrong-master-password")
	defer wrongPw.Zero()
	if _, err := env.UnwrapMasterPasswordSlot(header, slot, wrongPw); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for wrong password, got %v", err)
	}

	tamperedSlot := slot
	tamperedSlot.WrappedKey = append([]byte(nil), slot.WrappedKey...)
	tamperedSlot.WrappedKey[len(tamperedSlot.WrappedKey)-1] ^= 0xFF
	if _, err := env.UnwrapMasterPasswordSlot(header, tamperedSlot, masterPw); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for tampered ciphertext, got %v", err)
	}

	otherVaultID, _ := id.NewV7(now.Add(time.Second), rand.Reader)
	swappedHeader := header
	swappedHeader.ID = otherVaultID
	if _, err := env.UnwrapMasterPasswordSlot(swappedHeader, slot, masterPw); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when VaultID AAD does not match, got %v", err)
	}

	swappedSlot := slot
	swappedSlot.ID = otherVaultID
	if _, err := env.UnwrapMasterPasswordSlot(header, swappedSlot, masterPw); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when SlotID AAD does not match, got %v", err)
	}
}

func TestEnvelope_WrapAndUnwrapPasskeySlotAndRejectWrongPRFSecret(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader)

	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()
	slotID, _ := id.NewV7(now, rand.Reader)

	salt := make([]byte, vault.PasskeySaltLength)
	_, _ = rand.Read(salt)
	prfRaw := make([]byte, vault.PasskeySaltLength)
	_, _ = rand.Read(prfRaw)
	prfSecret := secret.NewBytes(prfRaw)
	defer prfSecret.Zero()

	params := vault.PasskeyParams{
		RPID:         vault.DefaultPasskeyRPID,
		CredentialID: []byte("fido2-cred-id-abc"),
		Salt:         salt,
	}

	slot, err := env.WrapPasskeySlot(header, vaultKey, slotID, "Windows Hello", params, prfSecret, now)
	if err != nil {
		t.Fatalf("WrapPasskeySlot failed: %v", err)
	}
	if slot.Kind != vault.SlotKindPasskey || slot.Label != "Windows Hello" {
		t.Fatalf("unexpected Passkey slot: %+v", slot)
	}

	unwrapped, err := env.UnwrapPasskeySlot(header, slot, prfSecret)
	if err != nil {
		t.Fatalf("UnwrapPasskeySlot failed: %v", err)
	}
	defer unwrapped.Zero()
	if !bytes.Equal(unwrapped.CloneBytes(), vaultKey.CloneBytes()) {
		t.Fatal("expected Passkey KeySlot to unwrap exact 256-bit Vault Key")
	}

	wrongPRF := secret.NewBytes(bytes.Repeat([]byte{0xAA}, vault.PasskeySaltLength))
	defer wrongPRF.Zero()
	if _, err := env.UnwrapPasskeySlot(header, slot, wrongPRF); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for wrong PRF secret, got %v", err)
	}

	// Changing CredentialID must fail AAD authentication!
	tamperedCredSlot := slot
	cpParams := *slot.Passkey
	cpParams.CredentialID = []byte("swapped-cred-id")
	tamperedCredSlot.Passkey = &cpParams
	if _, err := env.UnwrapPasskeySlot(header, tamperedCredSlot, prfSecret); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when CredentialID AAD is modified, got %v", err)
	}

	// Whitespace-padded RPID must be trimmed before AAD binding so WrapPasskeySlot and UnwrapPasskeySlot round-trip cleanly.
	paddedParams := params
	paddedParams.RPID = "  " + vault.DefaultPasskeyRPID + "  "
	paddedSlot, err := env.WrapPasskeySlot(header, vaultKey, slotID, "Padded Passkey", paddedParams, prfSecret, now)
	if err != nil {
		t.Fatalf("WrapPasskeySlot with padded RPID failed: %v", err)
	}
	if paddedSlot.Passkey.RPID != vault.DefaultPasskeyRPID {
		t.Fatalf("expected trimmed RPID %q, got %q", vault.DefaultPasskeyRPID, paddedSlot.Passkey.RPID)
	}
	unwrappedPadded, err := env.UnwrapPasskeySlot(header, paddedSlot, prfSecret)
	if err != nil {
		t.Fatalf("UnwrapPasskeySlot with trimmed RPID failed: %v", err)
	}
	defer unwrappedPadded.Zero()
	if !unwrappedPadded.Equal(vaultKey) {
		t.Fatal("expected unwrapped Vault Key from padded RPID slot to match original Vault Key")
	}

	// Invalid header format version and nil *Envelope receiver are rejected before KDF execution.
	badHeader := header
	badHeader.FormatVersion = 99
	if _, err := env.UnwrapPasskeySlot(badHeader, slot, prfSecret); err == nil {
		t.Fatal("expected error unwrapping Passkey slot with unsupported header format version")
	}
	var nilEnv *crypto.Envelope
	if _, err := nilEnv.WrapPasskeySlot(header, vaultKey, slotID, "PK", params, prfSecret, now); err == nil {
		t.Fatal("expected error on nil *Envelope.WrapPasskeySlot")
	}
	if _, err := nilEnv.OpenEntryCipher(header, vaultKey); err == nil {
		t.Fatal("expected error on nil *Envelope.OpenEntryCipher")
	}
}
