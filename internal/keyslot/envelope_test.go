package keyslot_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
	"github.com/andrewskigar/nook/internal/keyslot"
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
	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(fastTestArgon2()))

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
	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(fastTestArgon2()))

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
	if _, err := env.UnwrapMasterPasswordSlot(header, slot, wrongPw); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for wrong password, got %v", err)
	}

	tamperedSlot := slot
	tamperedSlot.WrappedKey = append([]byte(nil), slot.WrappedKey...)
	tamperedSlot.WrappedKey[len(tamperedSlot.WrappedKey)-1] ^= 0xFF
	if _, err := env.UnwrapMasterPasswordSlot(header, tamperedSlot, masterPw); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for tampered ciphertext, got %v", err)
	}

	otherVaultID, _ := id.NewV7(now.Add(time.Second), rand.Reader)
	swappedHeader := header
	swappedHeader.ID = otherVaultID
	if _, err := env.UnwrapMasterPasswordSlot(swappedHeader, slot, masterPw); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when VaultID AAD does not match, got %v", err)
	}

	swappedSlot := slot
	swappedSlot.ID = otherVaultID
	if _, err := env.UnwrapMasterPasswordSlot(header, swappedSlot, masterPw); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when SlotID AAD does not match, got %v", err)
	}
}

func TestEnvelope_WrapAndUnwrapPasskeySlotAndRejectWrongPRFSecret(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	env := keyslot.NewEnvelope(rand.Reader)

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
	if _, err := env.UnwrapPasskeySlot(header, slot, wrongPRF); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed for wrong PRF secret, got %v", err)
	}

	// Changing CredentialID must fail AAD authentication!
	tamperedCredSlot := slot
	cpParams := *slot.Passkey
	cpParams.CredentialID = []byte("swapped-cred-id")
	tamperedCredSlot.Passkey = &cpParams
	if _, err := env.UnwrapPasskeySlot(header, tamperedCredSlot, prfSecret); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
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
	var nilEnv *keyslot.Envelope
	if _, err := nilEnv.WrapPasskeySlot(header, vaultKey, slotID, "PK", params, prfSecret, now); err == nil {
		t.Fatal("expected error on nil *Envelope.WrapPasskeySlot")
	}
}

func TestEnvelope_WrapAndUnwrapValidationGuards(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := keyslot.NewEnvelope(rand.Reader, keyslot.WithArgon2Params(vault.Argon2Params{
		MemoryKiB:   vault.MinArgon2MemoryKiB,
		Iterations:  1,
		Parallelism: 1,
	}))
	header, _ := vault.NewHeader(now, rand.Reader)
	vk, _ := vault.NewVaultKey(rand.Reader)
	defer vk.Zero()
	slotID, _ := id.NewV7(now, rand.Reader)

	pkParams := vault.PasskeyParams{
		RPID:         vault.DefaultPasskeyRPID,
		CredentialID: []byte("cred-1"),
		Salt:         make([]byte, vault.PasskeySaltLength),
	}
	prf := secret.NewBytes(make([]byte, 32))
	defer prf.Zero()

	// WrapMasterPasswordSlot guards.
	if _, err := keyslot.NewEnvelope(nil).WrapMasterPasswordSlot(header, vk, vaulttest.MasterPassword("pw"), "L", now); err == nil {
		t.Fatal("expected error with nil entropy")
	}
	if _, err := env.WrapMasterPasswordSlot(header, vk, vault.MasterPassword{}, "L", now); !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("empty password: err = %v, want ErrEmptyMasterPassword", err)
	}
	if _, err := env.WrapMasterPasswordSlot(header, secret.NewString("short"), vaulttest.MasterPassword("pw"), "L", now); !errors.Is(err, vault.ErrInvalidVaultKey) {
		t.Fatalf("short vault key: err = %v, want ErrInvalidVaultKey", err)
	}

	pwSlot, err := env.WrapMasterPasswordSlot(header, vk, vaulttest.MasterPassword("pw"), "L", now)
	if err != nil {
		t.Fatal(err)
	}
	pkSlot, err := env.WrapPasskeySlot(header, vk, slotID, "PK", pkParams, prf, now)
	if err != nil {
		t.Fatal(err)
	}

	// WrapPasskeySlot guards.
	if _, err := keyslot.NewEnvelope(nil).WrapPasskeySlot(header, vk, slotID, "PK", pkParams, prf, now); err == nil {
		t.Fatal("expected error with nil entropy")
	}
	if _, err := env.WrapPasskeySlot(header, secret.NewString("short"), slotID, "PK", pkParams, prf, now); !errors.Is(err, vault.ErrInvalidVaultKey) {
		t.Fatalf("short vault key: err = %v, want ErrInvalidVaultKey", err)
	}
	if _, err := env.WrapPasskeySlot(header, vk, slotID, "PK", pkParams, secret.NewString("short-prf"), now); err == nil {
		t.Fatal("expected error with short PRF secret")
	}

	// A wiped Master Password neither creates nor opens a Key Slot.
	wiped := vaulttest.MasterPassword("pw")
	wiped.Zero()
	if _, err := env.WrapMasterPasswordSlot(header, vk, wiped, "L", now); !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("wrap with wiped password: err = %v, want ErrEmptyMasterPassword", err)
	}
	if _, err := env.UnwrapMasterPasswordSlot(header, pwSlot, wiped); !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("unwrap with wiped password: err = %v, want ErrEmptyMasterPassword", err)
	}

	// UnwrapMasterPasswordSlot & UnwrapPasskeySlot wrong-kind & wrong-header AAD guards.
	if _, err := env.UnwrapMasterPasswordSlot(header, pkSlot, vaulttest.MasterPassword("pw")); !errors.Is(err, vault.ErrInvalidKeySlot) {
		t.Fatalf("UnwrapMasterPasswordSlot on passkey slot: err = %v, want ErrInvalidKeySlot", err)
	}
	if _, err := env.UnwrapPasskeySlot(header, pwSlot, prf); !errors.Is(err, vault.ErrInvalidKeySlot) {
		t.Fatalf("UnwrapPasskeySlot on password slot: err = %v, want ErrInvalidKeySlot", err)
	}
	if _, err := env.UnwrapPasskeySlot(header, pkSlot, secret.NewString("short-prf")); err == nil {
		t.Fatal("expected error unwrapping passkey slot with short PRF")
	}
	otherHeader, _ := vault.NewHeader(now.Add(time.Minute), rand.Reader)
	if _, err := env.UnwrapMasterPasswordSlot(otherHeader, pwSlot, vaulttest.MasterPassword("pw")); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
		t.Fatalf("wrong header AAD password unwrap: err = %v, want ErrAuthenticationFailed", err)
	}
	if _, err := env.UnwrapPasskeySlot(otherHeader, pkSlot, prf); !errors.Is(err, keyslot.ErrAuthenticationFailed) {
		t.Fatalf("wrong header AAD passkey unwrap: err = %v, want ErrAuthenticationFailed", err)
	}
}
