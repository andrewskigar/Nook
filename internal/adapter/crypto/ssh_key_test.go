package crypto_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func TestSSHKeyCodec_GenerationParsingAndErrors(t *testing.T) {
	codec := crypto.NewSSHKeyCodec(rand.Reader)

	// Generate Ed25519 with comment and passphrase, then re-parse.
	priv, pub, fp, err := codec.GenerateEd25519("ops@prod", secret.NewString("k-pass"))
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	defer priv.Zero()
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || !strings.HasSuffix(pub, " ops@prod") || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("unexpected generated pub=%q fp=%q", pub, fp)
	}

	parsedPub, parsedFP, err := codec.ParsePrivateKey(priv, secret.NewString("k-pass"))
	if err != nil {
		t.Fatalf("ParsePrivateKey encrypted Ed25519: %v", err)
	}
	if parsedFP != fp || !strings.HasPrefix(parsedPub, "ssh-ed25519 ") {
		t.Fatalf("parsed pub=%q fp=%q want fp=%q", parsedPub, parsedFP, fp)
	}

	// Missing passphrase & wrong passphrase on encrypted Ed25519.
	if _, _, err := codec.ParsePrivateKey(priv, nil); !errors.Is(err, secret.ErrSSHPassphraseRequired) {
		t.Fatalf("missing passphrase: err = %v, want ErrSSHPassphraseRequired", err)
	}
	if _, _, err := codec.ParsePrivateKey(priv, secret.NewString("wrong")); !errors.Is(err, secret.ErrInvalidSSHPassphrase) {
		t.Fatalf("wrong passphrase: err = %v, want ErrInvalidSSHPassphrase", err)
	}

	// Unencrypted Ed25519 + forbidden passphrase.
	unencPriv, _, _, err := codec.GenerateEd25519("", nil)
	if err != nil {
		t.Fatalf("GenerateEd25519 unencrypted: %v", err)
	}
	defer unencPriv.Zero()
	if _, _, err := codec.ParsePrivateKey(unencPriv, secret.NewString("extra")); !errors.Is(err, secret.ErrSSHPassphraseForbidden) {
		t.Fatalf("unencrypted with passphrase: err = %v, want ErrSSHPassphraseForbidden", err)
	}
	if _, _, err := codec.ParsePrivateKey(unencPriv, nil); err != nil {
		t.Fatalf("ParsePrivateKey unencrypted Ed25519: %v", err)
	}

	// RSA & ECDSA parsing (exercises wipeParsedPrivateKey across all key types).
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaBlock, err := ssh.MarshalPrivateKey(rsaKey, "")
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := secret.NewBytes(pem.EncodeToMemory(rsaBlock))
	defer rsaPEM.Zero()
	if rsaPub, _, err := codec.ParsePrivateKey(rsaPEM, nil); err != nil || !strings.HasPrefix(rsaPub, "ssh-rsa ") {
		t.Fatalf("ParsePrivateKey RSA: pub=%q err=%v", rsaPub, err)
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecBlock, err := ssh.MarshalPrivateKey(ecKey, "")
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := secret.NewBytes(pem.EncodeToMemory(ecBlock))
	defer ecPEM.Zero()
	if ecPub, _, err := codec.ParsePrivateKey(ecPEM, nil); err != nil || !strings.HasPrefix(ecPub, "ecdsa-sha2-nistp256 ") {
		t.Fatalf("ParsePrivateKey ECDSA: pub=%q err=%v", ecPub, err)
	}

	// Empty and malformed PEM rejection.
	if _, _, err := codec.ParsePrivateKey(nil, nil); !errors.Is(err, secret.ErrEmptySSHPrivateKey) {
		t.Fatalf("nil PEM: err = %v, want ErrEmptySSHPrivateKey", err)
	}
	if _, _, err := codec.ParsePrivateKey(secret.NewString("not-a-pem"), nil); !errors.Is(err, secret.ErrInvalidSSHPrivateKey) {
		t.Fatalf("garbage PEM: err = %v, want ErrInvalidSSHPrivateKey", err)
	}

	// Trailing data after a valid PEM block must be rejected.
	trailingPEM := secret.NewString(unencPriv.UnsafeString() + "\nTRAILING-GARBAGE\n")
	defer trailingPEM.Zero()
	if _, _, err := codec.ParsePrivateKey(trailingPEM, nil); !errors.Is(err, secret.ErrInvalidSSHPrivateKey) {
		t.Fatalf("trailing PEM junk: err = %v, want ErrInvalidSSHPrivateKey", err)
	}

	// Weak RSA (< 2048-bit) private keys must be rejected.
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate 1024-bit RSA key: %v", err)
	}
	weakBlock, err := ssh.MarshalPrivateKey(weakRSA, "")
	if err != nil {
		t.Fatalf("marshal 1024-bit RSA key: %v", err)
	}
	weakPEM := secret.NewBytes(pem.EncodeToMemory(weakBlock))
	defer weakPEM.Zero()
	if _, _, err := codec.ParsePrivateKey(weakPEM, nil); !errors.Is(err, secret.ErrInvalidSSHPrivateKey) {
		t.Fatalf("1024-bit RSA key: err = %v, want ErrInvalidSSHPrivateKey", err)
	}

	// Corrupt encrypted OpenSSH key must report ErrInvalidSSHPrivateKey, NOT ErrInvalidSSHPassphrase.
	encBlock, _ := pem.Decode(priv.CloneBytes())
	if encBlock == nil || len(encBlock.Bytes) < 16 {
		t.Fatal("failed to decode generated encrypted PEM block")
	}
	// Truncate the encrypted body by 3 bytes so cipher block alignment fails during decryption.
	corruptBlock := &pem.Block{
		Type:  encBlock.Type,
		Bytes: encBlock.Bytes[:len(encBlock.Bytes)-3],
	}
	corruptEncPEM := secret.NewBytes(pem.EncodeToMemory(corruptBlock))
	defer corruptEncPEM.Zero()
	if _, _, err := codec.ParsePrivateKey(corruptEncPEM, secret.NewString("k-pass")); !errors.Is(err, secret.ErrInvalidSSHPrivateKey) || errors.Is(err, secret.ErrInvalidSSHPassphrase) {
		t.Fatalf("corrupt encrypted PEM: err = %v, want ErrInvalidSSHPrivateKey (not ErrInvalidSSHPassphrase)", err)
	}

	// Nil entropy rejects GenerateEd25519.
	if _, _, _, err := crypto.NewSSHKeyCodec(nil).GenerateEd25519("", nil); err == nil {
		t.Fatal("expected error from GenerateEd25519 with nil entropy")
	}
}

func TestEntryCipher_OpenEntryCipherAndClosedGuards(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader)
	header, _ := vault.NewHeader(now, rand.Reader)
	vk, _ := vault.NewVaultKey(rand.Reader)
	defer vk.Zero()

	if _, err := crypto.NewEnvelope(nil).OpenEntryCipher(header, vk); err == nil {
		t.Fatal("expected error for nil entropy")
	}
	if _, err := env.OpenEntryCipher(vault.Header{FormatVersion: vault.CurrentFormatVersion}, vk); err == nil {
		t.Fatal("expected error for zero vault header ID")
	}
	if _, err := env.OpenEntryCipher(vault.Header{ID: header.ID, FormatVersion: 99}, vk); err == nil {
		t.Fatal("expected error for unsupported format version")
	}
	if _, err := env.OpenEntryCipher(header, secret.NewString("short")); !errors.Is(err, vault.ErrInvalidVaultKey) {
		t.Fatalf("short Vault Key: err = %v, want ErrInvalidVaultKey", err)
	}

	cipher, err := env.OpenEntryCipher(header, vk)
	if err != nil {
		t.Fatalf("OpenEntryCipher: %v", err)
	}

	eid, _ := id.NewV7(now, rand.Reader)
	meta := entry.Metadata{
		ID: eid, Title: "GitHub", Kind: secret.KindLogin,
		Status: entry.StatusActive, CreatedAt: now, UpdatedAt: now,
	}
	login, _ := secret.NewLogin(secret.NewString("pw"), "")
	defer login.Zero()

	metaBlob, err := cipher.SealMetadata(meta)
	if err != nil {
		t.Fatalf("SealMetadata: %v", err)
	}
	secBlob, err := cipher.SealSecret(eid, login)
	if err != nil {
		t.Fatalf("SealSecret: %v", err)
	}

	cipher.Zero()
	if _, err := cipher.SealMetadata(meta); !errors.Is(err, crypto.ErrCipherClosed) {
		t.Fatalf("SealMetadata after Zero: err = %v, want ErrCipherClosed", err)
	}
	if _, err := cipher.OpenMetadata(eid, metaBlob); !errors.Is(err, crypto.ErrCipherClosed) {
		t.Fatalf("OpenMetadata after Zero: err = %v, want ErrCipherClosed", err)
	}
	if _, err := cipher.SealSecret(eid, login); !errors.Is(err, crypto.ErrCipherClosed) {
		t.Fatalf("SealSecret after Zero: err = %v, want ErrCipherClosed", err)
	}
	if _, err := cipher.OpenSecret(eid, secBlob); !errors.Is(err, crypto.ErrCipherClosed) {
		t.Fatalf("OpenSecret after Zero: err = %v, want ErrCipherClosed", err)
	}
}

func TestEnvelope_WrapAndUnwrapValidationGuards(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader, crypto.WithArgon2Params(vault.Argon2Params{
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
	if _, err := crypto.NewEnvelope(nil).WrapMasterPasswordSlot(header, vk, vaulttest.MasterPassword("pw"), "L", now); err == nil {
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
	if _, err := crypto.NewEnvelope(nil).WrapPasskeySlot(header, vk, slotID, "PK", pkParams, prf, now); err == nil {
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
	if _, err := env.UnwrapMasterPasswordSlot(otherHeader, pwSlot, vaulttest.MasterPassword("pw")); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("wrong header AAD password unwrap: err = %v, want ErrAuthenticationFailed", err)
	}
	if _, err := env.UnwrapPasskeySlot(otherHeader, pkSlot, prf); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("wrong header AAD passkey unwrap: err = %v, want ErrAuthenticationFailed", err)
	}
}
