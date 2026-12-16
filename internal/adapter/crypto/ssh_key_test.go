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
)

func TestEnvelope_SSHKeyGenerationParsingAndErrors(t *testing.T) {
	env := crypto.NewEnvelope(rand.Reader)

	// Generate Ed25519 with comment and passphrase, then re-parse.
	priv, pub, fp, err := env.GenerateEd25519("ops@prod", secret.NewString("k-pass"))
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	defer priv.Zero()
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || !strings.HasSuffix(pub, " ops@prod") || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("unexpected generated pub=%q fp=%q", pub, fp)
	}

	parsedPub, parsedFP, err := env.ParsePrivateKey(priv, secret.NewString("k-pass"))
	if err != nil {
		t.Fatalf("ParsePrivateKey encrypted Ed25519: %v", err)
	}
	if parsedFP != fp || !strings.HasPrefix(parsedPub, "ssh-ed25519 ") {
		t.Fatalf("parsed pub=%q fp=%q want fp=%q", parsedPub, parsedFP, fp)
	}

	// Missing passphrase & wrong passphrase on encrypted Ed25519.
	if _, _, err := env.ParsePrivateKey(priv, nil); !errors.Is(err, secret.ErrSSHPassphraseRequired) {
		t.Fatalf("missing passphrase: err = %v, want ErrSSHPassphraseRequired", err)
	}
	if _, _, err := env.ParsePrivateKey(priv, secret.NewString("wrong")); !errors.Is(err, secret.ErrInvalidSSHPassphrase) {
		t.Fatalf("wrong passphrase: err = %v, want ErrInvalidSSHPassphrase", err)
	}

	// Unencrypted Ed25519 + forbidden passphrase.
	unencPriv, _, _, err := env.GenerateEd25519("", nil)
	if err != nil {
		t.Fatalf("GenerateEd25519 unencrypted: %v", err)
	}
	defer unencPriv.Zero()
	if _, _, err := env.ParsePrivateKey(unencPriv, secret.NewString("extra")); !errors.Is(err, secret.ErrSSHPassphraseForbidden) {
		t.Fatalf("unencrypted with passphrase: err = %v, want ErrSSHPassphraseForbidden", err)
	}
	if _, _, err := env.ParsePrivateKey(unencPriv, nil); err != nil {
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
	if rsaPub, _, err := env.ParsePrivateKey(rsaPEM, nil); err != nil || !strings.HasPrefix(rsaPub, "ssh-rsa ") {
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
	if ecPub, _, err := env.ParsePrivateKey(ecPEM, nil); err != nil || !strings.HasPrefix(ecPub, "ecdsa-sha2-nistp256 ") {
		t.Fatalf("ParsePrivateKey ECDSA: pub=%q err=%v", ecPub, err)
	}

	// Empty and malformed PEM rejection.
	if _, _, err := env.ParsePrivateKey(nil, nil); !errors.Is(err, secret.ErrEmptySSHPrivateKey) {
		t.Fatalf("nil PEM: err = %v, want ErrEmptySSHPrivateKey", err)
	}
	if _, _, err := env.ParsePrivateKey(secret.NewString("not-a-pem"), nil); !errors.Is(err, secret.ErrInvalidSSHPrivateKey) {
		t.Fatalf("garbage PEM: err = %v, want ErrInvalidSSHPrivateKey", err)
	}

	// Nil entropy rejects GenerateEd25519.
	if _, _, _, err := crypto.NewEnvelope(nil).GenerateEd25519("", nil); err == nil {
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
	if _, err := crypto.NewEnvelope(nil).WrapMasterPasswordSlot(header, vk, secret.NewString("pw"), "L", now); err == nil {
		t.Fatal("expected error with nil entropy")
	}
	if _, err := env.WrapMasterPasswordSlot(header, vk, secret.NewString(""), "L", now); !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("empty password: err = %v, want ErrEmptyMasterPassword", err)
	}
	if _, err := env.WrapMasterPasswordSlot(header, secret.NewString("short"), secret.NewString("pw"), "L", now); !errors.Is(err, vault.ErrInvalidVaultKey) {
		t.Fatalf("short vault key: err = %v, want ErrInvalidVaultKey", err)
	}

	pwSlot, err := env.WrapMasterPasswordSlot(header, vk, secret.NewString("pw"), "L", now)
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

	// UnwrapMasterPasswordSlot & UnwrapPasskeySlot wrong-kind & wrong-header AAD guards.
	if _, err := env.UnwrapMasterPasswordSlot(header, pkSlot, secret.NewString("pw")); !errors.Is(err, vault.ErrInvalidKeySlot) {
		t.Fatalf("UnwrapMasterPasswordSlot on passkey slot: err = %v, want ErrInvalidKeySlot", err)
	}
	if _, err := env.UnwrapPasskeySlot(header, pwSlot, prf); !errors.Is(err, vault.ErrInvalidKeySlot) {
		t.Fatalf("UnwrapPasskeySlot on password slot: err = %v, want ErrInvalidKeySlot", err)
	}
	if _, err := env.UnwrapPasskeySlot(header, pkSlot, secret.NewString("short-prf")); err == nil {
		t.Fatal("expected error unwrapping passkey slot with short PRF")
	}
	otherHeader, _ := vault.NewHeader(now.Add(time.Minute), rand.Reader)
	if _, err := env.UnwrapMasterPasswordSlot(otherHeader, pwSlot, secret.NewString("pw")); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("wrong header AAD password unwrap: err = %v, want ErrAuthenticationFailed", err)
	}
	if _, err := env.UnwrapPasskeySlot(otherHeader, pkSlot, prf); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("wrong header AAD passkey unwrap: err = %v, want ErrAuthenticationFailed", err)
	}
}
