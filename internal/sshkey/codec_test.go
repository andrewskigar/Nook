package sshkey_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/sshkey"
)

func TestSSHKeyCodec_GenerationParsingAndErrors(t *testing.T) {
	codec := sshkey.NewCodec(rand.Reader)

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
	if _, _, _, err := sshkey.NewCodec(nil).GenerateEd25519("", nil); err == nil {
		t.Fatal("expected error from GenerateEd25519 with nil entropy")
	}
}
