package secret_test

import (
	"errors"
	"testing"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSSHKey_ValidationInPlaceReplacementAndZeroing(t *testing.T) {
	const validPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5vb2stdGVzdC1wdWJsaWMta2V5"
	const validFP = "SHA256:nookTestFingerprintBase64Value1234567890abc"

	if _, err := secret.NewSSHKey(nil, nil, validPub, validFP, ""); !errors.Is(err, secret.ErrEmptySSHPrivateKey) {
		t.Fatalf("expected ErrEmptySSHPrivateKey, got %v", err)
	}
	if _, err := secret.NewSSHKey(secret.NewString("   \n "), nil, validPub, validFP, ""); !errors.Is(err, secret.ErrEmptySSHPrivateKey) {
		t.Fatalf("expected ErrEmptySSHPrivateKey for whitespace private key, got %v", err)
	}
	if _, err := secret.NewSSHKey(secret.NewString("-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----"), nil, "  ", validFP, ""); !errors.Is(err, secret.ErrEmptySSHPublicKey) {
		t.Fatalf("expected ErrEmptySSHPublicKey, got %v", err)
	}
	if _, err := secret.NewSSHKey(secret.NewString("-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----"), nil, validPub, "MD5:bad", ""); !errors.Is(err, secret.ErrInvalidSSHFingerprint) {
		t.Fatalf("expected ErrInvalidSSHFingerprint, got %v", err)
	}

	rawPriv1 := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nkey1\n-----END OPENSSH PRIVATE KEY-----")
	rawPass1 := []byte("passphrase-1")
	key, err := secret.NewSSHKey(secret.TakeBytes(rawPriv1), secret.TakeBytes(rawPass1), validPub, validFP, "bastion access")
	if err != nil {
		t.Fatalf("NewSSHKey failed: %v", err)
	}
	if key.Kind() != secret.KindSSHKey {
		t.Fatalf("expected kind %q, got %q", secret.KindSSHKey, key.Kind())
	}

	// Failed replacement wipes incoming buffers and preserves existing key material.
	badCand := []byte("bad-replacement")
	if err := key.ReplaceKeyMaterial(secret.TakeBytes(badCand), nil, "", validFP); !errors.Is(err, secret.ErrEmptySSHPublicKey) {
		t.Fatalf("expected ErrEmptySSHPublicKey, got %v", err)
	}
	for i, b := range badCand {
		if b != 0 {
			t.Fatalf("expected failed candidate buffer byte %d wiped, got %d", i, b)
		}
	}
	if key.Passphrase.UnsafeString() != "passphrase-1" {
		t.Fatalf("expected original passphrase intact on failed replacement, got %q", key.Passphrase.UnsafeString())
	}

	// Valid replacement overwrites in place and immediately zeroes old private key AND old passphrase!
	rawPriv2 := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nkey2\n-----END OPENSSH PRIVATE KEY-----")
	const validPub2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNlY29uZC1rZXk="
	const validFP2 = "SHA256:secondFingerprintBase64Value1234567890abcdef"
	if err := key.ReplaceKeyMaterial(secret.TakeBytes(rawPriv2), nil, validPub2, validFP2); err != nil {
		t.Fatalf("ReplaceKeyMaterial failed: %v", err)
	}
	for i, b := range rawPriv1 {
		if b != 0 {
			t.Fatalf("expected outgoing private key byte %d wiped, got %d", i, b)
		}
	}
	for i, b := range rawPass1 {
		if b != 0 {
			t.Fatalf("expected outgoing passphrase byte %d wiped, got %d", i, b)
		}
	}
	if key.Passphrase != nil || key.PublicKey != validPub2 || key.Fingerprint != validFP2 {
		t.Fatalf("unexpected replaced SSHKey state: pass=%v pub=%q fp=%q", key.Passphrase, key.PublicKey, key.Fingerprint)
	}

	key.Zero()
	if !key.PrivateKey.IsZeroed() {
		t.Fatal("expected PrivateKey zeroed")
	}
	for i, b := range rawPriv2 {
		if b != 0 {
			t.Fatalf("expected active private key byte %d wiped on Zero(), got %d", i, b)
		}
	}
}
