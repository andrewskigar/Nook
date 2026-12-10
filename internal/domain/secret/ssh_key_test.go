package secret_test

import (
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSSHKeyMaterial_RejectsInvalidPartsAndWipesIncomingBuffers(t *testing.T) {
	const validPriv = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----"
	const validPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5vb2stdGVzdC1wdWJsaWMta2V5"
	const validFP = "SHA256:nookTestFingerprintBase64Value1234567890abc"

	cases := []struct {
		name    string
		priv    string
		pub     string
		fp      string
		wantErr error
	}{
		{"missing private key", "", validPub, validFP, secret.ErrEmptySSHPrivateKey},
		{"whitespace private key", "   \n ", validPub, validFP, secret.ErrEmptySSHPrivateKey},
		{"blank public key", validPriv, "  ", validFP, secret.ErrEmptySSHPublicKey},
		{"non-SHA256 fingerprint", validPriv, validPub, "MD5:bad", secret.ErrInvalidSSHFingerprint},
		{"bare SHA256 prefix", validPriv, validPub, "SHA256:", secret.ErrInvalidSSHFingerprint},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawPriv := []byte(tc.priv)
			rawPass := []byte("passphrase")
			var priv *secret.Bytes
			if tc.priv != "" {
				priv = secret.TakeBytes(rawPriv)
			}
			_, err := secret.NewSSHKeyMaterial(priv, secret.TakeBytes(rawPass), tc.pub, tc.fp)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
			for i, b := range rawPriv {
				if b != 0 {
					t.Fatalf("expected rejected private key byte %d wiped, got %d", i, b)
				}
			}
			for i, b := range rawPass {
				if b != 0 {
					t.Fatalf("expected rejected passphrase byte %d wiped, got %d", i, b)
				}
			}
		})
	}

	m, err := secret.NewSSHKeyMaterial(secret.NewString(validPriv), secret.NewString(""), "  "+validPub+"\n", " "+validFP)
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial failed: %v", err)
	}
	if m.Passphrase != nil {
		t.Fatalf("expected empty passphrase normalized to nil, got %v", m.Passphrase)
	}
	if m.PublicKey != validPub || m.Fingerprint != validFP {
		t.Fatalf("expected trimmed public key and fingerprint, got %q / %q", m.PublicKey, m.Fingerprint)
	}
}

func TestSSHKey_BuiltFromMaterialReplacedInPlaceAndZeroed(t *testing.T) {
	const validPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5vb2stdGVzdC1wdWJsaWMta2V5"
	const validFP = "SHA256:nookTestFingerprintBase64Value1234567890abc"

	if _, err := secret.NewSSHKey(secret.SSHKeyMaterial{PublicKey: validPub, Fingerprint: validFP}, ""); !errors.Is(err, secret.ErrEmptySSHPrivateKey) {
		t.Fatalf("expected ErrEmptySSHPrivateKey for unvalidated material, got %v", err)
	}

	rawPriv1 := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nkey1\n-----END OPENSSH PRIVATE KEY-----")
	rawPass1 := []byte("passphrase-1")
	m1, err := secret.NewSSHKeyMaterial(secret.TakeBytes(rawPriv1), secret.TakeBytes(rawPass1), validPub, validFP)
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial failed: %v", err)
	}
	key, err := secret.NewSSHKey(m1, "bastion access")
	if err != nil {
		t.Fatalf("NewSSHKey failed: %v", err)
	}
	if key.Kind() != secret.KindSSHKey || key.Notes != "bastion access" || key.PublicKey != validPub {
		t.Fatalf("unexpected SSHKey: kind=%q notes=%q pub=%q", key.Kind(), key.Notes, key.PublicKey)
	}

	// Replacing with material that was never validated wipes it and keeps the existing key material.
	badCand := []byte("bad-replacement")
	if err := key.ReplaceKeyMaterial(secret.SSHKeyMaterial{PrivateKey: secret.TakeBytes(badCand), Fingerprint: validFP}); !errors.Is(err, secret.ErrEmptySSHPublicKey) {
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

	// Valid replacement overwrites in place, keeps Notes, and immediately zeroes the old private key and passphrase.
	rawPriv2 := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nkey2\n-----END OPENSSH PRIVATE KEY-----")
	const validPub2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNlY29uZC1rZXk="
	const validFP2 = "SHA256:secondFingerprintBase64Value1234567890abcdef"
	m2, err := secret.NewSSHKeyMaterial(secret.TakeBytes(rawPriv2), nil, validPub2, validFP2)
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial failed: %v", err)
	}
	if err := key.ReplaceKeyMaterial(m2); err != nil {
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
	if key.Passphrase != nil || key.PublicKey != validPub2 || key.Fingerprint != validFP2 || key.Notes != "bastion access" {
		t.Fatalf("unexpected replaced SSHKey state: pass=%v pub=%q fp=%q notes=%q", key.Passphrase, key.PublicKey, key.Fingerprint, key.Notes)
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

func TestSSHKeyChange_UpdatesNotesAloneOrReplacesMaterial(t *testing.T) {
	m1, err := secret.NewSSHKeyMaterial(secret.NewString("-----BEGIN OPENSSH PRIVATE KEY-----\nkey1\n-----END OPENSSH PRIVATE KEY-----"), nil,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEluaXRpYWw=", "SHA256:initialFP12345")
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial: %v", err)
	}
	key, err := secret.NewSSHKey(m1, "prod bastion")
	if err != nil {
		t.Fatalf("NewSSHKey: %v", err)
	}
	defer key.Zero()

	if !(secret.SSHKeyChange{}).IsEmpty() {
		t.Fatal("expected an SSHKeyChange with nothing set to be empty")
	}

	notes := "rotated bastion host"
	if err := secret.Apply(key, secret.SSHKeyChange{Notes: &notes}, time.Time{}); err != nil {
		t.Fatalf("Apply notes-only change: %v", err)
	}
	if key.Notes != notes || key.Fingerprint != "SHA256:initialFP12345" {
		t.Fatalf("unexpected key after notes change: notes=%q fp=%q", key.Notes, key.Fingerprint)
	}

	m2, err := secret.NewSSHKeyMaterial(secret.NewString("-----BEGIN OPENSSH PRIVATE KEY-----\nkey2\n-----END OPENSSH PRIVATE KEY-----"),
		secret.NewString("new-pass"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFNlY29uZA==", "SHA256:secondFP67890")
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial: %v", err)
	}
	if err := secret.Apply(key, secret.SSHKeyChange{NewMaterial: &m2}, time.Time{}); err != nil {
		t.Fatalf("Apply material change: %v", err)
	}
	if key.Fingerprint != "SHA256:secondFP67890" || key.Passphrase.UnsafeString() != "new-pass" || key.Notes != notes {
		t.Fatalf("unexpected key after replacement: fp=%q pass=%q notes=%q", key.Fingerprint, key.Passphrase.UnsafeString(), key.Notes)
	}
}
