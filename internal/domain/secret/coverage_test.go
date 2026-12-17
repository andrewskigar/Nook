package secret_test

import (
	"errors"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSecrets_ZeroValidateAndHistoryEdgeCases(t *testing.T) {
	// SecureNote.Zero wipes backing memory and handles nil receiver.
	rawNote := []byte("top-secret-note")
	note, err := secret.NewSecureNote(secret.TakeBytes(rawNote))
	if err != nil {
		t.Fatalf("NewSecureNote: %v", err)
	}
	note.Zero()
	for i, b := range rawNote {
		if b != 0 {
			t.Fatalf("SecureNote.Zero left byte %d = %d", i, b)
		}
	}
	var nilNote *secret.SecureNote
	nilNote.Zero()

	// SSHKey.Zero wipes private key & passphrase and handles nil receiver.
	const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5vb2stdGVzdC1wdWJsaWMta2V5"
	const fp = "SHA256:nookTestFingerprintBase64Value1234567890abc"
	rawPriv := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----")
	rawPass := []byte("ssh-pass")
	mat, err := secret.NewSSHKeyMaterial(secret.TakeBytes(rawPriv), secret.TakeBytes(rawPass), pub, fp)
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial: %v", err)
	}
	sshKey, err := secret.NewSSHKey(mat, "notes")
	if err != nil {
		t.Fatalf("NewSSHKey: %v", err)
	}
	if err := sshKey.Validate(); err != nil {
		t.Fatalf("valid SSHKey.Validate: %v", err)
	}
	sshKey.Zero()
	for i, b := range rawPriv {
		if b != 0 {
			t.Fatalf("SSHKey.Zero left priv byte %d = %d", i, b)
		}
	}
	for i, b := range rawPass {
		if b != 0 {
			t.Fatalf("SSHKey.Zero left pass byte %d = %d", i, b)
		}
	}
	var nilSSH *secret.SSHKey
	nilSSH.Zero()
	if err := nilSSH.Validate(); !errors.Is(err, secret.ErrEmptySSHPrivateKey) {
		t.Fatalf("nil SSHKey.Validate = %v, want ErrEmptySSHPrivateKey", err)
	}
	for name, tc := range map[string]struct {
		mat  secret.SSHKeyMaterial
		want error
	}{
		"missing pubkey":         {mat: secret.SSHKeyMaterial{PrivateKey: secret.NewString("k"), Fingerprint: fp}, want: secret.ErrEmptySSHPublicKey},
		"newline in pubkey":      {mat: secret.SSHKeyMaterial{PrivateKey: secret.NewString("k"), PublicKey: pub + "\nssh-ed25519 injected", Fingerprint: fp}, want: secret.ErrEmptySSHPublicKey},
		"bad fingerprint":        {mat: secret.SSHKeyMaterial{PrivateKey: secret.NewString("k"), PublicKey: pub, Fingerprint: "MD5:bad"}, want: secret.ErrInvalidSSHFingerprint},
		"newline in fingerprint": {mat: secret.SSHKeyMaterial{PrivateKey: secret.NewString("k"), PublicKey: pub, Fingerprint: fp + "\rextra"}, want: secret.ErrInvalidSSHFingerprint},
	} {
		if err := (&secret.SSHKey{SSHKeyMaterial: tc.mat}).Validate(); !errors.Is(err, tc.want) {
			t.Fatalf("%s Validate = %v, want %v", name, err, tc.want)
		}
	}

	// Rotation History validation rejects empty value, nil value, and over-capacity slices via Login.Validate.
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := (&secret.Login{
		Password: secret.NewString("pw"),
		History:  []secret.RotationHistoryEntry{{Value: secret.NewString(""), RotatedAt: now}},
	}).Validate(); !errors.Is(err, secret.ErrInvalidRotationHistory) {
		t.Fatalf("empty history value = %v, want ErrInvalidRotationHistory", err)
	}
	if err := (&secret.Login{
		Password: secret.NewString("pw"),
		History:  []secret.RotationHistoryEntry{{Value: nil, RotatedAt: now}},
	}).Validate(); !errors.Is(err, secret.ErrInvalidRotationHistory) {
		t.Fatalf("nil history value = %v, want ErrInvalidRotationHistory", err)
	}
	over := make([]secret.RotationHistoryEntry, secret.MaxRotationHistory+1)
	for i := range over {
		over[i] = secret.RotationHistoryEntry{Value: secret.NewString("old"), RotatedAt: now}
	}
	if err := (&secret.Login{
		Password: secret.NewString("pw"),
		History:  over,
	}).Validate(); !errors.Is(err, secret.ErrInvalidRotationHistory) {
		t.Fatalf("oversized history = %v, want ErrInvalidRotationHistory", err)
	}

	// FieldText IsEmpty & Reveal.
	emptyText := secret.Field{Name: "notes", Kind: secret.FieldText}
	if !emptyText.IsEmpty() || emptyText.Reveal() != "" {
		t.Fatalf("expected empty FieldText, got empty=%v reveal=%q", emptyText.IsEmpty(), emptyText.Reveal())
	}
	nonEmptyText := secret.Field{Name: "notes", Kind: secret.FieldText, Text: "hello"}
	if nonEmptyText.IsEmpty() || nonEmptyText.Reveal() != "hello" {
		t.Fatalf("expected non-empty FieldText, got empty=%v reveal=%q", nonEmptyText.IsEmpty(), nonEmptyText.Reveal())
	}

	// secret.Apply nil/mismatch paths and Change.Zero wiping.
	login, _ := secret.NewLogin(secret.NewString("pw"), "")
	defer login.Zero()
	if err := secret.Apply(login, nil, now); err != nil {
		t.Fatalf("Apply nil change = %v, want nil", err)
	}
	rawNoteChg := []byte("note-change")
	if err := secret.Apply(nil, secret.SecureNoteChange{NewContent: secret.TakeBytes(rawNoteChg)}, now); err == nil {
		t.Fatal("expected error applying change to nil Secret")
	}
	for i, b := range rawNoteChg {
		if b != 0 {
			t.Fatalf("expected SecureNoteChange buffer byte %d wiped on nil Secret, got %d", i, b)
		}
	}

	rawSSHPriv := []byte("ssh-priv-change")
	mat2, _ := secret.NewSSHKeyMaterial(secret.TakeBytes(rawSSHPriv), nil, pub, fp)
	if err := secret.Apply(login, secret.SSHKeyChange{NewMaterial: &mat2}, now); !errors.Is(err, secret.ErrKindMismatch) {
		t.Fatalf("SSHKeyChange on Login: err = %v, want ErrKindMismatch", err)
	}
	for i, b := range rawSSHPriv {
		if b != 0 {
			t.Fatalf("expected SSHKeyChange buffer byte %d wiped on mismatch, got %d", i, b)
		}
	}
}
