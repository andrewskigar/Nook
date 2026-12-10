package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSSHKeyActions_GenerateEd25519ImportRSAECDSAPassphraseCouplingAndSQLiteOpacity(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)

	clk := &manualClock{now: t0}
	env := crypto.NewEnvelope(rand.Reader)
	updateAct := app.NewUpdateEntry(rand.Reader, clk, app.WithUpdateEntrySSHCodec(env))

	sess, err := h.unlock.Execute(ctx, app.UnlockVaultInput{
		Path:           h.vaultPath,
		MasterPassword: secret.NewString("master-secret-123"),
	})
	if err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// 1. Inline Ed25519 generation (unencrypted default, empty comment -> no trailing comment in public key).
	genUnenc, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:       secret.KindSSHKey,
		Title:      "GitHub Deploy Key",
		Username:   "git",
		PrimaryURL: "ssh://github.com",
		SSHKey: &app.AddSSHKeyInput{
			Source: app.GenerateSSHKey{},
			Notes:  "read-only repo deploy key",
		},
	})
	if err != nil {
		t.Fatalf("AddEntry generated unencrypted SSHKey failed: %v", err)
	}

	gotUnenc, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: genUnenc.Metadata.ID.String()})
	if err != nil {
		t.Fatalf("GetEntry generated SSHKey: %v", err)
	}
	ssh1 := gotUnenc.Entry.Secret.(*secret.SSHKey)
	if ssh1.Passphrase != nil {
		t.Fatalf("expected nil Passphrase on unencrypted generated key, got %v", ssh1.Passphrase)
	}
	if !strings.HasPrefix(ssh1.PublicKey, "ssh-ed25519 ") || len(strings.Fields(ssh1.PublicKey)) != 2 {
		t.Fatalf("expected 2-field ssh-ed25519 public key without leaked comment, got %q", ssh1.PublicKey)
	}
	if !strings.HasPrefix(ssh1.Fingerprint, "SHA256:") {
		t.Fatalf("expected SHA256 fingerprint, got %q", ssh1.Fingerprint)
	}
	firstFP := ssh1.Fingerprint
	gotUnenc.Entry.Zero()

	// 2. Inline Ed25519 generation WITH passphrase + explicit comment encrypts the OpenSSH PEM block!
	rawGenPass := []byte("ed25519-pem-pass-99")
	genEnc, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSSHKey,
		Title: "Prod Bastion",
		SSHKey: &app.AddSSHKeyInput{
			Source: app.GenerateSSHKey{
				Comment:    "ops@prod",
				Passphrase: secret.TakeBytes(rawGenPass),
			},
		},
	})
	if err != nil {
		t.Fatalf("AddEntry generated encrypted SSHKey failed: %v", err)
	}
	for i, b := range rawGenPass {
		if b != 0 {
			t.Fatalf("expected input Passphrase byte %d wiped, got %d", i, b)
		}
	}

	gotEnc, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: genEnc.Metadata.ID.String()})
	if err != nil {
		t.Fatalf("GetEntry encrypted SSHKey: %v", err)
	}
	sshEnc := gotEnc.Entry.Secret.(*secret.SSHKey)
	if sshEnc.Passphrase == nil || sshEnc.Passphrase.UnsafeString() != "ed25519-pem-pass-99" {
		t.Fatalf("expected persisted Passphrase, got %v", sshEnc.Passphrase)
	}
	if !strings.HasSuffix(sshEnc.PublicKey, " ops@prod") {
		t.Fatalf("expected public key comment 'ops@prod', got %q", sshEnc.PublicKey)
	}
	// Verify generated PEM is genuinely encrypted (unencrypted parse must return PassphraseMissingError).
	var missingErr *ssh.PassphraseMissingError
	if _, err := ssh.ParseRawPrivateKey([]byte(sshEnc.PrivateKey.UnsafeString())); !errors.As(err, &missingErr) {
		t.Fatalf("expected generated PEM to be passphrase-encrypted, got err=%v", err)
	}
	gotEnc.Entry.Zero()

	// 3. Import RSA (unencrypted) and ECDSA (passphrase-encrypted) keys, enforcing strict PEM passphrase coupling!
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaBlock, err := ssh.MarshalPrivateKey(rsaPriv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey RSA: %v", err)
	}
	rsaPEM := pem.EncodeToMemory(rsaBlock)

	// Unencrypted RSA PEM + non-empty passphrase MUST fail with ErrSSHPassphraseForbidden.
	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSSHKey,
		Title: "Bad RSA",
		SSHKey: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(rsaPEM),
				Passphrase: secret.NewString("unexpected-pass"),
			},
		},
	}); !errors.Is(err, secret.ErrSSHPassphraseForbidden) {
		t.Fatalf("expected ErrSSHPassphraseForbidden on unencrypted RSA key, got %v", err)
	}

	// Unencrypted RSA PEM without passphrase succeeds and derives ssh-rsa PublicKey + SHA256 Fingerprint.
	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSSHKey,
		Title: "Legacy RSA",
		SSHKey: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{PrivateKey: secret.NewBytes(rsaPEM)},
		},
	}); err != nil {
		t.Fatalf("AddEntry unencrypted RSA failed: %v", err)
	}

	// Encrypted ECDSA P-256 PEM: missing passphrase -> ErrSSHPassphraseRequired; wrong -> ErrInvalidSSHPassphrase; right -> succeeds!
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecdsaBlock, err := ssh.MarshalPrivateKeyWithPassphrase(ecdsaPriv, "", []byte("ecdsa-pass-77"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase ECDSA: %v", err)
	}
	ecdsaPEM := pem.EncodeToMemory(ecdsaBlock)

	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSSHKey,
		Title: "Missing Pass ECDSA",
		SSHKey: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{PrivateKey: secret.NewBytes(ecdsaPEM)},
		},
	}); !errors.Is(err, secret.ErrSSHPassphraseRequired) {
		t.Fatalf("expected ErrSSHPassphraseRequired, got %v", err)
	}

	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSSHKey,
		Title: "Wrong Pass ECDSA",
		SSHKey: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(ecdsaPEM),
				Passphrase: secret.NewString("wrong-pass"),
			},
		},
	}); !errors.Is(err, secret.ErrInvalidSSHPassphrase) {
		t.Fatalf("expected ErrInvalidSSHPassphrase, got %v", err)
	}

	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Kind:  secret.KindSSHKey,
		Title: "Valid ECDSA",
		SSHKey: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(ecdsaPEM),
				Passphrase: secret.NewString("ecdsa-pass-77"),
			},
		},
	}); err != nil {
		t.Fatalf("AddEntry encrypted ECDSA failed: %v", err)
	}

	// 4. Raw SQLite inspection: neither OPENSSH PRIVATE KEY header, passphrase, public key, nor fingerprint appear in plaintext on disk.
	db, err := sql.Open("sqlite", h.vaultPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	rows, err := db.Query(`SELECT meta_ciphertext, secret_ciphertext FROM entries`)
	if err != nil {
		t.Fatalf("query sqlite entries: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var mBlob, sBlob []byte
		if err := rows.Scan(&mBlob, &sBlob); err != nil {
			t.Fatalf("scan row: %v", err)
		}
		for _, needle := range []string{"OPENSSH PRIVATE KEY", "ed25519-pem-pass-99", "ecdsa-pass-77", "ssh-ed25519", "SHA256:"} {
			if bytes.Contains(mBlob, []byte(needle)) || bytes.Contains(sBlob, []byte(needle)) {
				t.Fatalf("plaintext %q leaked into SQLite ciphertext blob", needle)
			}
		}
	}

	// 5. UpdateEntry: a rejected replacement wipes its input and leaves the stored key intact; Notes-only update;
	// key replacement re-derives the Fingerprint.
	rawWrongPass := []byte("wrong-pass")
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "GitHub Deploy Key",
		SSHKey: &app.UpdateSSHKeyInput{
			NewKey: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(ecdsaPEM),
				Passphrase: secret.TakeBytes(rawWrongPass),
			},
		},
	}); !errors.Is(err, secret.ErrInvalidSSHPassphrase) {
		t.Fatalf("expected ErrInvalidSSHPassphrase on replacement with wrong passphrase, got %v", err)
	}
	for i, b := range rawWrongPass {
		if b != 0 {
			t.Fatalf("expected rejected replacement passphrase byte %d wiped, got %d", i, b)
		}
	}
	gotKept, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "GitHub Deploy Key"})
	if err != nil {
		t.Fatalf("GetEntry after rejected replacement: %v", err)
	}
	if fp := gotKept.Entry.Secret.(*secret.SSHKey).Fingerprint; fp != firstFP {
		t.Fatalf("expected stored key kept after rejected replacement, fingerprint %q became %q", firstFP, fp)
	}
	gotKept.Entry.Zero()

	updatedNotes := "rotated to new cluster"
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "GitHub Deploy Key",
		SSHKey:   &app.UpdateSSHKeyInput{Notes: &updatedNotes},
	}); err != nil {
		t.Fatalf("Notes-only SSHKey update failed: %v", err)
	}

	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "GitHub Deploy Key",
		SSHKey: &app.UpdateSSHKeyInput{
			NewKey: app.GenerateSSHKey{Comment: "deploy-v2"},
		},
	}); err != nil {
		t.Fatalf("Regenerate SSHKey update failed: %v", err)
	}

	gotReplaced, err := h.get.Execute(ctx, sess, app.GetEntryInput{Selector: "GitHub Deploy Key"})
	if err != nil {
		t.Fatalf("GetEntry replaced SSHKey: %v", err)
	}
	defer gotReplaced.Entry.Zero()
	sshReplaced := gotReplaced.Entry.Secret.(*secret.SSHKey)
	if sshReplaced.Fingerprint == firstFP || !strings.HasSuffix(sshReplaced.PublicKey, " deploy-v2") || sshReplaced.Notes != "rotated to new cluster" {
		t.Fatalf("unexpected replaced SSHKey: fp=%q (old=%q) pub=%q notes=%q", sshReplaced.Fingerprint, firstFP, sshReplaced.PublicKey, sshReplaced.Notes)
	}

	// Cross-kind guard: applying SSHKey update to a Login fails with ErrKindMismatch.
	if _, err := h.add.Execute(ctx, sess, app.AddEntryInput{
		Title: "Regular Login",
		Login: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw")}},
	}); err != nil {
		t.Fatalf("add login: %v", err)
	}
	if _, err := updateAct.Execute(ctx, sess, app.UpdateEntryInput{
		Selector: "Regular Login",
		SSHKey:   &app.UpdateSSHKeyInput{NewKey: app.GenerateSSHKey{}},
	}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch applying SSHKey update to Login, got %v", err)
	}
}
