package app_test

import (
	"bytes"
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

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSSHKeyActions_GenerateEd25519ImportRSAECDSAPassphraseCouplingAndSQLiteOpacity(t *testing.T) {
	ctx := t.Context()
	t0 := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, t0)
	sess := h.unlock(t)

	// 1. Inline Ed25519 generation (unencrypted default, empty comment -> no trailing comment in public key).
	genUnenc, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:      "GitHub Deploy Key",
		Username:   "git",
		PrimaryURL: "ssh://github.com",
		Secret: &app.AddSSHKeyInput{
			Source: app.GenerateSSHKey{},
			Notes:  "read-only repo deploy key",
		},
	})
	if err != nil {
		t.Fatalf("AddEntry generated unencrypted SSHKey failed: %v", err)
	}

	gotUnenc, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: genUnenc.ID.String()})
	if err != nil {
		t.Fatalf("GetEntry generated SSHKey: %v", err)
	}
	if reveal(t, gotUnenc, "passphrase") != "" {
		t.Fatal("expected no Passphrase on unencrypted generated key")
	}
	if pub := reveal(t, gotUnenc, "public_key"); !strings.HasPrefix(pub, "ssh-ed25519 ") || len(strings.Fields(pub)) != 2 {
		t.Fatalf("expected 2-field ssh-ed25519 public key without leaked comment, got %q", pub)
	}
	firstFP := reveal(t, gotUnenc, "fingerprint")
	if !strings.HasPrefix(firstFP, "SHA256:") {
		t.Fatalf("expected SHA256 fingerprint, got %q", firstFP)
	}
	gotUnenc.Zero()

	// 2. Inline Ed25519 generation WITH passphrase + explicit comment encrypts the OpenSSH PEM block!
	rawGenPass := []byte("ed25519-pem-pass-99")
	genEnc, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Prod Bastion",
		Secret: &app.AddSSHKeyInput{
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

	gotEnc, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: genEnc.ID.String()})
	if err != nil {
		t.Fatalf("GetEntry encrypted SSHKey: %v", err)
	}
	if pass := reveal(t, gotEnc, "passphrase"); pass != "ed25519-pem-pass-99" {
		t.Fatalf("expected persisted Passphrase, got %q", pass)
	}
	if pub := reveal(t, gotEnc, "public_key"); !strings.HasSuffix(pub, " ops@prod") {
		t.Fatalf("expected public key comment 'ops@prod', got %q", pub)
	}
	// Verify generated PEM is genuinely encrypted (unencrypted parse must return PassphraseMissingError).
	if _, err := ssh.ParseRawPrivateKey([]byte(reveal(t, gotEnc, "private_key"))); err == nil {
		t.Fatal("expected generated PEM to be passphrase-encrypted, got nil error")
	} else if _, ok := errors.AsType[*ssh.PassphraseMissingError](err); !ok {
		t.Fatalf("expected generated PEM to be passphrase-encrypted, got err=%v", err)
	}
	gotEnc.Zero()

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
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Bad RSA",
		Secret: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(rsaPEM),
				Passphrase: secret.NewString("unexpected-pass"),
			},
		},
	}); !errors.Is(err, secret.ErrSSHPassphraseForbidden) {
		t.Fatalf("expected ErrSSHPassphraseForbidden on unencrypted RSA key, got %v", err)
	}

	// Unencrypted RSA PEM without passphrase succeeds and derives ssh-rsa PublicKey + SHA256 Fingerprint.
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Legacy RSA",
		Secret: &app.AddSSHKeyInput{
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

	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Missing Pass ECDSA",
		Secret: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{PrivateKey: secret.NewBytes(ecdsaPEM)},
		},
	}); !errors.Is(err, secret.ErrSSHPassphraseRequired) {
		t.Fatalf("expected ErrSSHPassphraseRequired, got %v", err)
	}

	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Wrong Pass ECDSA",
		Secret: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(ecdsaPEM),
				Passphrase: secret.NewString("wrong-pass"),
			},
		},
	}); !errors.Is(err, secret.ErrInvalidSSHPassphrase) {
		t.Fatalf("expected ErrInvalidSSHPassphrase, got %v", err)
	}

	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Valid ECDSA",
		Secret: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(ecdsaPEM),
				Passphrase: secret.NewString("ecdsa-pass-77"),
			},
		},
	}); err != nil {
		t.Fatalf("AddEntry encrypted ECDSA failed: %v", err)
	}

	// On-demand RequestPassphrase callback supplies the passphrase in a single AddEntry call and wipes its buffer.
	rawCallbackPass := []byte("ecdsa-pass-77")
	callbackCalls := 0
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title: "Prompted ECDSA",
		Secret: &app.AddSSHKeyInput{
			Source: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(ecdsaPEM),
				RequestPassphrase: func() (*secret.Bytes, error) {
					callbackCalls++
					return secret.TakeBytes(rawCallbackPass), nil
				},
			},
		},
	}); err != nil {
		t.Fatalf("AddEntry encrypted ECDSA via RequestPassphrase failed: %v", err)
	}
	if callbackCalls != 1 {
		t.Fatalf("expected RequestPassphrase called once, got %d", callbackCalls)
	}
	for i, b := range rawCallbackPass {
		if b != 0 {
			t.Fatalf("expected RequestPassphrase buffer byte %d wiped, got %d", i, b)
		}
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
				t.Fatalf("plaintext %q leaked into SQLite ciphertext", needle)
			}
		}
	}

	// 5. UpdateEntry: a rejected replacement wipes its input and leaves the stored key intact; Notes-only update;
	// key replacement re-derives the Fingerprint.
	rawWrongPass := []byte("wrong-pass")
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub Deploy Key",
		RequestSecret: supply(&app.UpdateSSHKeyInput{
			NewKey: app.ImportSSHKey{
				PrivateKey: secret.NewBytes(ecdsaPEM),
				Passphrase: secret.TakeBytes(rawWrongPass),
			},
		}),
	}); !errors.Is(err, secret.ErrInvalidSSHPassphrase) {
		t.Fatalf("expected ErrInvalidSSHPassphrase on replacement with wrong passphrase, got %v", err)
	}
	for i, b := range rawWrongPass {
		if b != 0 {
			t.Fatalf("expected rejected replacement passphrase byte %d wiped, got %d", i, b)
		}
	}
	gotKept, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub Deploy Key"})
	if err != nil {
		t.Fatalf("GetEntry after rejected replacement: %v", err)
	}
	if fp := reveal(t, gotKept, "fingerprint"); fp != firstFP {
		t.Fatalf("expected stored key kept after rejected replacement, fingerprint %q became %q", firstFP, fp)
	}
	gotKept.Zero()

	updatedNotes := "rotated to new cluster"
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "GitHub Deploy Key",
		RequestSecret: supply(&app.UpdateSSHKeyInput{Notes: &updatedNotes}),
	}); err != nil {
		t.Fatalf("Notes-only SSHKey update failed: %v", err)
	}

	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "GitHub Deploy Key",
		RequestSecret: supply(&app.UpdateSSHKeyInput{
			NewKey: app.GenerateSSHKey{Comment: "deploy-v2"},
		}),
	}); err != nil {
		t.Fatalf("Regenerate SSHKey update failed: %v", err)
	}

	gotReplaced, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: "GitHub Deploy Key"})
	if err != nil {
		t.Fatalf("GetEntry replaced SSHKey: %v", err)
	}
	defer gotReplaced.Zero()
	fp, pub, notes := reveal(t, gotReplaced, "fingerprint"), reveal(t, gotReplaced, "public_key"), reveal(t, gotReplaced, "notes")
	if fp == firstFP || !strings.HasSuffix(pub, " deploy-v2") || notes != "rotated to new cluster" {
		t.Fatalf("unexpected replaced SSHKey: fp=%q (old=%q) pub=%q notes=%q", fp, firstFP, pub, notes)
	}

	// Cross-kind guard: applying SSHKey update to a Login fails with ErrKindMismatch.
	if _, err := sess.AddEntry(ctx, app.AddEntryInput{
		Title:  "Regular Login",
		Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("pw")}},
	}); err != nil {
		t.Fatalf("add login: %v", err)
	}
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector:      "Regular Login",
		RequestSecret: supply(&app.UpdateSSHKeyInput{NewKey: app.GenerateSSHKey{}}),
	}); !errors.Is(err, entry.ErrKindMismatch) {
		t.Fatalf("expected ErrKindMismatch applying SSHKey update to Login, got %v", err)
	}
}
