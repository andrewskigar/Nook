package vaultfile

import (
	"bytes"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestEntryCipher_SplitSubkeysRoundTripAndNoPlaintextLeak(t *testing.T) {
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)

	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	cipher, err := newEntryCipher(rand.Reader, header, vaultKey)
	if err != nil {
		t.Fatalf("newEntryCipher failed: %v", err)
	}
	defer cipher.zero()

	eid, _ := id.NewV7(now, rand.Reader)
	login, _ := secret.NewLogin(secret.NewString("super-secret-pw-99"), "recovery-code-xyz")
	login.History = []secret.RotationHistoryEntry{
		{
			Value:     secret.NewString("older-pw-88"),
			RotatedAt: now.Add(-24 * time.Hour),
		},
	}
	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      "GitHub Enterprise",
		Username:   "andrew@corp.example",
		PrimaryURL: "https://github.corp.example",
		Tags:       []string{"Work", "Git"},
		Secret:     login,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("entry.New: %v", err)
	}
	defer e.Zero()

	metaBlob, err := cipher.sealMetadata(e.Metadata)
	if err != nil {
		t.Fatalf("SealMetadata: %v", err)
	}
	secretBlob, err := cipher.sealSecret(e.Metadata.ID, e.Secret)
	if err != nil {
		t.Fatalf("SealSecret: %v", err)
	}

	for _, needle := range []string{"GitHub Enterprise", "andrew@corp.example", "super-secret-pw-99", "recovery-code-xyz", "older-pw-88"} {
		if bytes.Contains(metaBlob, []byte(needle)) || bytes.Contains(secretBlob, []byte(needle)) {
			t.Fatalf("plaintext %q leaked into raw ciphertext blob", needle)
		}
	}

	gotMeta, err := cipher.openMetadata(eid, metaBlob)
	if err != nil {
		t.Fatalf("OpenMetadata: %v", err)
	}
	if !reflect.DeepEqual(gotMeta, e.Metadata) {
		t.Fatalf("metadata mismatch:\ngot:  %+v\nwant: %+v", gotMeta, e.Metadata)
	}

	gotSecVal, err := cipher.openSecret(eid, secretBlob)
	if err != nil {
		t.Fatalf("OpenSecret: %v", err)
	}
	defer gotSecVal.Zero()

	gotLogin, ok := gotSecVal.(*secret.Login)
	if !ok {
		t.Fatalf("expected *secret.Login, got %T", gotSecVal)
	}
	if gotLogin.Password.UnsafeString() != "super-secret-pw-99" || gotLogin.Notes != "recovery-code-xyz" {
		t.Fatalf("unexpected decrypted login: password=%q notes=%q", gotLogin.Password.UnsafeString(), gotLogin.Notes)
	}
	if len(gotLogin.History) != 1 || gotLogin.History[0].Value.UnsafeString() != "older-pw-88" {
		t.Fatalf("unexpected decrypted history: %+v", gotLogin.History)
	}
}

func TestEntryCipher_RejectsCrossEntrySwapCrossBlobKindSwapTamperAndPostZeroUse(t *testing.T) {
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	cipher, err := newEntryCipher(rand.Reader, header, vaultKey)
	if err != nil {
		t.Fatalf("newEntryCipher: %v", err)
	}

	id1, _ := id.NewV7(now, rand.Reader)
	id2, _ := id.NewV7(now.Add(time.Millisecond), rand.Reader)
	login, _ := secret.NewLogin(secret.NewString("pw-1"), "")
	e1, _ := entry.New(entry.NewParams{ID: id1, Title: "One", Secret: login, Now: now})
	defer e1.Zero()

	metaBlob, _ := cipher.sealMetadata(e1.Metadata)
	secretBlob, _ := cipher.sealSecret(id1, e1.Secret)

	// Swapping blobs onto a different Entry ID must fail AAD check.
	if _, err := cipher.openMetadata(id2, metaBlob); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Metadata under wrong EntryID, got %v", err)
	}
	if _, err := cipher.openSecret(id2, secretBlob); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Secret under wrong EntryID, got %v", err)
	}

	// Swapping Metadata ciphertext into OpenSecret (or vice-versa) must fail both subkey and BlobKind AAD.
	if _, err := cipher.openSecret(id1, metaBlob); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Metadata blob as Secret, got %v", err)
	}
	if _, err := cipher.openMetadata(id1, secretBlob); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Secret blob as Metadata, got %v", err)
	}

	// Flipping a bit in secretBlob must fail AEAD authentication.
	tampered := append([]byte(nil), secretBlob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := cipher.openSecret(id1, tampered); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed on tampered Secret blob, got %v", err)
	}

	// Zeroing cipher prevents any subsequent decryption.
	cipher.zero()
	if _, err := cipher.openSecret(id1, secretBlob); !errors.Is(err, errCipherClosed) {
		t.Fatalf("expected errCipherClosed after zero(), got %v", err)
	}
}

func TestEntryCipher_SSHKeyRehydratesDirectlyWithoutReParsingEncryptedPEMOnRead(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	cipher, err := newEntryCipher(rand.Reader, header, vaultKey)
	if err != nil {
		t.Fatalf("newEntryCipher: %v", err)
	}
	defer cipher.zero()

	eid, _ := id.NewV7(now, rand.Reader)
	// Synthetic non-PEM PrivateKey proves OpenSecret rehydrates directly from authenticated fields
	// rather than running bcrypt_pbkdf PEM decryption on every read (ADR-0003).
	material, err := secret.NewSSHKeyMaterial(
		secret.NewString("SYNTHETIC-ENCRYPTED-OPENSSH-BLOCK"),
		secret.NewString("stored-passphrase"),
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDirectRehydrate",
		"SHA256:directRehydrateFP123",
	)
	if err != nil {
		t.Fatalf("NewSSHKeyMaterial: %v", err)
	}
	sshSec, err := secret.NewSSHKey(material, "fast read note")
	if err != nil {
		t.Fatalf("NewSSHKey: %v", err)
	}
	defer sshSec.Zero()

	blob, err := cipher.sealSecret(eid, sshSec)
	if err != nil {
		t.Fatalf("SealSecret SSHKey: %v", err)
	}
	opened, err := cipher.openSecret(eid, blob)
	if err != nil {
		t.Fatalf("OpenSecret SSHKey: %v", err)
	}
	defer opened.Zero()

	got := opened.(*secret.SSHKey)
	if got.PrivateKey.UnsafeString() != "SYNTHETIC-ENCRYPTED-OPENSSH-BLOCK" ||
		got.Passphrase.UnsafeString() != "stored-passphrase" ||
		got.PublicKey != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDirectRehydrate" ||
		got.Fingerprint != "SHA256:directRehydrateFP123" ||
		got.Notes != "fast read note" {
		t.Fatalf("unexpected rehydrated SSHKey: %+v", got)
	}
}

func TestEntryCipher_RejectsBadInputsAndUseAfterZero(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	header, _ := vault.NewHeader(now, rand.Reader)
	vk, _ := vault.NewVaultKey(rand.Reader)
	defer vk.Zero()

	if _, err := newEntryCipher(nil, header, vk); err == nil {
		t.Fatal("expected error for nil entropy")
	}
	if _, err := newEntryCipher(rand.Reader, vault.Header{FormatVersion: vault.CurrentFormatVersion}, vk); err == nil {
		t.Fatal("expected error for zero vault header ID")
	}
	if _, err := newEntryCipher(rand.Reader, vault.Header{ID: header.ID, FormatVersion: 99}, vk); err == nil {
		t.Fatal("expected error for unsupported format version")
	}
	if _, err := newEntryCipher(rand.Reader, header, secret.NewString("short")); !errors.Is(err, vault.ErrInvalidVaultKey) {
		t.Fatalf("short Vault Key: err = %v, want ErrInvalidVaultKey", err)
	}

	cipher, err := newEntryCipher(rand.Reader, header, vk)
	if err != nil {
		t.Fatalf("newEntryCipher: %v", err)
	}

	eid, _ := id.NewV7(now, rand.Reader)
	meta := entry.Metadata{
		ID: eid, Title: "GitHub", Kind: secret.KindLogin,
		Status: entry.StatusActive, CreatedAt: now, UpdatedAt: now,
	}
	login, _ := secret.NewLogin(secret.NewString("pw"), "")
	defer login.Zero()

	metaBlob, err := cipher.sealMetadata(meta)
	if err != nil {
		t.Fatalf("sealMetadata: %v", err)
	}
	secBlob, err := cipher.sealSecret(eid, login)
	if err != nil {
		t.Fatalf("sealSecret: %v", err)
	}
	if _, err := cipher.sealSecret(id.UUID{}, login); err == nil {
		t.Fatal("expected error sealing a Secret without an Entry ID")
	}

	cipher.zero()
	if _, err := cipher.sealMetadata(meta); !errors.Is(err, errCipherClosed) {
		t.Fatalf("sealMetadata after zero: err = %v, want errCipherClosed", err)
	}
	if _, err := cipher.openMetadata(eid, metaBlob); !errors.Is(err, errCipherClosed) {
		t.Fatalf("openMetadata after zero: err = %v, want errCipherClosed", err)
	}
	if _, err := cipher.sealSecret(eid, login); !errors.Is(err, errCipherClosed) {
		t.Fatalf("sealSecret after zero: err = %v, want errCipherClosed", err)
	}
	if _, err := cipher.openSecret(eid, secBlob); !errors.Is(err, errCipherClosed) {
		t.Fatalf("openSecret after zero: err = %v, want errCipherClosed", err)
	}
}
