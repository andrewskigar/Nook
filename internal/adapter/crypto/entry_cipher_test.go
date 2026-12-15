package crypto_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestEntryCipher_SplitSubkeysRoundTripAndNoPlaintextLeak(t *testing.T) {
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader)

	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	cipher, err := env.NewEntryCipher(header, vaultKey)
	if err != nil {
		t.Fatalf("NewEntryCipher failed: %v", err)
	}
	defer cipher.Zero()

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

	metaBlob, err := cipher.SealMetadata(e.Metadata)
	if err != nil {
		t.Fatalf("SealMetadata: %v", err)
	}
	secretBlob, err := cipher.SealSecret(e.Metadata.ID, e.Secret)
	if err != nil {
		t.Fatalf("SealSecret: %v", err)
	}

	for _, needle := range []string{"GitHub Enterprise", "andrew@corp.example", "super-secret-pw-99", "recovery-code-xyz", "older-pw-88"} {
		if bytes.Contains(metaBlob, []byte(needle)) || bytes.Contains(secretBlob, []byte(needle)) {
			t.Fatalf("plaintext %q leaked into raw ciphertext blob", needle)
		}
	}

	gotMeta, err := cipher.OpenMetadata(eid, metaBlob)
	if err != nil {
		t.Fatalf("OpenMetadata: %v", err)
	}
	if !reflect.DeepEqual(gotMeta, e.Metadata) {
		t.Fatalf("metadata mismatch:\ngot:  %+v\nwant: %+v", gotMeta, e.Metadata)
	}

	gotSecVal, err := cipher.OpenSecret(eid, secretBlob)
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
	env := crypto.NewEnvelope(rand.Reader)
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	cipher, err := env.NewEntryCipher(header, vaultKey)
	if err != nil {
		t.Fatalf("NewEntryCipher: %v", err)
	}

	id1, _ := id.NewV7(now, rand.Reader)
	id2, _ := id.NewV7(now.Add(time.Millisecond), rand.Reader)
	login, _ := secret.NewLogin(secret.NewString("pw-1"), "")
	e1, _ := entry.New(entry.NewParams{ID: id1, Title: "One", Secret: login, Now: now})
	defer e1.Zero()

	metaBlob, _ := cipher.SealMetadata(e1.Metadata)
	secretBlob, _ := cipher.SealSecret(id1, e1.Secret)

	// Swapping blobs onto a different Entry ID must fail AAD check.
	if _, err := cipher.OpenMetadata(id2, metaBlob); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Metadata under wrong EntryID, got %v", err)
	}
	if _, err := cipher.OpenSecret(id2, secretBlob); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Secret under wrong EntryID, got %v", err)
	}

	// Swapping Metadata ciphertext into OpenSecret (or vice-versa) must fail both subkey and BlobKind AAD.
	if _, err := cipher.OpenSecret(id1, metaBlob); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Metadata blob as Secret, got %v", err)
	}
	if _, err := cipher.OpenMetadata(id1, secretBlob); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed when opening Secret blob as Metadata, got %v", err)
	}

	// Flipping a bit in secretBlob must fail AEAD authentication.
	tampered := append([]byte(nil), secretBlob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := cipher.OpenSecret(id1, tampered); !errors.Is(err, crypto.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed on tampered Secret blob, got %v", err)
	}

	// Zeroing cipher prevents any subsequent decryption.
	cipher.Zero()
	if _, err := cipher.OpenSecret(id1, secretBlob); !errors.Is(err, crypto.ErrCipherClosed) {
		t.Fatalf("expected ErrCipherClosed after Zero(), got %v", err)
	}
}

func TestEntryCipher_SSHKeyRehydratesDirectlyWithoutReParsingEncryptedPEMOnRead(t *testing.T) {
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader)
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	cipher, err := env.NewEntryCipher(header, vaultKey)
	if err != nil {
		t.Fatalf("NewEntryCipher: %v", err)
	}
	defer cipher.Zero()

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

	blob, err := cipher.SealSecret(eid, sshSec)
	if err != nil {
		t.Fatalf("SealSecret SSHKey: %v", err)
	}
	opened, err := cipher.OpenSecret(eid, blob)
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

func TestEntryCipher_ConcurrentAccessAndZero(t *testing.T) {
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	env := crypto.NewEnvelope(rand.Reader)
	header, _ := vault.NewHeader(now, rand.Reader)
	vaultKey, _ := vault.NewVaultKey(rand.Reader)
	defer vaultKey.Zero()

	cipher, err := env.NewEntryCipher(header, vaultKey)
	if err != nil {
		t.Fatalf("NewEntryCipher: %v", err)
	}

	eid, _ := id.NewV7(now, rand.Reader)
	meta := entry.Metadata{
		ID:        eid,
		Title:     "Concurrent",
		Kind:      secret.KindLogin,
		Status:    entry.StatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	metaBlob, err := cipher.SealMetadata(meta)
	if err != nil {
		t.Fatalf("SealMetadata: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, openErr := cipher.OpenMetadata(eid, metaBlob)
				if openErr != nil && !errors.Is(openErr, crypto.ErrCipherClosed) {
					t.Errorf("unexpected OpenMetadata error: %v", openErr)
					return
				}
			}
		}()
	}
	cipher.Zero()
	wg.Wait()

	if _, err := cipher.OpenMetadata(eid, metaBlob); !errors.Is(err, crypto.ErrCipherClosed) {
		t.Fatalf("expected ErrCipherClosed after Zero, got %v", err)
	}
}
