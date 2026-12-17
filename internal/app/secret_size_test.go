package app_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

// sizedValue is one credential a user can supply, with its limit and how to add and update an Entry with it.
type sizedValue struct {
	limit  secret.SizeLimit
	make   func(t *testing.T, size int) []byte
	add    func(raw []byte) app.AddSecretInput
	update func(raw []byte) app.UpdateSecretInput
}

func filler(_ *testing.T, size int) []byte { return bytes.Repeat([]byte("x"), size) }

// paddedPrivateKey is a valid private key file of exactly size bytes: PEM allows text before the block.
func paddedPrivateKey(t *testing.T, size int) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	key := pem.EncodeToMemory(block)
	return append(append(filler(t, size-len(key)-1), '\n'), key...)
}

var sizedValues = map[string]sizedValue{
	"Login password": {
		limit: secret.LineLimit, make: filler,
		add: func(raw []byte) app.AddSecretInput {
			return &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.TakeBytes(raw)}}
		},
		update: newPassword,
	},
	"API Token": {
		limit: secret.LineLimit, make: filler,
		add: func(raw []byte) app.AddSecretInput { return &app.AddAPITokenInput{Token: secret.TakeBytes(raw)} },
		update: func(raw []byte) app.UpdateSecretInput {
			return app.SecretChange{Change: secret.APITokenChange{NewToken: secret.TakeBytes(raw)}}
		},
	},
	"Secure Note content": {
		limit: secret.TextLimit, make: filler,
		add: func(raw []byte) app.AddSecretInput { return &app.AddSecureNoteInput{Content: secret.TakeBytes(raw)} },
		update: func(raw []byte) app.UpdateSecretInput {
			return app.SecretChange{Change: secret.SecureNoteChange{NewContent: secret.TakeBytes(raw)}}
		},
	},
	"SSH private key": {
		limit: secret.TextLimit, make: paddedPrivateKey,
		add: func(raw []byte) app.AddSecretInput {
			return &app.AddSSHKeyInput{Source: app.ImportSSHKey{PrivateKey: secret.TakeBytes(raw)}}
		},
		update: func(raw []byte) app.UpdateSecretInput {
			return &app.UpdateSSHKeyInput{NewKey: app.ImportSSHKey{PrivateKey: secret.TakeBytes(raw)}}
		},
	},
	"SSH key passphrase": {
		limit: secret.LineLimit, make: filler,
		add: func(raw []byte) app.AddSecretInput {
			return &app.AddSSHKeyInput{Source: app.GenerateSSHKey{Passphrase: secret.TakeBytes(raw)}}
		},
		update: func(raw []byte) app.UpdateSecretInput {
			return &app.UpdateSSHKeyInput{NewKey: app.GenerateSSHKey{Passphrase: secret.TakeBytes(raw)}}
		},
	},
}

func TestAddAndUpdate_EnforceSizeLimitOfEveryCredential(t *testing.T) {
	for name, v := range sizedValues {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			h := newEntryTestHarness(t, time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC))
			sess := h.unlock(t)

			over := v.make(t, int(v.limit)+1)
			if _, err := sess.AddEntry(ctx, app.AddEntryInput{Title: "Big", Secret: v.add(over)}); !errors.Is(err, secret.ErrTooLarge) {
				t.Fatalf("add over the limit: err = %v, want ErrTooLarge", err)
			}
			requireWiped(t, over)
			if metas, err := sess.ListEntries(ctx, entry.Filter{AllStatuses: true}); err != nil || len(metas) != 0 {
				t.Fatalf("a rejected add stored %d Entries (err=%v)", len(metas), err)
			}

			if _, err := sess.AddEntry(ctx, app.AddEntryInput{Title: "Big", Secret: v.add(v.make(t, int(v.limit)))}); err != nil {
				t.Fatalf("add at the limit: %v", err)
			}

			over = v.make(t, int(v.limit)+1)
			_, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "Big", Title: new("Renamed"), RequestSecret: supply(v.update(over))})
			if !errors.Is(err, secret.ErrTooLarge) {
				t.Fatalf("update over the limit: err = %v, want ErrTooLarge", err)
			}
			requireWiped(t, over)
			if metas, err := sess.ListEntries(ctx, entry.Filter{}); err != nil || len(metas) != 1 || metas[0].Title != "Big" {
				t.Fatalf("a rejected update changed the Entry: %+v (err=%v)", metas, err)
			}

			if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "Big", RequestSecret: supply(v.update(v.make(t, int(v.limit))))}); err != nil {
				t.Fatalf("update at the limit: %v", err)
			}
		})
	}
}

// storeOversizedLogin writes an Entry past the action layer, as a version of Nook with a higher limit would have.
func storeOversizedLogin(t *testing.T, h entryTestHarness, title string, password []byte) {
	t.Helper()
	ctx := t.Context()
	header, slots, err := h.store.ReadVaultMetadata(ctx, h.vaultPath)
	if err != nil {
		t.Fatalf("ReadVaultMetadata: %v", err)
	}
	vaultKey, err := h.env.UnwrapMasterPasswordSlot(header, slots[0], vaulttest.MasterPassword("master-secret-123"))
	if err != nil {
		t.Fatalf("UnwrapMasterPasswordSlot: %v", err)
	}
	defer vaultKey.Zero()
	cipher, err := h.env.OpenEntryCipher(header, vaultKey)
	if err != nil {
		t.Fatalf("OpenEntryCipher: %v", err)
	}
	defer cipher.Zero()

	now := h.clock.now
	entryID, err := id.NewV7(now, rand.Reader)
	if err != nil {
		t.Fatalf("NewV7: %v", err)
	}
	metaBlob, err := cipher.SealMetadata(entry.Metadata{
		ID: entryID, Title: title, Kind: secret.KindLogin, Status: entry.StatusActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("SealMetadata: %v", err)
	}
	secretBlob, err := cipher.SealSecret(entryID, &secret.Login{Password: secret.NewBytes(password)})
	if err != nil {
		t.Fatalf("SealSecret: %v", err)
	}
	store, err := h.store.OpenSession(ctx, h.vaultPath)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.InEntryWriteTx(ctx, func(tx app.EntryWriteTx) error {
		return tx.InsertEntryCiphertexts(ctx, entryID, metaBlob, secretBlob)
	}); err != nil {
		t.Fatalf("InsertEntryCiphertexts: %v", err)
	}
}

func TestOversizedStoredEntry_StaysUsable(t *testing.T) {
	ctx := t.Context()
	h := newEntryTestHarness(t, time.Date(2026, 12, 17, 16, 10, 0, 0, time.UTC))
	password := filler(t, int(secret.LineLimit)+1)
	storeOversizedLogin(t, h, "Legacy", password)
	sess := h.unlock(t)

	read := func(selector string) {
		t.Helper()
		got, err := sess.GetEntry(ctx, app.GetEntryInput{Selector: selector})
		if err != nil {
			t.Fatalf("GetEntry: %v", err)
		}
		defer got.Zero()
		if reveal(t, got, "password") != string(password) {
			t.Fatal("the stored password must come back unchanged")
		}
	}
	read("Legacy")
	if metas, err := sess.ListEntries(ctx, entry.Filter{}); err != nil || len(metas) != 1 {
		t.Fatalf("ListEntries = %d Entries, %v", len(metas), err)
	}
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{Selector: "Legacy", Title: new("Legacy 2")}); err != nil {
		t.Fatalf("update Metadata: %v", err)
	}
	// A change that leaves the oversized password alone is not a new password.
	if _, err := sess.UpdateEntry(ctx, app.UpdateEntryInput{
		Selector: "Legacy 2",
		RequestSecret: func(context.Context, entry.Metadata) (app.UpdateSecretInput, error) {
			return &app.UpdateLoginInput{Notes: new("imported")}, nil
		},
	}); err != nil {
		t.Fatalf("update notes: %v", err)
	}
	read("Legacy 2")
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Legacy 2"}); err != nil {
		t.Fatalf("ArchiveEntry: %v", err)
	}
	read("Legacy 2")
}
