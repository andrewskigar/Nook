package vault_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestVault_KeyAndHeaderEntropyErrorsAndSlotValidation(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if _, err := vault.NewVaultKey(nil); err == nil {
		t.Fatal("expected error for nil entropy in NewVaultKey")
	}
	if _, err := vault.NewVaultKey(bytes.NewReader([]byte{1, 2, 3})); err == nil {
		t.Fatal("expected error for short entropy in NewVaultKey")
	}
	if _, err := vault.NewHeader(now, nil); err == nil {
		t.Fatal("expected error for nil entropy in NewHeader")
	}

	header, _ := vault.NewHeader(now, rand.Reader)
	slotID, _ := id.NewV7(now, rand.Reader)
	validArgon := vault.DefaultArgon2Params()
	validArgon.Salt = make([]byte, vault.DefaultSaltLength)
	validPK := vault.PasskeyParams{
		RPID:         vault.DefaultPasskeyRPID,
		CredentialID: []byte("cred-1"),
		Salt:         make([]byte, vault.PasskeySaltLength),
	}

	cases := map[string]struct {
		slot vault.KeySlot
		want error
	}{
		"zero slot ID": {
			slot: vault.KeySlot{
				VaultID: header.ID, Kind: vault.SlotKindMasterPassword, Label: "pw",
				Argon2: &validArgon, WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"zero vault ID": {
			slot: vault.KeySlot{
				ID: slotID, Kind: vault.SlotKindMasterPassword, Label: "pw",
				Argon2: &validArgon, WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"empty wrapped key": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindMasterPassword, Label: "pw",
				Argon2: &validArgon, CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"missing argon2 params": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindMasterPassword, Label: "pw",
				WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"invalid argon2 params": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindMasterPassword, Label: "pw",
				Argon2: &vault.Argon2Params{}, WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidArgon2Params,
		},
		"missing passkey params": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindPasskey, Label: "pk",
				WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"invalid passkey params": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindPasskey, Label: "pk",
				Passkey: &vault.PasskeyParams{}, WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidPasskeyParams,
		},
		"unsupported kind": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKind("biometric"), Label: "bio",
				WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"blank label": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindMasterPassword, Label: "   ",
				Argon2: &validArgon, WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"oversized wrapped key": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindMasterPassword, Label: "pw",
				Argon2: &validArgon, WrappedKey: make([]byte, vault.MaxWrappedKeyLength+1), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"master password slot contaminated with passkey params": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindMasterPassword, Label: "pw",
				Argon2: &validArgon, Passkey: &validPK, WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
		"passkey slot contaminated with argon2 params": {
			slot: vault.KeySlot{
				ID: slotID, VaultID: header.ID, Kind: vault.SlotKindPasskey, Label: "pk",
				Argon2: &validArgon, Passkey: &validPK, WrappedKey: []byte("w"), CreatedAt: now,
			},
			want: vault.ErrInvalidKeySlot,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if err := tc.slot.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("slot.Validate() = %v, want %v", err, tc.want)
			}
		})
	}

	// AmbiguousKeySlotError formatting.
	slot, err := vault.NewPasskeySlot(slotID, header.ID, "YubiKey", validPK, []byte("wrapped"), now)
	if err != nil {
		t.Fatalf("NewPasskeySlot: %v", err)
	}
	amb := &vault.AmbiguousKeySlotError{
		Selector: "passkey",
		Matches:  []vault.KeySlotSummary{slot.Summary(), slot.Summary()},
	}
	if msg := amb.Error(); !strings.Contains(msg, "YubiKey") || !strings.Contains(msg, slot.Summary().ShortID()) {
		t.Fatalf("unexpected AmbiguousKeySlotError.Error(): %q", msg)
	}
}
