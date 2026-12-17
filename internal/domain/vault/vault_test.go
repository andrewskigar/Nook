package vault_test

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

func TestNewVaultKeyAndHeaderAndMasterPasswordValidation(t *testing.T) {
	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)

	header, err := vault.NewHeader(now, rand.Reader)
	if err != nil {
		t.Fatalf("unexpected header error: %v", err)
	}
	if header.ID.IsZero() || header.FormatVersion != vault.CurrentFormatVersion || !header.CreatedAt.Equal(now) {
		t.Fatalf("unexpected vault header: %+v", header)
	}
	if err := header.Validate(); err != nil {
		t.Fatalf("expected valid header, got %v", err)
	}
	if err := (vault.Header{FormatVersion: vault.CurrentFormatVersion}).Validate(); err == nil {
		t.Fatal("expected error for zero header ID")
	}
	if err := (vault.Header{ID: header.ID, FormatVersion: 99}).Validate(); err == nil {
		t.Fatal("expected error for unsupported format version")
	}

	vk, err := vault.NewVaultKey(rand.Reader)
	if err != nil {
		t.Fatalf("unexpected vault key error: %v", err)
	}
	defer vk.Zero()
	if vk.Len() != vault.VaultKeyLength {
		t.Fatalf("expected %d-byte Vault Key, got %d", vault.VaultKeyLength, vk.Len())
	}

	if err := vault.ValidateMasterPassword(nil); !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("expected ErrEmptyMasterPassword for nil password, got %v", err)
	}
	empty := secret.NewString("")
	if err := vault.ValidateMasterPassword(empty); !errors.Is(err, vault.ErrEmptyMasterPassword) {
		t.Fatalf("expected ErrEmptyMasterPassword for empty password, got %v", err)
	}
	valid := secret.NewString("correct-horse-battery-staple")
	defer valid.Zero()
	if err := vault.ValidateMasterPassword(valid); err != nil {
		t.Fatalf("expected valid master password, got %v", err)
	}
	if vault.IsShortMasterPassword(valid) {
		t.Fatal("expected 28-char master password not to be flagged as short")
	}
	short := secret.NewString("short-pw")
	defer short.Zero()
	if !vault.IsShortMasterPassword(short) {
		t.Fatal("expected 8-char master password to be flagged as short")
	}
}

func TestDefaultArgon2ParamsAndKeySlotValidation(t *testing.T) {
	params := vault.DefaultArgon2Params()
	if params.MemoryKiB != 64*1024 || params.Iterations != 3 || params.Parallelism != 4 {
		t.Fatalf("unexpected default Argon2id parameters: %+v", params)
	}

	if err := params.Validate(); !errors.Is(err, vault.ErrInvalidArgon2Params) {
		t.Fatalf("expected ErrInvalidArgon2Params when salt is missing, got %v", err)
	}

	params.Salt = make([]byte, vault.DefaultSaltLength)
	if err := params.Validate(); err != nil {
		t.Fatalf("expected valid Argon2id parameters with 16-byte salt, got %v", err)
	}

	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	header, err := vault.NewHeader(now, rand.Reader)
	if err != nil {
		t.Fatalf("unexpected header error: %v", err)
	}

	slotID, err := id.NewV7(now, rand.Reader)
	if err != nil {
		t.Fatalf("unexpected slot ID error: %v", err)
	}
	slot, err := vault.NewMasterPasswordSlot(slotID, header.ID, "Master Password", params, []byte("wrapped-ciphertext"), now)
	if err != nil {
		t.Fatalf("unexpected slot creation error: %v", err)
	}
	if slot.Kind != vault.SlotKindMasterPassword || slot.ID != slotID || slot.VaultID != header.ID {
		t.Fatalf("unexpected slot metadata: %+v", slot)
	}

	// Upper bounds reject crafted/corrupted Vault parameters before KDF execution.
	overMem := params
	overMem.MemoryKiB = vault.MaxArgon2MemoryKiB + 1
	if err := overMem.Validate(); !errors.Is(err, vault.ErrInvalidArgon2Params) {
		t.Fatalf("expected ErrInvalidArgon2Params for excessive memory, got %v", err)
	}
	overIter := params
	overIter.Iterations = vault.MaxArgon2Iterations + 1
	if err := overIter.Validate(); !errors.Is(err, vault.ErrInvalidArgon2Params) {
		t.Fatalf("expected ErrInvalidArgon2Params for excessive iterations, got %v", err)
	}
	overPar := params
	overPar.Parallelism = vault.MaxArgon2Parallelism + 1
	if err := overPar.Validate(); !errors.Is(err, vault.ErrInvalidArgon2Params) {
		t.Fatalf("expected ErrInvalidArgon2Params for excessive parallelism, got %v", err)
	}
	overSalt := params
	overSalt.Salt = make([]byte, vault.MaxArgon2SaltLength+1)
	if err := overSalt.Validate(); !errors.Is(err, vault.ErrInvalidArgon2Params) {
		t.Fatalf("expected ErrInvalidArgon2Params for excessive salt, got %v", err)
	}
}

func TestKeySlot_SummarySelectorAndLastSlotLockoutGuard(t *testing.T) {
	now := time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)
	header, _ := vault.NewHeader(now, rand.Reader)
	params := vault.DefaultArgon2Params()
	params.Salt = make([]byte, vault.DefaultSaltLength)

	id1, _ := id.Parse("0193a111-1111-7111-8111-111111111111")
	id2, _ := id.Parse("0193a111-1111-7222-8222-222222222222")

	slot1, err := vault.NewMasterPasswordSlot(id1, header.ID, "Master Password", params, []byte("wrapped-1"), now)
	if err != nil {
		t.Fatalf("slot1: %v", err)
	}
	slot2, err := vault.NewMasterPasswordSlot(id2, header.ID, "Backup Password", params, []byte("wrapped-2"), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("slot2: %v", err)
	}

	summary := slot1.Summary()
	if summary.ID != id1 || summary.Label != "Master Password" || summary.ShortID() != id1.String()[:18] {
		t.Fatalf("unexpected KeySlotSummary: %+v", summary)
	}

	// Single-slot Vault refuses removal with ErrLastKeySlot!
	if err := vault.EnsureCanRemoveSlot([]vault.KeySlot{slot1}, id1); !errors.Is(err, vault.ErrLastKeySlot) {
		t.Fatalf("expected ErrLastKeySlot when only 1 KeySlot remains, got %v", err)
	}

	// Two-slot Vault permits removing an existing slot and rejects unknown slot IDs.
	twoSlots := []vault.KeySlot{slot1, slot2}
	if err := vault.EnsureCanRemoveSlot(twoSlots, id2); err != nil {
		t.Fatalf("expected removal permitted when 2 KeySlots exist, got %v", err)
	}
	missingID, _ := id.Parse("0193b999-9999-7999-8999-999999999999")
	if err := vault.EnsureCanRemoveSlot(twoSlots, missingID); !errors.Is(err, vault.ErrKeySlotNotFound) {
		t.Fatalf("expected ErrKeySlotNotFound, got %v", err)
	}

	// Selector resolution by full UUID, ShortID prefix, label, and shared-prefix disambiguation.
	if got, err := vault.ResolveKeySlotSelector(twoSlots, id2.String()); err != nil || got.ID != id2 {
		t.Fatalf("expected exact UUID match slot2, got %+v err=%v", got, err)
	}
	if got, err := vault.ResolveKeySlotSelector(twoSlots, slot1.Summary().ShortID()); err != nil || got.ID != id1 {
		t.Fatalf("expected ShortID prefix match slot1, got %+v err=%v", got, err)
	}
	if got, err := vault.ResolveKeySlotSelector(twoSlots, "backup password"); err != nil || got.ID != id2 {
		t.Fatalf("expected case-insensitive label match slot2, got %+v err=%v", got, err)
	}
	if _, err := vault.ResolveKeySlotSelector(twoSlots, "0193a111"); err == nil {
		t.Fatal("expected *vault.AmbiguousKeySlotError on shared prefix, got nil")
	} else if _, ok := errors.AsType[*vault.AmbiguousKeySlotError](err); !ok {
		t.Fatalf("expected *vault.AmbiguousKeySlotError on shared prefix, got %v", err)
	}
}

func TestPasskeySlot_ValidationAndDefaults(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	header, _ := vault.NewHeader(now, rand.Reader)
	slotID, _ := id.NewV7(now, rand.Reader)

	invalidSalt := vault.PasskeyParams{
		RPID:         vault.DefaultPasskeyRPID,
		CredentialID: []byte("cred-123"),
		Salt:         []byte("short-salt"),
	}
	if _, err := vault.NewPasskeySlot(slotID, header.ID, "", invalidSalt, []byte("wrapped"), now); !errors.Is(err, vault.ErrInvalidPasskeyParams) {
		t.Fatalf("expected ErrInvalidPasskeyParams for non-32-byte salt, got %v", err)
	}

	validParams := vault.PasskeyParams{
		RPID:         vault.DefaultPasskeyRPID,
		CredentialID: []byte("cred-123"),
		Salt:         make([]byte, vault.PasskeySaltLength),
	}
	slot, err := vault.NewPasskeySlot(slotID, header.ID, "", validParams, []byte("wrapped"), now)
	if err != nil {
		t.Fatalf("NewPasskeySlot failed: %v", err)
	}
	if slot.Kind != vault.SlotKindPasskey || slot.Label != vault.DefaultPasskeySlotLabel || slot.Passkey == nil {
		t.Fatalf("unexpected Passkey KeySlot: %+v", slot)
	}

	overRP := validParams
	overRP.RPID = string(make([]byte, vault.MaxPasskeyRPIDLength+1))
	if err := overRP.Validate(); !errors.Is(err, vault.ErrInvalidPasskeyParams) {
		t.Fatalf("expected ErrInvalidPasskeyParams for oversized RPID, got %v", err)
	}
	paddedOverRP := validParams
	paddedOverRP.RPID = "   " + strings.Repeat("a", vault.MaxPasskeyRPIDLength-2)
	if err := paddedOverRP.Validate(); !errors.Is(err, vault.ErrInvalidPasskeyParams) {
		t.Fatalf("expected ErrInvalidPasskeyParams for whitespace-padded >255-byte RPID, got %v", err)
	}
	overCred := validParams
	overCred.CredentialID = make([]byte, vault.MaxPasskeyCredentialIDLength+1)
	if err := overCred.Validate(); !errors.Is(err, vault.ErrInvalidPasskeyParams) {
		t.Fatalf("expected ErrInvalidPasskeyParams for oversized CredentialID, got %v", err)
	}
}
