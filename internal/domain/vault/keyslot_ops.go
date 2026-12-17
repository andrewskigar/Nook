package vault

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
)

var (
	ErrKeySlotNotFound      = errors.New("key slot not found")
	ErrEmptyKeySlotSelector = errors.New("key slot selector is required")
	ErrNoPasskeySlot        = errors.New("no passkey key slot enrolled")
	ErrLastKeySlot          = errors.New("cannot remove the last remaining key slot; vault lockout prevented")
)

// KeySlotSummary exposes public, non-sensitive Key Slot metadata safe for listing and CLI display.
type KeySlotSummary struct {
	ID        id.UUID
	VaultID   id.UUID
	Kind      SlotKind
	Label     string
	CreatedAt time.Time
}

// Summary projects a KeySlot into a KeySlotSummary devoid of salts or wrapped key ciphertexts.
func (s KeySlot) Summary() KeySlotSummary {
	return KeySlotSummary{
		ID:        s.ID,
		VaultID:   s.VaultID,
		Kind:      s.Kind,
		Label:     s.Label,
		CreatedAt: s.CreatedAt,
	}
}

// ShortID returns a compact 18-character UUIDv7 prefix for CLI tables and prefix lookup.
func (s KeySlotSummary) ShortID() string {
	return s.ID.Short()
}

// EnsureCanRemoveSlot verifies that targetID exists in slots and that removing it leaves at least one remaining Key Slot.
func EnsureCanRemoveSlot(slots []KeySlot, targetID id.UUID) error {
	if !slices.ContainsFunc(slots, func(s KeySlot) bool { return s.ID == targetID }) {
		return fmt.Errorf("%w: %s", ErrKeySlotNotFound, targetID.String())
	}
	if len(slots) <= 1 {
		return ErrLastKeySlot
	}
	return nil
}

// AmbiguousKeySlotError reports multiple Key Slots matching a label or UUID prefix selector.
type AmbiguousKeySlotError struct {
	Selector string
	Matches  []KeySlotSummary
}

func (e *AmbiguousKeySlotError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "key slot selector %q matched %d slots; specify a more specific slot ID prefix:\n", e.Selector, len(e.Matches))
	for _, m := range e.Matches {
		fmt.Fprintf(&b, "  %s  %s  (%s)\n", m.ShortID(), m.Label, m.Kind)
	}
	return strings.TrimRight(b.String(), "\n")
}

// ResolveKeySlotSelector locates a single KeySlot by full UUIDv7, case-insensitive Label, or unique ID prefix.
func ResolveKeySlotSelector(slots []KeySlot, selector string) (KeySlot, error) {
	matched, ambiguous, sel, err := id.ResolveSelector(
		slots,
		selector,
		func(s KeySlot) id.UUID { return s.ID },
		func(s KeySlot) string { return s.Label },
	)
	if errors.Is(err, id.ErrEmptySelector) {
		return KeySlot{}, ErrEmptyKeySlotSelector
	}
	if errors.Is(err, id.ErrNotFound) {
		return KeySlot{}, fmt.Errorf("%w: %q", ErrKeySlotNotFound, sel)
	}
	if len(ambiguous) > 0 {
		return KeySlot{}, newAmbiguousKeySlotError(sel, ambiguous)
	}
	return matched, err
}

// ResolvePasskeySlot locates the Passkey Key Slot to unlock with: when selector is non-empty it resolves
// among enrolled Passkey slots; when empty it selects the sole Passkey slot or returns AmbiguousKeySlotError.
func ResolvePasskeySlot(slots []KeySlot, selector string) (KeySlot, error) {
	var passkeySlots []KeySlot
	for _, s := range slots {
		if s.Kind == SlotKindPasskey && s.Passkey != nil {
			passkeySlots = append(passkeySlots, s)
		}
	}
	if len(passkeySlots) == 0 {
		return KeySlot{}, ErrNoPasskeySlot
	}

	sel := strings.TrimSpace(selector)
	switch {
	case sel != "":
		return ResolveKeySlotSelector(passkeySlots, sel)
	case len(passkeySlots) == 1:
		return passkeySlots[0], nil
	default:
		return KeySlot{}, newAmbiguousKeySlotError("passkey", passkeySlots)
	}
}

func newAmbiguousKeySlotError(sel string, slots []KeySlot) *AmbiguousKeySlotError {
	summaries := make([]KeySlotSummary, 0, len(slots))
	for _, s := range slots {
		summaries = append(summaries, s.Summary())
	}
	return &AmbiguousKeySlotError{
		Selector: sel,
		Matches:  summaries,
	}
}
