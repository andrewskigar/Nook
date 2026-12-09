package vault

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
)

const (
	shortSlotIDLength     = 18
	minSlotIDPrefixHexLen = 4
)

var (
	ErrKeySlotNotFound      = errors.New("key slot not found")
	ErrEmptyKeySlotSelector = errors.New("key slot selector is required")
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
	str := s.ID.String()
	if len(str) <= shortSlotIDLength {
		return str
	}
	return str[:shortSlotIDLength]
}

// EnsureCanRemoveSlot verifies that targetID exists in slots and that removing it leaves at least one remaining Key Slot.
func EnsureCanRemoveSlot(slots []KeySlot, targetID id.UUID) error {
	found := false
	for _, s := range slots {
		if s.ID == targetID {
			found = true
			break
		}
	}
	if !found {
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
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return KeySlot{}, ErrEmptyKeySlotSelector
	}

	if exactID, err := id.Parse(sel); err == nil {
		for _, s := range slots {
			if s.ID == exactID {
				return s, nil
			}
		}
		return KeySlot{}, fmt.Errorf("%w: %q", ErrKeySlotNotFound, sel)
	}

	var labelMatches []KeySlot
	for _, s := range slots {
		if strings.EqualFold(s.Label, sel) {
			labelMatches = append(labelMatches, s)
		}
	}
	if len(labelMatches) == 1 {
		return labelMatches[0], nil
	}
	if len(labelMatches) > 1 {
		return KeySlot{}, newAmbiguousKeySlotError(sel, labelMatches)
	}

	if normPrefix, ok := normalizeSlotHexPrefix(sel); ok {
		var prefixMatches []KeySlot
		for _, s := range slots {
			normID := strings.ReplaceAll(s.ID.String(), "-", "")
			if strings.HasPrefix(normID, normPrefix) {
				prefixMatches = append(prefixMatches, s)
			}
		}
		if len(prefixMatches) == 1 {
			return prefixMatches[0], nil
		}
		if len(prefixMatches) > 1 {
			return KeySlot{}, newAmbiguousKeySlotError(sel, prefixMatches)
		}
	}

	return KeySlot{}, fmt.Errorf("%w: %q", ErrKeySlotNotFound, sel)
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

func normalizeSlotHexPrefix(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '-':
			continue
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'a' && c <= 'f':
			b.WriteByte(c)
		case c >= 'A' && c <= 'F':
			b.WriteByte(c + ('a' - 'A'))
		default:
			return "", false
		}
	}
	if b.Len() < minSlotIDPrefixHexLen {
		return "", false
	}
	return b.String(), true
}
