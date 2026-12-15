package secret

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"time"
)

// MaxRotationHistory bounds how many previously active credential values are retained inside Rotation History.
const MaxRotationHistory = 5

// ErrInvalidRotationHistory reports a Rotation History that exceeds MaxRotationHistory or contains an empty value.
var ErrInvalidRotationHistory = errors.New("invalid rotation history")

// ValidateRotationHistory enforces Rotation History bounds and non-empty credential values.
func ValidateRotationHistory(history []RotationHistoryEntry) error {
	if len(history) > MaxRotationHistory {
		return fmt.Errorf("%w: exceeds maximum of %d entries", ErrInvalidRotationHistory, MaxRotationHistory)
	}
	for i, h := range history {
		if h.Value == nil || h.Value.Len() == 0 {
			return fmt.Errorf("%w: entry %d has empty value", ErrInvalidRotationHistory, i)
		}
	}
	return nil
}

// RotationHistoryEntry records a previously active credential value and when it was rotated out.
type RotationHistoryEntry struct {
	Value     *Bytes
	RotatedAt time.Time
}

// Zero clears the historical credential buffer.
func (h *RotationHistoryEntry) Zero() {
	if h == nil {
		return
	}
	h.Value.Zero()
}

// ZeroRotationHistory wipes every credential buffer inside a Rotation History slice.
func ZeroRotationHistory(history []RotationHistoryEntry) {
	for i := range history {
		history[i].Zero()
	}
}

// RotateCredential compares candidate against current in constant time; when distinct, it prepends current into
// Rotation History (capped at MaxRotationHistory, zeroing evicted entries) and returns rotated=true.
func RotateCredential(
	current *Bytes,
	history []RotationHistoryEntry,
	candidate *Bytes,
	rotatedAt time.Time,
	emptyErr error,
) (*Bytes, []RotationHistoryEntry, bool, error) {
	if candidate == nil || candidate.Len() == 0 {
		candidate.Zero()
		return current, history, false, emptyErr
	}

	curBuf := current.CloneBytes()
	newBuf := candidate.CloneBytes()
	same := subtle.ConstantTimeCompare(curBuf, newBuf) == 1
	clear(curBuf)
	clear(newBuf)

	if same {
		candidate.Zero()
		return current, history, false, nil
	}

	nextHistory := make([]RotationHistoryEntry, 0, min(len(history)+1, MaxRotationHistory))
	nextHistory = append(nextHistory, RotationHistoryEntry{
		Value:     current,
		RotatedAt: rotatedAt.UTC(),
	})

	for i := range history {
		if len(nextHistory) < MaxRotationHistory {
			nextHistory = append(nextHistory, history[i])
		} else {
			history[i].Zero()
			history[i] = RotationHistoryEntry{}
		}
	}

	return candidate, nextHistory, true, nil
}
