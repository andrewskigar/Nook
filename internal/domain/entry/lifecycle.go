package entry

import (
	"errors"
	"fmt"
	"time"
)

var (
	ErrEntryTrashed      = errors.New("entry is trashed; restore it before accessing or archiving")
	ErrEntryNotTrashed   = errors.New("only trashed entries can be purged")
	ErrInvalidTransition = errors.New("invalid entry lifecycle transition")
)

// EnsureActive verifies that an Entry is currently in the Active state.
func (m Metadata) EnsureActive() error {
	if m.Status != StatusActive {
		return fmt.Errorf("%w: current status is %q", ErrEntryNotActive, m.Status)
	}
	return nil
}

// EnsureReferenceable verifies that a Secret Reference may resolve to an Entry (Active only, ADR-0004).
func (m Metadata) EnsureReferenceable() error {
	if m.Status != StatusActive {
		return fmt.Errorf("%w: entry %q has status %q", ErrInactiveSecretReference, m.Title, m.Status)
	}
	return nil
}

// EnsureSecretReadable verifies that an Entry's Secret may be decrypted and revealed (permitted for Active and Archived, blocked for Trashed).
func (m Metadata) EnsureSecretReadable() error {
	switch m.Status {
	case StatusActive, StatusArchived:
		return nil
	case StatusTrashed:
		return ErrEntryTrashed
	default:
		return fmt.Errorf("%w: %q", ErrInvalidStatus, m.Status)
	}
}

// EnsurePurgeable verifies that an Entry is currently in the Trashed state prior to irreversible Purge.
func (m Metadata) EnsurePurgeable() error {
	if m.Status != StatusTrashed {
		return fmt.Errorf("%w: current status is %q", ErrEntryNotTrashed, m.Status)
	}
	return nil
}

// Archive transitions an Active Entry Metadata to Archived and advances UpdatedAt.
func (m *Metadata) Archive(now time.Time) error {
	switch m.Status {
	case StatusActive:
		m.Status = StatusArchived
		m.UpdatedAt = now.UTC()
		return nil
	case StatusTrashed:
		return fmt.Errorf("%w: cannot archive a trashed entry", ErrEntryTrashed)
	case StatusArchived:
		return fmt.Errorf("%w: entry is already archived", ErrInvalidTransition)
	default:
		return fmt.Errorf("%w: %q", ErrInvalidStatus, m.Status)
	}
}

// Trash transitions an Active or Archived Entry Metadata to Trashed and advances UpdatedAt.
func (m *Metadata) Trash(now time.Time) error {
	switch m.Status {
	case StatusActive, StatusArchived:
		m.Status = StatusTrashed
		m.UpdatedAt = now.UTC()
		return nil
	case StatusTrashed:
		return fmt.Errorf("%w: entry is already trashed", ErrInvalidTransition)
	default:
		return fmt.Errorf("%w: %q", ErrInvalidStatus, m.Status)
	}
}

// Restore transitions an Archived or Trashed Entry Metadata back to Active and advances UpdatedAt.
func (m *Metadata) Restore(now time.Time) error {
	switch m.Status {
	case StatusArchived, StatusTrashed:
		m.Status = StatusActive
		m.UpdatedAt = now.UTC()
		return nil
	case StatusActive:
		return fmt.Errorf("%w: entry is already active", ErrInvalidTransition)
	default:
		return fmt.Errorf("%w: %q", ErrInvalidStatus, m.Status)
	}
}
