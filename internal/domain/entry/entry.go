package entry

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"nook/internal/domain/id"
	"nook/internal/domain/secret"
)

// Status represents an Entry's lifecycle state inside a Vault.
type Status string

const (
	StatusActive   Status = "active"
	StatusArchived Status = "archived"
	StatusTrashed  Status = "trashed"

	shortIDLength     = 18
	minIDPrefixHexLen = 4
)

var (
	ErrEmptyTitle     = errors.New("entry title cannot be empty")
	ErrInvalidStatus  = errors.New("invalid entry lifecycle status")
	ErrMissingSecret  = errors.New("entry secret is required")
	ErrEmptySelector  = errors.New("entry selector is required")
	ErrEntryNotFound  = errors.New("entry not found")
	ErrEntryNotActive = errors.New("only active entries can be updated")
)

// Metadata holds the descriptive summary of an Entry accessible when listing an unlocked Vault without revealing any Secret.
type Metadata struct {
	ID         id.UUID
	Title      string
	Kind       secret.Kind
	Username   string
	PrimaryURL string
	Tags       []string
	Status     Status
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// ShortID returns a compact 18-character UUIDv7 prefix including timestamp and random bits for CLI display and prefix lookup.
func (m Metadata) ShortID() string {
	s := m.ID.String()
	if len(s) <= shortIDLength {
		return s
	}
	return s[:shortIDLength]
}

// Validate checks domain invariants on Entry Metadata.
func (m Metadata) Validate() error {
	if m.ID.IsZero() {
		return errors.New("entry ID is required")
	}
	if strings.TrimSpace(m.Title) == "" {
		return ErrEmptyTitle
	}
	if m.Kind == "" {
		return secret.ErrUnsupportedKind
	}
	switch m.Status {
	case StatusActive, StatusArchived, StatusTrashed:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidStatus, m.Status)
	}
}

// Entry is the domain aggregate pairing Entry Metadata and lifecycle status with a typed Secret.
type Entry struct {
	Metadata Metadata
	Secret   secret.Value
}

// NewParams carries inputs for constructing a new Active Entry.
type NewParams struct {
	ID         id.UUID
	Title      string
	Username   string
	PrimaryURL string
	Tags       []string
	Secret     secret.Value
	Now        time.Time
}

// New validates and constructs a new Active Entry.
func New(p NewParams) (*Entry, error) {
	if p.Secret == nil {
		return nil, ErrMissingSecret
	}
	if err := p.Secret.Validate(); err != nil {
		return nil, err
	}

	title := strings.TrimSpace(p.Title)
	if title == "" {
		return nil, ErrEmptyTitle
	}

	ts := p.Now.UTC()
	meta := Metadata{
		ID:         p.ID,
		Title:      title,
		Kind:       p.Secret.Kind(),
		Username:   strings.TrimSpace(p.Username),
		PrimaryURL: strings.TrimSpace(p.PrimaryURL),
		Tags:       NormalizeTags(p.Tags),
		Status:     StatusActive,
		CreatedAt:  ts,
		UpdatedAt:  ts,
	}
	if err := meta.Validate(); err != nil {
		return nil, err
	}

	return &Entry{
		Metadata: meta,
		Secret:   p.Secret,
	}, nil
}

// Rehydrate reconstructs a persisted Entry from validated Metadata and a typed Secret.
func Rehydrate(meta Metadata, sec secret.Value) (*Entry, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	if sec == nil {
		return nil, ErrMissingSecret
	}
	if err := sec.Validate(); err != nil {
		return nil, err
	}
	if meta.Kind != sec.Kind() {
		return nil, fmt.Errorf("entry metadata kind %q does not match secret kind %q", meta.Kind, sec.Kind())
	}
	meta.Tags = NormalizeTags(meta.Tags)
	return &Entry{
		Metadata: meta,
		Secret:   sec,
	}, nil
}

// Zero wipes the Entry's sensitive Secret buffers in memory.
func (e *Entry) Zero() {
	if e == nil || e.Secret == nil {
		return
	}
	e.Secret.Zero()
}

// UpdateParams specifies optional partial modifications to an Active Entry's Metadata and Login Secret.
type UpdateParams struct {
	Title       *string
	Username    *string
	PrimaryURL  *string
	Tags        *[]string
	Notes       *string
	NewPassword *secret.Bytes
	Now         time.Time
}

// Update applies partial modifications to an Active Entry atomically and advances UpdatedAt.
func (e *Entry) Update(p UpdateParams) error {
	if e == nil {
		p.NewPassword.Zero()
		return errors.New("entry is nil")
	}
	if e.Metadata.Status != StatusActive {
		p.NewPassword.Zero()
		return fmt.Errorf("%w: current status is %q", ErrEntryNotActive, e.Metadata.Status)
	}

	var nextTitle string
	if p.Title != nil {
		nextTitle = strings.TrimSpace(*p.Title)
		if nextTitle == "" {
			p.NewPassword.Zero()
			return ErrEmptyTitle
		}
	}

	var login *secret.Login
	if p.Notes != nil || p.NewPassword != nil {
		var ok bool
		login, ok = e.Secret.(*secret.Login)
		if !ok {
			p.NewPassword.Zero()
			return fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, e.Metadata.Kind)
		}
	}
	if p.NewPassword != nil && p.NewPassword.Len() == 0 {
		p.NewPassword.Zero()
		return secret.ErrEmptyLoginPassword
	}

	ts := p.Now.UTC()
	if p.NewPassword != nil {
		if err := login.RotatePassword(p.NewPassword, ts); err != nil {
			return err
		}
	}
	if p.Notes != nil {
		login.Notes = *p.Notes
	}

	if p.Title != nil {
		e.Metadata.Title = nextTitle
	}
	if p.Username != nil {
		e.Metadata.Username = strings.TrimSpace(*p.Username)
	}
	if p.PrimaryURL != nil {
		e.Metadata.PrimaryURL = strings.TrimSpace(*p.PrimaryURL)
	}
	if p.Tags != nil {
		e.Metadata.Tags = NormalizeTags(*p.Tags)
	}
	e.Metadata.UpdatedAt = ts
	return nil
}

// NormalizeTags trims, lowercases, deduplicates, and sorts Entry tags.
func NormalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// AmbiguousSelectorError reports multiple Entries matching a Title or UUID prefix selector without exposing any Secret.
type AmbiguousSelectorError struct {
	Selector string
	Matches  []Metadata
}

func (e *AmbiguousSelectorError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "selector %q matched %d entries; specify a more specific ID prefix:\n", e.Selector, len(e.Matches))
	for _, m := range e.Matches {
		user := m.Username
		if user == "" {
			user = "-"
		}
		fmt.Fprintf(&b, "  %s  %s  (%s)\n", m.ShortID(), m.Title, user)
	}
	return strings.TrimRight(b.String(), "\n")
}

// ResolveMetadataSelector locates a single Entry Metadata by full UUIDv7, case-insensitive Title, or unique ID prefix.
func ResolveMetadataSelector(items []Metadata, selector string) (Metadata, error) {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return Metadata{}, ErrEmptySelector
	}

	if exactID, err := id.Parse(sel); err == nil {
		for _, m := range items {
			if m.ID == exactID {
				return m, nil
			}
		}
		return Metadata{}, fmt.Errorf("%w: %q", ErrEntryNotFound, sel)
	}

	var titleMatches []Metadata
	for _, m := range items {
		if strings.EqualFold(m.Title, sel) {
			titleMatches = append(titleMatches, m)
		}
	}
	if len(titleMatches) == 1 {
		return titleMatches[0], nil
	}
	if len(titleMatches) > 1 {
		return Metadata{}, &AmbiguousSelectorError{
			Selector: sel,
			Matches:  titleMatches,
		}
	}

	if normPrefix, ok := normalizeHexPrefix(sel); ok {
		var prefixMatches []Metadata
		for _, m := range items {
			normID := strings.ReplaceAll(m.ID.String(), "-", "")
			if strings.HasPrefix(normID, normPrefix) {
				prefixMatches = append(prefixMatches, m)
			}
		}
		if len(prefixMatches) == 1 {
			return prefixMatches[0], nil
		}
		if len(prefixMatches) > 1 {
			return Metadata{}, &AmbiguousSelectorError{
				Selector: sel,
				Matches:  prefixMatches,
			}
		}
	}

	return Metadata{}, fmt.Errorf("%w: %q", ErrEntryNotFound, sel)
}

func normalizeHexPrefix(s string) (string, bool) {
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
	if b.Len() < minIDPrefixHexLen {
		return "", false
	}
	return b.String(), true
}
