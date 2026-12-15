package entry

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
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
	ErrEmptyTitle                            = errors.New("entry title cannot be empty")
	ErrInvalidStatus                         = errors.New("invalid entry lifecycle status")
	ErrMissingSecret                         = errors.New("entry secret is required")
	ErrEmptySelector                         = errors.New("entry selector is required")
	ErrEntryNotFound                         = errors.New("entry not found")
	ErrEntryNotActive                        = errors.New("only active entries can be updated")
	ErrKindMismatch                          = secret.ErrKindMismatch
	ErrSecureNoteDisallowsCredentialMetadata = errors.New("secure note cannot have a username or primary URL")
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

// LookupField resolves an Entry Metadata field or a Secret Field by canonical or hyphenated name.
func (m Metadata) LookupField(fields secret.SecretFields, name string) (secret.Field, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "id":
		return secret.Field{Name: "id", Label: "ID", Kind: secret.FieldText, Text: m.ID.String()}, true
	case "short_id", "short-id":
		return secret.Field{Name: "short_id", Label: "Short ID", Kind: secret.FieldText, Text: m.ShortID()}, true
	case "title":
		return secret.Field{Name: "title", Label: "Title", Kind: secret.FieldText, Text: m.Title}, true
	case "kind":
		return secret.Field{Name: "kind", Label: "Kind", Kind: secret.FieldText, Text: string(m.Kind)}, true
	case "status":
		return secret.Field{Name: "status", Label: "Status", Kind: secret.FieldText, Text: string(m.Status)}, true
	case "username":
		return secret.Field{Name: "username", Label: "Username", Kind: secret.FieldText, Text: m.Username}, true
	case "url", "primary_url", "primary-url":
		return secret.Field{Name: "primary_url", Label: "URL", Kind: secret.FieldText, Text: m.PrimaryURL}, true
	case "tags":
		return secret.Field{Name: "tags", Label: "Tags", Kind: secret.FieldText, Text: strings.Join(m.Tags, ",")}, true
	}
	return fields.Lookup(name)
}

// Validate checks domain invariants on Entry Metadata.
func (m Metadata) Validate() error {
	if m.ID.IsZero() {
		return errors.New("entry ID is required")
	}
	if strings.TrimSpace(m.Title) == "" {
		return ErrEmptyTitle
	}
	if !m.Kind.IsValid() {
		return fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, m.Kind)
	}
	if m.Kind == secret.KindSecureNote && (strings.TrimSpace(m.Username) != "" || strings.TrimSpace(m.PrimaryURL) != "") {
		return ErrSecureNoteDisallowsCredentialMetadata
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

// UpdateParams specifies optional partial modifications to an Active Entry's Metadata and at most one Secret change.
type UpdateParams struct {
	Title      *string
	Username   *string
	PrimaryURL *string
	Tags       *[]string
	Secret     secret.Change
	Now        time.Time
}

// Zero clears any sensitive buffers held in UpdateParams.
func (p *UpdateParams) Zero() {
	if p == nil || p.Secret == nil {
		return
	}
	p.Secret.Zero()
}

// MetadataUpdateParams specifies optional partial modifications to an Active Entry's Metadata.
type MetadataUpdateParams struct {
	Title      *string
	Username   *string
	PrimaryURL *string
	Tags       *[]string
	Now        time.Time
}

// Update validates and applies partial Metadata modifications to an Active Entry atomically and advances UpdatedAt.
func (m *Metadata) Update(p MetadataUpdateParams) error {
	if m == nil {
		return errors.New("entry metadata is nil")
	}
	if m.Status != StatusActive {
		return fmt.Errorf("%w: current status is %q", ErrEntryNotActive, m.Status)
	}
	// Setting these fields at all, even to empty, is not meaningful for a Secure Note.
	if m.Kind == secret.KindSecureNote && (p.Username != nil || p.PrimaryURL != nil) {
		return ErrSecureNoteDisallowsCredentialMetadata
	}

	next := *m
	if p.Title != nil {
		next.Title = strings.TrimSpace(*p.Title)
	}
	if p.Username != nil {
		next.Username = strings.TrimSpace(*p.Username)
	}
	if p.PrimaryURL != nil {
		next.PrimaryURL = strings.TrimSpace(*p.PrimaryURL)
	}
	if p.Tags != nil {
		next.Tags = NormalizeTags(*p.Tags)
	}
	next.UpdatedAt = p.Now.UTC()
	if err := next.Validate(); err != nil {
		return err
	}
	*m = next
	return nil
}

// Update applies partial modifications to an Active Entry atomically and advances UpdatedAt. Metadata changes are
// validated first, then the Secret change is applied (the Secret enforces its own rules), and only then is the new
// Metadata committed. On failure the Entry is unchanged and the Secret change's buffers are wiped.
func (e *Entry) Update(p UpdateParams) error {
	if e == nil {
		p.Zero()
		return errors.New("entry is nil")
	}

	ts := p.Now.UTC()
	next := e.Metadata
	if err := next.Update(MetadataUpdateParams{
		Title:      p.Title,
		Username:   p.Username,
		PrimaryURL: p.PrimaryURL,
		Tags:       p.Tags,
		Now:        ts,
	}); err != nil {
		p.Zero()
		return err
	}

	if p.Secret != nil && !p.Secret.IsEmpty() {
		if err := secret.Apply(e.Secret, p.Secret, ts); err != nil {
			return err
		}
	}

	e.Metadata = next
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

	if normPrefix, ok := id.NormalizeHexPrefix(sel, minIDPrefixHexLen); ok {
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
