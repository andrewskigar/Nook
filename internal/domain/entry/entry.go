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
	return m.ID.Short()
}

// UnknownFieldError reports a field name that an Entry of the given Kind does not have.
type UnknownFieldError struct {
	Field string
	Kind  secret.Kind
}

func (e *UnknownFieldError) Error() string {
	return fmt.Sprintf("unknown Entry field %q for kind %q", e.Field, e.Kind)
}

// SelectField chooses one field of an Entry by canonical or hyphenated name, from its Metadata or its Secret Fields.
// A blank name selects the Primary Field. An unrecognized name reports an *UnknownFieldError.
func (m Metadata) SelectField(fields secret.FieldSet, name string) (secret.Field, error) {
	if strings.TrimSpace(name) == "" {
		return fields.PrimaryField(), nil
	}
	f, ok := m.lookupField(fields, name)
	if !ok {
		return secret.Field{}, &UnknownFieldError{Field: name, Kind: m.Kind}
	}
	return f, nil
}

func (m Metadata) lookupField(fields secret.FieldSet, name string) (secret.Field, bool) {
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

// ValidateDetails checks what a user says about an Entry. Constructing an Entry enforces it, and a caller may use it to
// report a mistake before asking for a Secret or unlocking a Vault.
func ValidateDetails(kind secret.Kind, title, username, primaryURL string) error {
	if strings.TrimSpace(title) == "" {
		return ErrEmptyTitle
	}
	if !kind.IsValid() {
		return fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, kind)
	}
	if !allowsCredentialMetadata(kind) && (strings.TrimSpace(username) != "" || strings.TrimSpace(primaryURL) != "") {
		return ErrSecureNoteDisallowsCredentialMetadata
	}
	return nil
}

// allowsCredentialMetadata reports whether Entries of kind may have a username and primary URL.
func allowsCredentialMetadata(kind secret.Kind) bool { return kind != secret.KindSecureNote }

// Validate checks domain invariants on Entry Metadata.
func (m Metadata) Validate() error {
	if m.ID.IsZero() {
		return errors.New("entry ID is required")
	}
	if err := ValidateDetails(m.Kind, m.Title, m.Username, m.PrimaryURL); err != nil {
		return err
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

// New validates and constructs a new Active Entry, taking ownership of p.Secret (wiping it on error).
// Unlike Rehydrate, it enforces the Secret's size limits.
func New(p NewParams) (*Entry, error) {
	if p.Secret == nil {
		return nil, ErrMissingSecret
	}
	if err := p.Secret.Validate(); err != nil {
		p.Secret.Zero()
		return nil, err
	}
	if err := p.Secret.CheckSize(); err != nil {
		p.Secret.Zero()
		return nil, err
	}

	ts := p.Now.UTC()
	meta := Metadata{
		ID:         p.ID,
		Title:      strings.TrimSpace(p.Title),
		Kind:       p.Secret.Kind(),
		Username:   strings.TrimSpace(p.Username),
		PrimaryURL: strings.TrimSpace(p.PrimaryURL),
		Tags:       NormalizeTags(p.Tags),
		Status:     StatusActive,
		CreatedAt:  ts,
		UpdatedAt:  ts,
	}
	if err := meta.Validate(); err != nil {
		p.Secret.Zero()
		return nil, err
	}

	return &Entry{
		Metadata: meta,
		Secret:   p.Secret,
	}, nil
}

// Rehydrate reconstructs a persisted Entry from validated Metadata and a typed Secret, taking ownership of sec (wiping it on error).
// Size limits do not apply, so an Entry stored under different limits still opens.
func Rehydrate(meta Metadata, sec secret.Value) (*Entry, error) {
	if sec == nil {
		return nil, ErrMissingSecret
	}
	if err := meta.Validate(); err != nil {
		sec.Zero()
		return nil, err
	}
	if err := sec.Validate(); err != nil {
		sec.Zero()
		return nil, err
	}
	if meta.Kind != sec.Kind() {
		sec.Zero()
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
	if err := m.EnsureActive(); err != nil {
		return err
	}
	// Setting these fields at all, even to empty, is not meaningful for a Kind that cannot have them.
	if !allowsCredentialMetadata(m.Kind) && (p.Username != nil || p.PrimaryURL != nil) {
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
//
// eligible reports why the caller cannot act on an Entry, such as Metadata.EnsureActive. When several Entries match, only
// eligible ones compete, so a Trashed Entry does not make the Title of its Active replacement ambiguous. When no match is
// eligible, the error is the one eligible gave.
func ResolveMetadataSelector(items []Metadata, selector string, eligible func(Metadata) error) (Metadata, error) {
	matched, ambiguous, sel, err := id.ResolveSelector(
		items,
		selector,
		func(m Metadata) id.UUID { return m.ID },
		func(m Metadata) string { return m.Title },
	)
	if errors.Is(err, id.ErrEmptySelector) {
		return Metadata{}, ErrEmptySelector
	}
	if errors.Is(err, id.ErrNotFound) {
		return Metadata{}, fmt.Errorf("%w: %q", ErrEntryNotFound, sel)
	}
	if err != nil {
		return Metadata{}, err
	}
	if len(ambiguous) > 0 {
		candidates := slices.DeleteFunc(slices.Clone(ambiguous), func(m Metadata) bool { return eligible(m) != nil })
		if len(candidates) > 1 {
			return Metadata{}, &AmbiguousSelectorError{
				Selector: sel,
				Matches:  candidates,
			}
		}
		matched = ambiguous[0] // when none is eligible, the check below reports why
		if len(candidates) == 1 {
			matched = candidates[0]
		}
	}
	if err := eligible(matched); err != nil {
		return Metadata{}, err
	}
	return matched, nil
}
