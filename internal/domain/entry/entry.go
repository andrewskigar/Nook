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
	ErrKindMismatch                          = errors.New("update fields do not match entry secret kind")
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

// LoginUpdate specifies optional partial modifications to a Login Secret.
type LoginUpdate struct {
	Notes       *string
	NewPassword *secret.Bytes
}

// Zero clears any sensitive buffers held in LoginUpdate.
func (u *LoginUpdate) Zero() {
	if u == nil {
		return
	}
	u.NewPassword.Zero()
}

// SecureNoteUpdate specifies optional replacement content for a SecureNote Secret.
type SecureNoteUpdate struct {
	NewContent *secret.Bytes
}

// Zero clears any sensitive buffers held in SecureNoteUpdate.
func (u *SecureNoteUpdate) Zero() {
	if u == nil {
		return
	}
	u.NewContent.Zero()
}

// APITokenUpdate specifies optional partial modifications to an APIToken Secret.
type APITokenUpdate struct {
	NewToken       *secret.Bytes
	Scopes         *[]string
	ExpiresAt      *time.Time
	ClearExpiresAt bool
	Notes          *string
}

// Zero clears any sensitive buffers held in APITokenUpdate.
func (u *APITokenUpdate) Zero() {
	if u == nil {
		return
	}
	u.NewToken.Zero()
}

// SSHKeyReplacement carries pre-validated replacement key material for an SSHKey Secret.
type SSHKeyReplacement struct {
	PrivateKey  *secret.Bytes
	Passphrase  *secret.Bytes
	PublicKey   string
	Fingerprint string
}

// Zero clears any sensitive buffers held in SSHKeyReplacement.
func (r *SSHKeyReplacement) Zero() {
	if r == nil {
		return
	}
	r.PrivateKey.Zero()
	r.Passphrase.Zero()
}

// SSHKeyUpdate specifies optional partial modifications to an SSHKey Secret.
type SSHKeyUpdate struct {
	Replacement *SSHKeyReplacement
	Notes       *string
}

// Zero clears any sensitive buffers held in SSHKeyUpdate.
func (u *SSHKeyUpdate) Zero() {
	if u == nil {
		return
	}
	u.Replacement.Zero()
}

// UpdateParams specifies optional partial modifications to an Active Entry's Metadata and typed Secret.
type UpdateParams struct {
	Title      *string
	Username   *string
	PrimaryURL *string
	Tags       *[]string
	Login      *LoginUpdate
	SecureNote *SecureNoteUpdate
	APIToken   *APITokenUpdate
	SSHKey     *SSHKeyUpdate
	Now        time.Time
}

// Zero clears any sensitive buffers held in UpdateParams.
func (p *UpdateParams) Zero() {
	if p == nil {
		return
	}
	p.Login.Zero()
	p.SecureNote.Zero()
	p.APIToken.Zero()
	p.SSHKey.Zero()
}

// Update applies partial modifications to an Active Entry atomically and advances UpdatedAt.
func (e *Entry) Update(p UpdateParams) error {
	if e == nil {
		p.Zero()
		return errors.New("entry is nil")
	}
	if e.Metadata.Status != StatusActive {
		p.Zero()
		return fmt.Errorf("%w: current status is %q", ErrEntryNotActive, e.Metadata.Status)
	}
	if e.Metadata.Kind == secret.KindSecureNote && (p.Username != nil || p.PrimaryURL != nil) {
		p.Zero()
		return ErrSecureNoteDisallowsCredentialMetadata
	}

	var nextTitle string
	if p.Title != nil {
		nextTitle = strings.TrimSpace(*p.Title)
		if nextTitle == "" {
			p.Zero()
			return ErrEmptyTitle
		}
	}

	var login *secret.Login
	if p.Login != nil {
		if e.Metadata.Kind != secret.KindLogin {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
		var ok bool
		login, ok = e.Secret.(*secret.Login)
		if !ok {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
		if p.Login.NewPassword != nil && p.Login.NewPassword.Len() == 0 {
			p.Zero()
			return secret.ErrEmptyLoginPassword
		}
	}

	var secureNote *secret.SecureNote
	if p.SecureNote != nil {
		if e.Metadata.Kind != secret.KindSecureNote {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
		var ok bool
		secureNote, ok = e.Secret.(*secret.SecureNote)
		if !ok {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
	}

	var apiToken *secret.APIToken
	if p.APIToken != nil {
		if e.Metadata.Kind != secret.KindAPIToken {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
		var ok bool
		apiToken, ok = e.Secret.(*secret.APIToken)
		if !ok {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
		if p.APIToken.ExpiresAt != nil && p.APIToken.ClearExpiresAt {
			p.Zero()
			return errors.New("cannot specify both expires_at and clear_expires_at")
		}
		if p.APIToken.NewToken != nil && p.APIToken.NewToken.Len() == 0 {
			p.Zero()
			return secret.ErrEmptyAPIToken
		}
	}

	var sshKey *secret.SSHKey
	if p.SSHKey != nil {
		if e.Metadata.Kind != secret.KindSSHKey {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
		var ok bool
		sshKey, ok = e.Secret.(*secret.SSHKey)
		if !ok {
			p.Zero()
			return fmt.Errorf("%w: entry kind is %q", ErrKindMismatch, e.Metadata.Kind)
		}
	}

	ts := p.Now.UTC()
	if p.Login != nil {
		if p.Login.NewPassword != nil {
			if err := login.RotatePassword(p.Login.NewPassword, ts); err != nil {
				return err
			}
		}
		if p.Login.Notes != nil {
			login.Notes = *p.Login.Notes
		}
	}
	if p.SecureNote != nil && p.SecureNote.NewContent != nil {
		if err := secureNote.ReplaceContent(p.SecureNote.NewContent); err != nil {
			return err
		}
	}
	if p.APIToken != nil {
		if p.APIToken.NewToken != nil {
			rotated, err := apiToken.RotateToken(p.APIToken.NewToken, ts)
			if err != nil {
				return err
			}
			if rotated && p.APIToken.ExpiresAt == nil {
				apiToken.ExpiresAt = nil
			}
		}
		if p.APIToken.ClearExpiresAt {
			apiToken.ExpiresAt = nil
		} else if p.APIToken.ExpiresAt != nil {
			u := p.APIToken.ExpiresAt.UTC()
			apiToken.ExpiresAt = &u
		}
		if p.APIToken.Scopes != nil {
			apiToken.Scopes = secret.NormalizeScopes(*p.APIToken.Scopes)
		}
		if p.APIToken.Notes != nil {
			apiToken.Notes = *p.APIToken.Notes
		}
	}
	if p.SSHKey != nil {
		if p.SSHKey.Replacement != nil {
			if err := sshKey.ReplaceKeyMaterial(
				p.SSHKey.Replacement.PrivateKey,
				p.SSHKey.Replacement.Passphrase,
				p.SSHKey.Replacement.PublicKey,
				p.SSHKey.Replacement.Fingerprint,
			); err != nil {
				return err
			}
		}
		if p.SSHKey.Notes != nil {
			sshKey.Notes = *p.SSHKey.Notes
		}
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
