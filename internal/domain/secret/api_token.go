package secret

import (
	"errors"
	"strings"
	"time"
)

// ErrEmptyAPIToken reports an empty token value supplied to an APIToken Secret.
var ErrEmptyAPIToken = errors.New("api token cannot be empty")

// ErrConflictingAPITokenExpiry reports a change that both sets and clears an API Token expiration timestamp.
var ErrConflictingAPITokenExpiry = errors.New("cannot specify both expires_at and clear_expires_at")

// APIToken is the Secret variant representing an access token issued by an external service.
type APIToken struct {
	Token     *Bytes
	Scopes    []string
	ExpiresAt *time.Time
	Notes     string
	History   []RotationHistoryEntry
}

// NewAPIToken validates and constructs a new APIToken Secret transferring ownership of token.
func NewAPIToken(token *Bytes, scopes []string, expiresAt *time.Time, notes string) (*APIToken, error) {
	var expUTC *time.Time
	if expiresAt != nil {
		expUTC = new(expiresAt.UTC())
	}
	t := &APIToken{
		Token:     token,
		Scopes:    NormalizeScopes(scopes),
		ExpiresAt: expUTC,
		Notes:     notes,
	}
	if err := t.Validate(); err != nil {
		token.Zero()
		return nil, err
	}
	return t, nil
}

// Kind returns KindAPIToken.
func (t *APIToken) Kind() Kind {
	return KindAPIToken
}

// Validate enforces domain invariants on an APIToken Secret.
func (t *APIToken) Validate() error {
	if t == nil || t.Token == nil || t.Token.Len() == 0 {
		return ErrEmptyAPIToken
	}
	return validateRotationHistory(t.History)
}

// CheckSize reports whether the token fits LineLimit.
func (t *APIToken) CheckSize() error { return LineLimit.Check(t.Token) }

// IsExpired reports whether now is at or past the token's advisory expiration timestamp.
func (t *APIToken) IsExpired(now time.Time) bool {
	if t == nil || t.ExpiresAt == nil {
		return false
	}
	return !now.UTC().Before(t.ExpiresAt.UTC())
}

// RotateToken replaces the API Token value when distinct, prepending the outgoing token into Rotation History (capped at 5)
// and zeroing evicted tokens. It returns rotated=true only when the token value actually changed.
func (t *APIToken) RotateToken(newToken *Bytes, rotatedAt time.Time) (bool, error) {
	if t == nil {
		newToken.Zero()
		return false, errors.New("api token secret is nil")
	}
	nextTok, nextHist, rotated, err := rotateCredential(t.Token, t.History, newToken, rotatedAt, ErrEmptyAPIToken)
	if err != nil {
		return false, err
	}
	t.Token = nextTok
	t.History = nextHist
	return rotated, nil
}

// Zero overwrites the current token and all historical token buffers in memory.
func (t *APIToken) Zero() {
	if t == nil {
		return
	}
	t.Token.Zero()
	zeroRotationHistory(t.History)
}

// NormalizeScopes trims whitespace, omits empty values, and deduplicates scopes while preserving exact casing and first-seen order.
func NormalizeScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, exists := seen[s]; exists {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// APITokenChange modifies an API Token: an optional new token (rotated into Rotation History), scopes, expiration
// timestamp (set or cleared, not both), and notes. Rotating to a new token without a new expiry clears the old one.
type APITokenChange struct {
	NewToken       *Bytes
	Scopes         *[]string
	ExpiresAt      *time.Time
	ClearExpiresAt bool
	Notes          *string
}

// Kind returns KindAPIToken.
func (APITokenChange) Kind() Kind { return KindAPIToken }

// IsEmpty reports whether the change sets nothing.
func (c APITokenChange) IsEmpty() bool {
	return c.NewToken == nil && c.Scopes == nil && c.ExpiresAt == nil && !c.ClearExpiresAt && c.Notes == nil
}

// Zero wipes the new token buffer.
func (c APITokenChange) Zero() { c.NewToken.Zero() }

func (c APITokenChange) checkSize() error { return LineLimit.Check(c.NewToken) }

func (c APITokenChange) applyTo(v Value, at time.Time) error {
	t, ok := v.(*APIToken)
	if !ok {
		return rejectMismatch(c, v)
	}
	if t == nil {
		c.Zero()
		return errors.New("api token secret is nil")
	}
	if c.ExpiresAt != nil && c.ClearExpiresAt {
		c.Zero()
		return ErrConflictingAPITokenExpiry
	}
	if c.NewToken != nil {
		rotated, err := t.RotateToken(c.NewToken, at)
		if err != nil {
			return err
		}
		if rotated && c.ExpiresAt == nil {
			t.ExpiresAt = nil
		}
	}
	if c.ClearExpiresAt {
		t.ExpiresAt = nil
	} else if c.ExpiresAt != nil {
		t.ExpiresAt = new(c.ExpiresAt.UTC())
	}
	if c.Scopes != nil {
		t.Scopes = NormalizeScopes(*c.Scopes)
	}
	if c.Notes != nil {
		t.Notes = *c.Notes
	}
	return nil
}

// Fields lists the API Token's Secret Fields as of at; its token is the Primary Field and keeps Rotation History,
// and expires_at is marked Expired when the token had expired at that moment.
func (t *APIToken) Fields(at time.Time) FieldSet {
	return FieldSet{
		Fields: []Field{
			sensitiveField("token", "Token", t.Token),
			{Name: "scopes", Label: "Scopes", Kind: FieldList, List: t.Scopes},
			{Name: "expires_at", Label: "Expires", Kind: FieldTime, Time: t.ExpiresAt, Expired: t.IsExpired(at)},
			textField("notes", "Notes", t.Notes),
		},
		Primary:      "token",
		KeepsHistory: true,
		History:      t.History,
	}
}
