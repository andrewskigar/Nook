package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// AddEntry is the Usecase Action that creates and persists a new Active Entry inside an unlocked VaultSession.
type AddEntry struct {
	entropy  EntropySource
	clock    Clock
	sshCodec SSHKeyCodec
}

// AddEntryOption configures optional ports on AddEntry.
type AddEntryOption func(*AddEntry)

// WithAddEntrySSHCodec wires an SSHKeyCodec into AddEntry for generating and validating SSH Key Entries.
func WithAddEntrySSHCodec(codec SSHKeyCodec) AddEntryOption {
	return func(a *AddEntry) {
		a.sshCodec = codec
	}
}

// AddLoginInput carries the password source and notes for a new Login Entry.
type AddLoginInput struct {
	Notes    string
	Password LoginPasswordSource
}

func (in *AddLoginInput) zeroSecrets() {
	if in == nil || in.Password == nil {
		return
	}
	in.Password.zero()
}

// AddSecureNoteInput carries the multi-line content for a new Secure Note Entry.
type AddSecureNoteInput struct {
	Content *secret.Bytes
}

func (in *AddSecureNoteInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.Content.Zero()
}

// AddAPITokenInput carries the token value, optional scopes, expiration timestamp, and notes for a new API Token Entry.
type AddAPITokenInput struct {
	Token     *secret.Bytes
	Scopes    []string
	ExpiresAt *time.Time
	Notes     string
}

func (in *AddAPITokenInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.Token.Zero()
}

// AddSSHKeyInput carries the SSH key source (generate or import) and notes for a new SSH Key Entry.
type AddSSHKeyInput struct {
	Source SSHKeySource
	Notes  string
}

func (in *AddSSHKeyInput) zeroSecrets() {
	if in == nil || in.Source == nil {
		return
	}
	in.Source.zero()
}

// AddEntryInput describes the Metadata, target Secret Kind (defaulting to login), and per-kind Secret inputs for a new Entry.
type AddEntryInput struct {
	Kind       secret.Kind
	Title      string
	Username   string
	PrimaryURL string
	Tags       []string
	Login      *AddLoginInput
	SecureNote *AddSecureNoteInput
	APIToken   *AddAPITokenInput
	SSHKey     *AddSSHKeyInput
}

func (in *AddEntryInput) zeroSecrets() {
	if in == nil {
		return
	}
	in.Login.zeroSecrets()
	in.SecureNote.zeroSecrets()
	in.APIToken.zeroSecrets()
	in.SSHKey.zeroSecrets()
}

func (in AddEntryInput) validateForKind(kind secret.Kind) error {
	if in.Login != nil && kind != secret.KindLogin {
		return fmt.Errorf("%w: login input is not valid for kind %q", entry.ErrKindMismatch, kind)
	}
	if in.SecureNote != nil && kind != secret.KindSecureNote {
		return fmt.Errorf("%w: secure note input is not valid for kind %q", entry.ErrKindMismatch, kind)
	}
	if in.APIToken != nil && kind != secret.KindAPIToken {
		return fmt.Errorf("%w: api token input is not valid for kind %q", entry.ErrKindMismatch, kind)
	}
	if in.SSHKey != nil && kind != secret.KindSSHKey {
		return fmt.Errorf("%w: ssh key input is not valid for kind %q", entry.ErrKindMismatch, kind)
	}
	return nil
}

// AddEntryOutput reports the persisted Entry Metadata without retaining raw Secret buffers in memory.
type AddEntryOutput struct {
	Metadata entry.Metadata
}

// NewAddEntry constructs an AddEntry Action bound to an EntropySource, Clock, and optional ports.
func NewAddEntry(entropy EntropySource, clock Clock, opts ...AddEntryOption) *AddEntry {
	if clock == nil {
		clock = SystemClock{}
	}
	a := &AddEntry{
		entropy: entropy,
		clock:   clock,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Execute constructs a validated Active Entry of the requested Kind, encrypts and persists it via session, and zeroes raw Secret buffers.
func (a *AddEntry) Execute(ctx context.Context, session VaultSession, in AddEntryInput) (AddEntryOutput, error) {
	defer in.zeroSecrets()

	if err := ctx.Err(); err != nil {
		return AddEntryOutput{}, err
	}
	if session == nil {
		return AddEntryOutput{}, errors.New("unlocked vault session is required")
	}

	kind := in.Kind
	if kind == "" {
		kind = secret.KindLogin
	}
	if !kind.IsValid() {
		return AddEntryOutput{}, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, in.Kind)
	}
	if err := in.validateForKind(kind); err != nil {
		return AddEntryOutput{}, err
	}

	sec, err := a.buildSecret(kind, in)
	if err != nil {
		return AddEntryOutput{}, err
	}
	defer sec.Zero()

	now := a.clock.Now().UTC()
	eid, err := id.NewV7(now, a.entropy)
	if err != nil {
		return AddEntryOutput{}, err
	}

	e, err := entry.New(entry.NewParams{
		ID:         eid,
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Secret:     sec,
		Now:        now,
	})
	if err != nil {
		return AddEntryOutput{}, err
	}
	defer e.Zero()

	if err := session.SaveEntry(ctx, e); err != nil {
		return AddEntryOutput{}, err
	}

	return AddEntryOutput{
		Metadata: e.Metadata,
	}, nil
}

func (a *AddEntry) buildSecret(kind secret.Kind, in AddEntryInput) (secret.Value, error) {
	switch kind {
	case secret.KindLogin:
		var loginIn AddLoginInput
		if in.Login != nil {
			loginIn = *in.Login
		}
		pw, err := acquireLoginPassword(a.entropy, loginIn.Password)
		if err != nil {
			return nil, err
		}
		login, err := secret.NewLogin(pw, loginIn.Notes)
		if err != nil {
			pw.Zero()
			return nil, err
		}
		return login, nil
	case secret.KindSecureNote:
		var content *secret.Bytes
		if in.SecureNote != nil && in.SecureNote.Content != nil {
			content = secret.TakeBytes(in.SecureNote.Content.CloneBytes())
		}
		return secret.NewSecureNote(content)
	case secret.KindAPIToken:
		var tokIn AddAPITokenInput
		if in.APIToken != nil {
			tokIn = *in.APIToken
		}
		var tokBytes *secret.Bytes
		if tokIn.Token != nil {
			tokBytes = secret.TakeBytes(tokIn.Token.CloneBytes())
		}
		return secret.NewAPIToken(tokBytes, tokIn.Scopes, tokIn.ExpiresAt, tokIn.Notes)
	case secret.KindSSHKey:
		var sshIn AddSSHKeyInput
		if in.SSHKey != nil {
			sshIn = *in.SSHKey
		}
		material, err := acquireSSHKeyMaterial(a.sshCodec, sshIn.Source)
		if err != nil {
			return nil, err
		}
		return secret.NewSSHKey(material, sshIn.Notes)
	default:
		return nil, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, kind)
	}
}
