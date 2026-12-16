package app

import (
	"context"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

// AddSecretInput is the typed Secret of a new Entry: exactly one of *AddLoginInput, *AddSecureNoteInput,
// *AddAPITokenInput, or *AddSSHKeyInput. Its type decides the Entry's Kind.
type AddSecretInput interface {
	buildSecret(acq acquirers) (secret.Value, error)
	zeroSecrets()
}

// AddLoginInput carries the password source and notes for a new Login Entry.
type AddLoginInput struct {
	Notes    string
	Password LoginPasswordSource
}

func (in *AddLoginInput) buildSecret(acq acquirers) (secret.Value, error) {
	var (
		src   LoginPasswordSource
		notes string
	)
	if in != nil {
		src, notes = in.Password, in.Notes
	}
	pw, err := acquireLoginPassword(acq.entropy, src)
	if err != nil {
		return nil, err
	}
	login, err := secret.NewLogin(pw, notes)
	if err != nil {
		pw.Zero()
		return nil, err
	}
	return login, nil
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

func (in *AddSecureNoteInput) buildSecret(acquirers) (secret.Value, error) {
	var content *secret.Bytes
	if in != nil {
		content = cloneSecret(in.Content)
	}
	return secret.NewSecureNote(content)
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

func (in *AddAPITokenInput) buildSecret(acquirers) (secret.Value, error) {
	if in == nil {
		return secret.NewAPIToken(nil, nil, nil, "")
	}
	return secret.NewAPIToken(cloneSecret(in.Token), in.Scopes, in.ExpiresAt, in.Notes)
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

func (in *AddSSHKeyInput) buildSecret(acq acquirers) (secret.Value, error) {
	var (
		src   SSHKeySource
		notes string
	)
	if in != nil {
		src, notes = in.Source, in.Notes
	}
	material, err := acquireSSHKeyMaterial(acq.sshCodec, src)
	if err != nil {
		return nil, err
	}
	return secret.NewSSHKey(material, notes)
}

func (in *AddSSHKeyInput) zeroSecrets() {
	if in == nil || in.Source == nil {
		return
	}
	in.Source.zero()
}

// AddEntryInput describes the Metadata and typed Secret of a new Entry. A nil Secret means a Login.
type AddEntryInput struct {
	Title      string
	Username   string
	PrimaryURL string
	Tags       []string
	Secret     AddSecretInput
}

func (in *AddEntryInput) zeroSecrets() {
	if in == nil || in.Secret == nil {
		return
	}
	in.Secret.zeroSecrets()
}

// AddEntryOutput reports the persisted Entry Metadata without retaining raw Secret buffers in memory.
type AddEntryOutput struct {
	Metadata entry.Metadata
}

// AddEntry constructs a validated Active Entry from the typed Secret input, encrypts and persists it,
// and zeroes raw Secret buffers.
func (s *VaultSession) AddEntry(ctx context.Context, in AddEntryInput) (AddEntryOutput, error) {
	defer in.zeroSecrets()

	if err := ctx.Err(); err != nil {
		return AddEntryOutput{}, err
	}
	if s == nil || s.store == nil {
		return AddEntryOutput{}, errNilSession
	}

	src := in.Secret
	if src == nil {
		src = &AddLoginInput{}
	}
	sec, err := src.buildSecret(acquirers{entropy: s.entropy, sshCodec: s.sshCodec})
	if err != nil {
		return AddEntryOutput{}, err
	}
	defer sec.Zero()

	now := s.clock.Now().UTC()
	eid, err := id.NewV7(now, s.entropy)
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

	if err := s.store.SaveEntry(ctx, e); err != nil {
		return AddEntryOutput{}, err
	}

	return AddEntryOutput{
		Metadata: e.Metadata,
	}, nil
}
