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
	return secret.NewLogin(pw, notes)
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
	if in == nil {
		return secret.NewSecureNote(nil)
	}
	return secret.NewSecureNote(in.Content.Take())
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
	return secret.NewAPIToken(in.Token.Take(), in.Scopes, in.ExpiresAt, in.Notes)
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

// AddEntryInput describes the Metadata and typed Secret of a new Entry.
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

// AddEntry constructs a validated Active Entry from the typed Secret input, encrypts and persists it,
// zeroes raw Secret buffers, and returns the persisted Entry Metadata.
func (s *VaultSession) AddEntry(ctx context.Context, in AddEntryInput) (entry.Metadata, error) {
	defer in.zeroSecrets()

	// Building the Secret may ask the user for an SSH key passphrase, so it runs outside any scope.
	if err := s.unlocked().ensureOpen(ctx); err != nil {
		return entry.Metadata{}, err
	}
	e, err := s.buildEntry(in)
	if err != nil {
		return entry.Metadata{}, err
	}
	defer e.Zero()

	return s.write(ctx, func(w vaultWriter) (entry.Metadata, error) {
		return e.Metadata, w.InsertEntry(ctx, e)
	})
}

func (s *VaultSession) buildEntry(in AddEntryInput) (*entry.Entry, error) {
	if in.Secret == nil {
		return nil, entry.ErrMissingSecret
	}
	sec, err := in.Secret.buildSecret(acquirers{entropy: s.entropy, sshCodec: s.sshCodec})
	if err != nil {
		return nil, err
	}

	now := s.clock.Now().UTC()
	eid, err := id.NewV7(now, s.entropy)
	if err != nil {
		sec.Zero()
		return nil, err
	}
	return entry.New(entry.NewParams{
		ID:         eid,
		Title:      in.Title,
		Username:   in.Username,
		PrimaryURL: in.PrimaryURL,
		Tags:       in.Tags,
		Secret:     sec,
		Now:        now,
	})
}
