package entrycodec

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"time"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

// The data shapes below are the stored format of each Secret kind. They are deliberately independent of Secret Fields:
// changing how a Secret is displayed must never change what existing Vaults contain. Field order is part of the pinned format.

type loginHistoryJSON struct {
	Password  sensitive `json:"password"`
	RotatedAt time.Time `json:"rotated_at"`
}

type loginJSON struct {
	Password sensitive          `json:"password"`
	Notes    string             `json:"notes,omitempty"`
	History  []loginHistoryJSON `json:"history,omitempty"`
}

type secureNoteJSON struct {
	Content sensitive `json:"content"`
}

type tokenHistoryJSON struct {
	Token     sensitive `json:"token"`
	RotatedAt time.Time `json:"rotated_at"`
}

type apiTokenJSON struct {
	Token     sensitive          `json:"token"`
	Scopes    []string           `json:"scopes,omitempty"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
	Notes     string             `json:"notes,omitempty"`
	History   []tokenHistoryJSON `json:"history,omitempty"`
}

type sshKeyJSON struct {
	PrivateKey  sensitive  `json:"private_key"`
	Passphrase  *sensitive `json:"passphrase,omitempty"`
	PublicKey   string     `json:"public_key"`
	Fingerprint string     `json:"fingerprint"`
	Notes       string     `json:"notes,omitempty"`
}

// secretShape maps sec onto its stored data shape.
func secretShape(sec secret.Value) (any, error) {
	wrap := func(b *secret.Bytes) sensitive { return sensitive{value: b} }

	switch v := sec.(type) {
	case *secret.Login:
		hist := make([]loginHistoryJSON, 0, len(v.History))
		for _, h := range v.History {
			hist = append(hist, loginHistoryJSON{Password: wrap(h.Value), RotatedAt: h.RotatedAt.UTC()})
		}
		return loginJSON{Password: wrap(v.Password), Notes: v.Notes, History: hist}, nil
	case *secret.SecureNote:
		return secureNoteJSON{Content: wrap(v.Content)}, nil
	case *secret.APIToken:
		hist := make([]tokenHistoryJSON, 0, len(v.History))
		for _, h := range v.History {
			hist = append(hist, tokenHistoryJSON{Token: wrap(h.Value), RotatedAt: h.RotatedAt.UTC()})
		}
		var expiresAt *time.Time
		if v.ExpiresAt != nil {
			expiresAt = new(v.ExpiresAt.UTC())
		}
		return apiTokenJSON{
			Token:     wrap(v.Token),
			Scopes:    secret.NormalizeScopes(v.Scopes),
			ExpiresAt: expiresAt,
			Notes:     v.Notes,
			History:   hist,
		}, nil
	case *secret.SSHKey:
		var passphrase *sensitive
		if v.Passphrase.Len() > 0 {
			passphrase = new(wrap(v.Passphrase))
		}
		return sshKeyJSON{
			PrivateKey:  wrap(v.PrivateKey),
			Passphrase:  passphrase,
			PublicKey:   v.PublicKey,
			Fingerprint: v.Fingerprint,
			Notes:       v.Notes,
		}, nil
	default:
		return nil, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, sec.Kind())
	}
}

// decodeSecretShape decodes data as kind's stored shape. On any failure every secret already decoded is zeroed.
func decodeSecretShape(kind secret.Kind, data []byte) (secret.Value, error) {
	switch kind {
	case secret.KindLogin:
		var p loginJSON
		if err := jsonv2.Unmarshal(data, &p, v1StrictUnmarshalOpts); err != nil {
			p.zero()
			return nil, fmt.Errorf("decode login secret: %w", err)
		}
		login, err := secret.NewLogin(p.Password.value, p.Notes)
		if err != nil {
			p.zero()
			return nil, err
		}
		if len(p.History) > 0 {
			login.History = make([]secret.RotationHistoryEntry, 0, len(p.History))
			for _, h := range p.History {
				login.History = append(login.History, secret.RotationHistoryEntry{Value: h.Password.value, RotatedAt: h.RotatedAt.UTC()})
			}
			if err := login.Validate(); err != nil {
				login.Zero()
				return nil, err
			}
		}
		return login, nil
	case secret.KindSecureNote:
		var p secureNoteJSON
		if err := jsonv2.Unmarshal(data, &p, v1StrictUnmarshalOpts); err != nil {
			p.Content.zero()
			return nil, fmt.Errorf("decode secure note secret: %w", err)
		}
		note, err := secret.NewSecureNote(p.Content.value)
		if err != nil {
			p.Content.zero()
			return nil, err
		}
		return note, nil
	case secret.KindAPIToken:
		var p apiTokenJSON
		if err := jsonv2.Unmarshal(data, &p, v1StrictUnmarshalOpts); err != nil {
			p.zero()
			return nil, fmt.Errorf("decode api token secret: %w", err)
		}
		tok, err := secret.NewAPIToken(p.Token.value, p.Scopes, p.ExpiresAt, p.Notes)
		if err != nil {
			p.zero()
			return nil, err
		}
		if len(p.History) > 0 {
			tok.History = make([]secret.RotationHistoryEntry, 0, len(p.History))
			for _, h := range p.History {
				tok.History = append(tok.History, secret.RotationHistoryEntry{Value: h.Token.value, RotatedAt: h.RotatedAt.UTC()})
			}
			if err := tok.Validate(); err != nil {
				tok.Zero()
				return nil, err
			}
		}
		return tok, nil
	case secret.KindSSHKey:
		var p sshKeyJSON
		if err := jsonv2.Unmarshal(data, &p, v1StrictUnmarshalOpts); err != nil {
			p.PrivateKey.zero()
			p.Passphrase.zero()
			return nil, fmt.Errorf("decode ssh key secret: %w", err)
		}
		var passphrase *secret.Bytes
		if p.Passphrase != nil {
			passphrase = p.Passphrase.value
		}
		// NewSSHKeyMaterial wipes its buffers itself when it rejects them.
		material, err := secret.NewSSHKeyMaterial(p.PrivateKey.value, passphrase, p.PublicKey, p.Fingerprint)
		if err != nil {
			return nil, err
		}
		key, err := secret.NewSSHKey(material, p.Notes)
		if err != nil {
			material.Zero()
			return nil, err
		}
		return key, nil
	default:
		return nil, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, kind)
	}
}

func (p *loginJSON) zero() {
	p.Password.zero()
	for i := range p.History {
		p.History[i].Password.zero()
	}
}

func (p *apiTokenJSON) zero() {
	p.Token.zero()
	for i := range p.History {
		p.History[i].Token.zero()
	}
}
