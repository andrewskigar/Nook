package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

const (
	metadataHKDFInfo = "nook/v1/subkey/entry-metadata"
	secretHKDFInfo   = "nook/v1/subkey/entry-secret"
	entryAADTag      = "nook-entry-aad-v1"
	blobKindMetadata = "metadata"
	blobKindSecret   = "secret"
)

// ErrCipherClosed signals an attempt to encrypt or decrypt after EntryCipher subkeys were zeroed.
var ErrCipherClosed = errors.New("entry cipher session is closed")

// EntryCipher holds HKDF-separated Metadata and Secret subkeys for an unlocked Vault Session.
type EntryCipher struct {
	entropy       io.Reader
	vaultID       id.UUID
	formatVersion uint32
	metaKey       []byte
	secretKey     []byte
	closed        bool
}

type versionedEnvelope struct {
	Version uint32          `json:"v"`
	Kind    secret.Kind     `json:"kind"`
	Data    json.RawMessage `json:"data"`
}

type metadataPayloadJSON struct {
	ID         string       `json:"id"`
	Title      string       `json:"title"`
	Username   string       `json:"username,omitempty"`
	PrimaryURL string       `json:"primary_url,omitempty"`
	Tags       []string     `json:"tags,omitempty"`
	Status     entry.Status `json:"status"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

type passwordHistoryJSON struct {
	Password  string    `json:"password"`
	RotatedAt time.Time `json:"rotated_at"`
}

type loginPayloadJSON struct {
	Password string                `json:"password"`
	Notes    string                `json:"notes,omitempty"`
	History  []passwordHistoryJSON `json:"history,omitempty"`
}

type secureNotePayloadJSON struct {
	Content string `json:"content"`
}

type tokenHistoryJSON struct {
	Token     string    `json:"token"`
	RotatedAt time.Time `json:"rotated_at"`
}

type apiTokenPayloadJSON struct {
	Token     string             `json:"token"`
	Scopes    []string           `json:"scopes,omitempty"`
	ExpiresAt *time.Time         `json:"expires_at,omitempty"`
	Notes     string             `json:"notes,omitempty"`
	History   []tokenHistoryJSON `json:"history,omitempty"`
}

type sshKeyPayloadJSON struct {
	PrivateKey  string `json:"private_key"`
	Passphrase  string `json:"passphrase,omitempty"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	Notes       string `json:"notes,omitempty"`
}

// NewEntryCipher derives distinct 256-bit HKDF-SHA256 Metadata and Secret subkeys from vaultKey.
func (e *Envelope) NewEntryCipher(header vault.Header, vaultKey *secret.Bytes) (*EntryCipher, error) {
	if e.entropy == nil {
		return nil, errors.New("entropy source is required")
	}
	if header.ID.IsZero() {
		return nil, errors.New("vault header ID is required")
	}
	if header.FormatVersion != vault.CurrentFormatVersion {
		return nil, fmt.Errorf("unsupported vault format version: %d", header.FormatVersion)
	}
	if vaultKey == nil || vaultKey.Len() != vault.VaultKeyLength {
		return nil, vault.ErrInvalidVaultKey
	}

	vkBytes := vaultKey.CloneBytes()
	defer clear(vkBytes)

	salt := header.ID.Bytes()
	metaKey, err := hkdf.Key(sha256.New, vkBytes, salt[:], metadataHKDFInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive metadata subkey: %w", err)
	}

	secretKey, err := hkdf.Key(sha256.New, vkBytes, salt[:], secretHKDFInfo, chacha20poly1305.KeySize)
	if err != nil {
		clear(metaKey)
		return nil, fmt.Errorf("derive secret subkey: %w", err)
	}

	return &EntryCipher{
		entropy:       e.entropy,
		vaultID:       header.ID,
		formatVersion: header.FormatVersion,
		metaKey:       metaKey,
		secretKey:     secretKey,
	}, nil
}

// Zero overwrites both HKDF subkeys in memory and marks the cipher closed.
func (c *EntryCipher) Zero() {
	if c == nil {
		return
	}
	clear(c.metaKey)
	clear(c.secretKey)
	c.metaKey = nil
	c.secretKey = nil
	c.closed = true
}

// SealMetadata serializes Entry Metadata as a versioned JSON envelope and encrypts it under the Metadata subkey.
func (c *EntryCipher) SealMetadata(meta entry.Metadata) ([]byte, error) {
	if c == nil || c.closed {
		return nil, ErrCipherClosed
	}
	if err := meta.Validate(); err != nil {
		return nil, err
	}

	dataBytes, err := json.Marshal(metadataPayloadJSON{
		ID:         meta.ID.String(),
		Title:      meta.Title,
		Username:   meta.Username,
		PrimaryURL: meta.PrimaryURL,
		Tags:       entry.NormalizeTags(meta.Tags),
		Status:     meta.Status,
		CreatedAt:  meta.CreatedAt.UTC(),
		UpdatedAt:  meta.UpdatedAt.UTC(),
	})
	if err != nil {
		return nil, fmt.Errorf("encode metadata payload: %w", err)
	}
	defer clear(dataBytes)

	envBytes, err := json.Marshal(versionedEnvelope{
		Version: c.formatVersion,
		Kind:    meta.Kind,
		Data:    dataBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("encode metadata envelope: %w", err)
	}
	defer clear(envBytes)

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, meta.ID, blobKindMetadata)
	return sealXChaCha20Poly1305(c.entropy, c.metaKey, envBytes, aad)
}

// OpenMetadata authenticates and decrypts Entry Metadata using the Metadata subkey without touching any Secret.
func (c *EntryCipher) OpenMetadata(entryID id.UUID, blob []byte) (entry.Metadata, error) {
	if c == nil || c.closed {
		return entry.Metadata{}, ErrCipherClosed
	}

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindMetadata)
	plain, err := openXChaCha20Poly1305(c.metaKey, blob, aad)
	if err != nil {
		return entry.Metadata{}, err
	}
	defer clear(plain)

	var env versionedEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return entry.Metadata{}, fmt.Errorf("decode metadata envelope: %w", err)
	}
	defer clear(env.Data)

	if env.Version != c.formatVersion {
		return entry.Metadata{}, fmt.Errorf("unexpected metadata envelope version: %d", env.Version)
	}

	var payload metadataPayloadJSON
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		return entry.Metadata{}, fmt.Errorf("decode metadata payload: %w", err)
	}
	parsedID, err := id.Parse(payload.ID)
	if err != nil || parsedID != entryID {
		return entry.Metadata{}, ErrAuthenticationFailed
	}

	meta := entry.Metadata{
		ID:         entryID,
		Title:      payload.Title,
		Kind:       env.Kind,
		Username:   payload.Username,
		PrimaryURL: payload.PrimaryURL,
		Tags:       entry.NormalizeTags(payload.Tags),
		Status:     payload.Status,
		CreatedAt:  payload.CreatedAt.UTC(),
		UpdatedAt:  payload.UpdatedAt.UTC(),
	}
	if err := meta.Validate(); err != nil {
		return entry.Metadata{}, err
	}
	return meta, nil
}

// SealSecret serializes a typed Entry Secret as a versioned, kind-discriminated JSON envelope and encrypts it under the Secret subkey.
func (c *EntryCipher) SealSecret(entryID id.UUID, sec secret.Value) ([]byte, error) {
	if c == nil || c.closed {
		return nil, ErrCipherClosed
	}
	if entryID.IsZero() {
		return nil, errors.New("entry ID is required")
	}
	if sec == nil {
		return nil, entry.ErrMissingSecret
	}
	if err := sec.Validate(); err != nil {
		return nil, err
	}

	var (
		dataBytes []byte
		err       error
	)
	switch v := sec.(type) {
	case *secret.Login:
		hist := make([]passwordHistoryJSON, 0, len(v.History))
		for _, h := range v.History {
			hist = append(hist, passwordHistoryJSON{
				Password:  h.Value.UnsafeString(),
				RotatedAt: h.RotatedAt.UTC(),
			})
		}
		dataBytes, err = json.Marshal(loginPayloadJSON{
			Password: v.Password.UnsafeString(),
			Notes:    v.Notes,
			History:  hist,
		})
	case *secret.SecureNote:
		dataBytes, err = json.Marshal(secureNotePayloadJSON{
			Content: v.Content.UnsafeString(),
		})
	case *secret.APIToken:
		hist := make([]tokenHistoryJSON, 0, len(v.History))
		for _, h := range v.History {
			hist = append(hist, tokenHistoryJSON{
				Token:     h.Value.UnsafeString(),
				RotatedAt: h.RotatedAt.UTC(),
			})
		}
		var expUTC *time.Time
		if v.ExpiresAt != nil {
			u := v.ExpiresAt.UTC()
			expUTC = &u
		}
		dataBytes, err = json.Marshal(apiTokenPayloadJSON{
			Token:     v.Token.UnsafeString(),
			Scopes:    secret.NormalizeScopes(v.Scopes),
			ExpiresAt: expUTC,
			Notes:     v.Notes,
			History:   hist,
		})
	case *secret.SSHKey:
		var passStr string
		if v.Passphrase != nil {
			passStr = v.Passphrase.UnsafeString()
		}
		dataBytes, err = json.Marshal(sshKeyPayloadJSON{
			PrivateKey:  v.PrivateKey.UnsafeString(),
			Passphrase:  passStr,
			PublicKey:   v.PublicKey,
			Fingerprint: v.Fingerprint,
			Notes:       v.Notes,
		})
	default:
		return nil, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, sec.Kind())
	}
	if err != nil {
		return nil, fmt.Errorf("encode secret payload: %w", err)
	}
	defer clear(dataBytes)

	envBytes, err := json.Marshal(versionedEnvelope{
		Version: c.formatVersion,
		Kind:    sec.Kind(),
		Data:    dataBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("encode secret envelope: %w", err)
	}
	defer clear(envBytes)

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindSecret)
	return sealXChaCha20Poly1305(c.entropy, c.secretKey, envBytes, aad)
}

// OpenSecret authenticates and decrypts an Entry's Secret ciphertext into its concrete domain Secret type.
func (c *EntryCipher) OpenSecret(entryID id.UUID, blob []byte) (secret.Value, error) {
	if c == nil || c.closed {
		return nil, ErrCipherClosed
	}

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindSecret)
	plain, err := openXChaCha20Poly1305(c.secretKey, blob, aad)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	var env versionedEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return nil, fmt.Errorf("decode secret envelope: %w", err)
	}
	defer clear(env.Data)

	if env.Version != c.formatVersion {
		return nil, fmt.Errorf("unexpected secret envelope version: %d", env.Version)
	}

	switch env.Kind {
	case secret.KindLogin:
		var payload loginPayloadJSON
		if err := json.Unmarshal(env.Data, &payload); err != nil {
			return nil, fmt.Errorf("decode login secret: %w", err)
		}
		login, err := secret.NewLogin(secret.NewString(payload.Password), payload.Notes)
		if err != nil {
			return nil, err
		}
		if len(payload.History) > 0 {
			hist := make([]secret.RotationHistoryEntry, 0, len(payload.History))
			for _, h := range payload.History {
				hist = append(hist, secret.RotationHistoryEntry{
					Value:     secret.NewString(h.Password),
					RotatedAt: h.RotatedAt.UTC(),
				})
			}
			login.History = hist
		}
		return login, nil
	case secret.KindSecureNote:
		var payload secureNotePayloadJSON
		if err := json.Unmarshal(env.Data, &payload); err != nil {
			return nil, fmt.Errorf("decode secure note secret: %w", err)
		}
		return secret.NewSecureNote(secret.NewString(payload.Content))
	case secret.KindAPIToken:
		var payload apiTokenPayloadJSON
		if err := json.Unmarshal(env.Data, &payload); err != nil {
			return nil, fmt.Errorf("decode api token secret: %w", err)
		}
		tok, err := secret.NewAPIToken(secret.NewString(payload.Token), payload.Scopes, payload.ExpiresAt, payload.Notes)
		if err != nil {
			return nil, err
		}
		if len(payload.History) > 0 {
			hist := make([]secret.RotationHistoryEntry, 0, len(payload.History))
			for _, h := range payload.History {
				hist = append(hist, secret.RotationHistoryEntry{
					Value:     secret.NewString(h.Token),
					RotatedAt: h.RotatedAt.UTC(),
				})
			}
			tok.History = hist
		}
		return tok, nil
	case secret.KindSSHKey:
		var payload sshKeyPayloadJSON
		if err := json.Unmarshal(env.Data, &payload); err != nil {
			return nil, fmt.Errorf("decode ssh key secret: %w", err)
		}
		var passBytes *secret.Bytes
		if payload.Passphrase != "" {
			passBytes = secret.NewString(payload.Passphrase)
		}
		material, err := secret.NewSSHKeyMaterial(
			secret.NewString(payload.PrivateKey),
			passBytes,
			payload.PublicKey,
			payload.Fingerprint,
		)
		if err != nil {
			return nil, err
		}
		return secret.NewSSHKey(material, payload.Notes)
	default:
		return nil, fmt.Errorf("%w: %q", secret.ErrUnsupportedKind, env.Kind)
	}
}

func encodeEntryAAD(version uint32, vaultID, entryID id.UUID, blobKind string) []byte {
	kindBytes := []byte(blobKind)
	buf := make([]byte, 0, len(entryAADTag)+4+16+16+2+len(kindBytes))
	buf = append(buf, entryAADTag...)
	buf = binary.BigEndian.AppendUint32(buf, version)
	vBytes := vaultID.Bytes()
	buf = append(buf, vBytes[:]...)
	eBytes := entryID.Bytes()
	buf = append(buf, eBytes[:]...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(kindBytes)))
	buf = append(buf, kindBytes...)
	return buf
}
