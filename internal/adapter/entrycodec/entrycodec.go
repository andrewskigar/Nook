// Package entrycodec encodes an Entry's Metadata and Secret to the versioned plaintext the Vault encrypts, and back.
//
// The format is a JSON envelope {"v":<format version>,"kind":<Secret kind>,"data":{...}} with one explicit,
// pinned data shape per Secret kind (see testdata/). Sensitive values stream between JSON and *secret.Bytes
// via encoding/json/v2 and jsontext without passing through Go strings. Encoded output holds plaintext: callers
// must clear it once encrypted.
package entrycodec

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

var (
	// ErrUnexpectedVersion reports an envelope written under a different format version than the Vault's.
	ErrUnexpectedVersion = errors.New("unexpected entry envelope version")
	// ErrInvalidEntryID reports Metadata whose stored Entry ID does not parse.
	ErrInvalidEntryID = errors.New("invalid stored entry ID")
)

// v1CompatMarshalOpts preserves byte-for-byte compatibility with the pinned v1 Entry plaintext format.
var v1CompatMarshalOpts = jsonv2.JoinOptions(
	jsontext.EscapeForHTML(true),
	jsontext.EscapeForJS(true),
	jsontext.AllowInvalidUTF8(true),
)

// v1StrictUnmarshalOpts rejects unknown JSON members so unexpected or corrupted fields are never silently dropped.
var v1StrictUnmarshalOpts = jsonv2.RejectUnknownMembers(true)

type envelopeOut struct {
	Version uint32      `json:"v"`
	Kind    secret.Kind `json:"kind"`
	Data    any         `json:"data"`
}

type envelopeIn struct {
	Version uint32         `json:"v"`
	Kind    secret.Kind    `json:"kind"`
	Data    jsontext.Value `json:"data"`
}

type metadataJSON struct {
	ID         string       `json:"id"`
	Title      string       `json:"title"`
	Username   string       `json:"username,omitempty"`
	PrimaryURL string       `json:"primary_url,omitempty"`
	Tags       []string     `json:"tags,omitempty"`
	Status     entry.Status `json:"status"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

// EncodeMetadata validates meta and encodes it under format version.
func EncodeMetadata(version uint32, meta entry.Metadata) ([]byte, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	out, err := jsonv2.Marshal(envelopeOut{
		Version: version,
		Kind:    meta.Kind,
		Data: metadataJSON{
			ID:         meta.ID.String(),
			Title:      meta.Title,
			Username:   meta.Username,
			PrimaryURL: meta.PrimaryURL,
			Tags:       entry.NormalizeTags(meta.Tags),
			Status:     meta.Status,
			CreatedAt:  meta.CreatedAt.UTC(),
			UpdatedAt:  meta.UpdatedAt.UTC(),
		},
	}, v1CompatMarshalOpts)
	if err != nil {
		return nil, fmt.Errorf("encode metadata: %w", err)
	}
	return out, nil
}

// DecodeMetadata decodes and validates Metadata written under format version.
func DecodeMetadata(version uint32, b []byte) (entry.Metadata, error) {
	env, err := openEnvelope(version, b, "metadata")
	if err != nil {
		return entry.Metadata{}, err
	}
	defer clear(env.Data)

	var payload metadataJSON
	if err := jsonv2.Unmarshal(env.Data, &payload, v1StrictUnmarshalOpts); err != nil {
		return entry.Metadata{}, fmt.Errorf("decode metadata payload: %w", err)
	}
	entryID, err := id.Parse(payload.ID)
	if err != nil {
		return entry.Metadata{}, fmt.Errorf("%w: %w", ErrInvalidEntryID, err)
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

// EncodeSecret validates sec and encodes it under format version. The result holds plaintext: clear it after use.
func EncodeSecret(version uint32, sec secret.Value) ([]byte, error) {
	if sec == nil {
		return nil, entry.ErrMissingSecret
	}
	if err := sec.Validate(); err != nil {
		return nil, err
	}

	data, err := secretShape(sec)
	if err != nil {
		return nil, err
	}
	out, err := jsonv2.Marshal(envelopeOut{Version: version, Kind: sec.Kind(), Data: data}, v1CompatMarshalOpts)
	if err != nil {
		return nil, fmt.Errorf("encode secret: %w", err)
	}
	return out, nil
}

// DecodeSecret decodes a Secret written under format version into its concrete kind.
// The returned Secret owns all of its memory, so b may be wiped as soon as this returns.
func DecodeSecret(version uint32, b []byte) (secret.Value, error) {
	env, err := openEnvelope(version, b, "secret")
	if err != nil {
		return nil, err
	}
	defer clear(env.Data)
	return decodeSecretShape(env.Kind, env.Data)
}

func openEnvelope(version uint32, b []byte, what string) (envelopeIn, error) {
	var env envelopeIn
	if err := jsonv2.Unmarshal(b, &env, v1StrictUnmarshalOpts); err != nil {
		clear(env.Data)
		return envelopeIn{}, fmt.Errorf("decode %s envelope: %w", what, err)
	}
	if env.Version != version {
		clear(env.Data)
		return envelopeIn{}, fmt.Errorf("%w: %s envelope version %d", ErrUnexpectedVersion, what, env.Version)
	}
	return env, nil
}
