package vaultfile

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/andrewskigar/nook/internal/adapter/vaultfile/entrycodec"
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

// errCipherClosed signals an attempt to encrypt or decrypt after the Entry subkeys were zeroed.
var errCipherClosed = errors.New("entry cipher is closed")

// entryCipher holds the HKDF-separated Metadata and Secret subkeys of one UnlockedVault (ADR-0001).
// It is not safe for concurrent use on its own: UnlockedVault's lock guards it.
type entryCipher struct {
	entropy       io.Reader
	vaultID       id.UUID
	formatVersion uint32
	metaKey       []byte
	secretKey     []byte
	closed        bool
}

// newEntryCipher derives distinct 256-bit HKDF-SHA256 Metadata and Secret subkeys from vaultKey.
func newEntryCipher(entropy io.Reader, header vault.Header, vaultKey *secret.Bytes) (*entryCipher, error) {
	if entropy == nil {
		return nil, errors.New("entropy source is required")
	}
	if err := header.Validate(); err != nil {
		return nil, err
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

	return &entryCipher{
		entropy:       entropy,
		vaultID:       header.ID,
		formatVersion: header.FormatVersion,
		metaKey:       metaKey,
		secretKey:     secretKey,
	}, nil
}

// zero overwrites both HKDF subkeys in memory and marks the cipher closed.
func (c *entryCipher) zero() {
	clear(c.metaKey)
	clear(c.secretKey)
	c.metaKey = nil
	c.secretKey = nil
	c.closed = true
}

// sealMetadata encodes Entry Metadata in the pinned Entry format and encrypts it under the Metadata subkey.
func (c *entryCipher) sealMetadata(meta entry.Metadata) ([]byte, error) {
	if c.closed {
		return nil, errCipherClosed
	}
	plain, err := entrycodec.EncodeMetadata(c.formatVersion, meta)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, meta.ID, blobKindMetadata)
	return sealXChaCha20Poly1305(c.entropy, c.metaKey, plain, aad)
}

// openMetadata authenticates and decrypts Entry Metadata using the Metadata subkey without touching any Secret.
func (c *entryCipher) openMetadata(entryID id.UUID, blob []byte) (entry.Metadata, error) {
	if c.closed {
		return entry.Metadata{}, errCipherClosed
	}

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindMetadata)
	plain, err := openXChaCha20Poly1305(c.metaKey, blob, aad)
	if err != nil {
		return entry.Metadata{}, err
	}
	defer clear(plain)

	meta, err := entrycodec.DecodeMetadata(c.formatVersion, plain)
	if errors.Is(err, entrycodec.ErrInvalidEntryID) {
		return entry.Metadata{}, ErrAuthenticationFailed
	}
	if err != nil {
		return entry.Metadata{}, err
	}
	if meta.ID != entryID {
		return entry.Metadata{}, ErrAuthenticationFailed
	}
	return meta, nil
}

// sealSecret encodes a typed Entry Secret in the pinned Entry format and encrypts it under the Secret subkey.
func (c *entryCipher) sealSecret(entryID id.UUID, sec secret.Value) ([]byte, error) {
	if c.closed {
		return nil, errCipherClosed
	}
	if entryID.IsZero() {
		return nil, errors.New("entry ID is required")
	}
	plain, err := entrycodec.EncodeSecret(c.formatVersion, sec)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindSecret)
	return sealXChaCha20Poly1305(c.entropy, c.secretKey, plain, aad)
}

// openSecret authenticates and decrypts an Entry's Secret ciphertext into its concrete domain Secret type.
func (c *entryCipher) openSecret(entryID id.UUID, blob []byte) (secret.Value, error) {
	if c.closed {
		return nil, errCipherClosed
	}

	aad := encodeEntryAAD(c.formatVersion, c.vaultID, entryID, blobKindSecret)
	plain, err := openXChaCha20Poly1305(c.secretKey, blob, aad)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	return entrycodec.DecodeSecret(c.formatVersion, plain)
}

// encodeEntryAAD binds VaultID || EntryID || BlobKind || FormatVersion so blobs cannot be swapped across Entries.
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
