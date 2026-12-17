package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

type entryMetadataJSON struct {
	ID         string       `json:"id"`
	ShortID    string       `json:"short_id"`
	Title      string       `json:"title"`
	Kind       secret.Kind  `json:"kind"`
	Username   string       `json:"username,omitempty"`
	PrimaryURL string       `json:"primary_url,omitempty"`
	Tags       []string     `json:"tags,omitempty"`
	Status     entry.Status `json:"status"`
	CreatedAt  time.Time    `json:"created_at"`
	UpdatedAt  time.Time    `json:"updated_at"`
}

func toEntryMetadataJSON(m entry.Metadata) entryMetadataJSON {
	return entryMetadataJSON{
		ID:         m.ID.String(),
		ShortID:    m.ShortID(),
		Title:      m.Title,
		Kind:       m.Kind,
		Username:   m.Username,
		PrimaryURL: m.PrimaryURL,
		Tags:       m.Tags,
		Status:     m.Status,
		CreatedAt:  m.CreatedAt,
		UpdatedAt:  m.UpdatedAt,
	}
}

func writeJSON(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}

func warnShortMasterPassword(errOut io.Writer) {
	if errOut == nil {
		return
	}
	_, _ = fmt.Fprintf(
		errOut,
		"Warning: Master Password is shorter than %d characters; consider using a longer password or passphrase.\n",
		vault.RecommendedMinMasterPasswordLength,
	)
}
