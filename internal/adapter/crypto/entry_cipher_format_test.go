package crypto

import (
	"crypto/rand"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

var recordEntryFormat = flag.Bool("record-entry-format", false, "rewrite ../entrycodec/testdata/*.json from the plaintext EntryCipher seals")

// formatFixtureDir holds the pinned plaintext Entry format, shared with the entrycodec tests.
var formatFixtureDir = filepath.Join("..", "entrycodec", "testdata")

// trickyText exercises JSON escaping: quotes, backslash, control characters, HTML-sensitive characters, U+2028 and non-ASCII.
const trickyText = "p\"a\\ss <w>&ord\n\t\b\x01  é 😀"

func formatFixtureMetadata(t *testing.T) map[string]entry.Metadata {
	t.Helper()
	eid := mustParseID(t, "0193a6e2-5c00-7000-8000-000000000001")
	created := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	return map[string]entry.Metadata{
		"metadata_full": {
			ID: eid, Title: "GitHub " + trickyText, Kind: secret.KindLogin,
			Username: "andrew@example.com", PrimaryURL: "https://github.com/?a=1&b=<2>",
			Tags: []string{"dev", "Git"}, Status: entry.StatusActive,
			CreatedAt: created, UpdatedAt: created.Add(90 * time.Minute),
		},
		"metadata_minimal": {
			ID: eid, Title: "Backup Codes", Kind: secret.KindSecureNote, Status: entry.StatusArchived,
			CreatedAt: created, UpdatedAt: created,
		},
	}
}

func formatFixtureSecrets(t *testing.T) map[string]secret.Value {
	t.Helper()
	rotated1 := time.Date(2026, 12, 2, 9, 30, 0, 0, time.UTC)
	rotated2 := rotated1.Add(48 * time.Hour)
	expires := time.Date(2027, 3, 1, 0, 0, 0, 0, time.FixedZone("CET", 3600))

	loginFull, err := secret.NewLogin(secret.NewString(trickyText), "recovery codes in safe")
	must(t, err)
	loginFull.History = []secret.RotationHistoryEntry{
		{Value: secret.NewString("old-pw-1"), RotatedAt: rotated1},
		{Value: secret.NewString("old-pw-2 \"quoted\""), RotatedAt: rotated2},
	}
	loginMinimal, err := secret.NewLogin(secret.NewString("pw"), "")
	must(t, err)

	note, err := secret.NewSecureNote(secret.NewString("line one\nline two\n" + trickyText))
	must(t, err)

	tokenFull, err := secret.NewAPIToken(secret.NewString("tok-<live>&"), []string{"repo", "User.Read"}, &expires, "rotate quarterly")
	must(t, err)
	tokenFull.History = []secret.RotationHistoryEntry{{Value: secret.NewString("tok-old"), RotatedAt: rotated1}}
	tokenMinimal, err := secret.NewAPIToken(secret.NewString("tok"), nil, nil, "")
	must(t, err)

	sshFull, err := secret.NewSSHKeyMaterial(
		secret.NewString("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAB3Nza+/=\n-----END OPENSSH PRIVATE KEY-----"),
		secret.NewString("key pass "+trickyText),
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5vb2stdGVzdC1wdWJsaWMta2V5 ops@bastion",
		"SHA256:nookTestFingerprintBase64Value1234567890abc",
	)
	must(t, err)
	sshKeyFull, err := secret.NewSSHKey(sshFull, "jump host")
	must(t, err)
	sshMin, err := secret.NewSSHKeyMaterial(
		secret.NewString("-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----"),
		nil,
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG5vb2stdGVzdC1wdWJsaWMta2V5",
		"SHA256:nookTestFingerprintBase64Value1234567890abc",
	)
	must(t, err)
	sshKeyMinimal, err := secret.NewSSHKey(sshMin, "")
	must(t, err)

	return map[string]secret.Value{
		"login_full":        loginFull,
		"login_minimal":     loginMinimal,
		"secure_note":       note,
		"api_token_full":    tokenFull,
		"api_token_minimal": tokenMinimal,
		"ssh_key_full":      sshKeyFull,
		"ssh_key_minimal":   sshKeyMinimal,
	}
}

// TestEntryCipher_SealsThePinnedPlaintextFormat checks that what EntryCipher encrypts is exactly the pinned Entry format,
// so Vaults written by earlier builds keep opening and the format never drifts silently.
func TestEntryCipher_SealsThePinnedPlaintextFormat(t *testing.T) {
	header, err := vault.NewHeader(time.Now(), rand.Reader)
	must(t, err)
	vaultKey, err := vault.NewVaultKey(rand.Reader)
	must(t, err)
	defer vaultKey.Zero()
	c, err := NewEnvelope(rand.Reader).newEntryCipher(header, vaultKey)
	must(t, err)
	defer c.Zero()

	for name, meta := range formatFixtureMetadata(t) {
		blob, err := c.SealMetadata(meta)
		must(t, err)
		plain, err := openXChaCha20Poly1305(c.metaKey, blob, encodeEntryAAD(c.formatVersion, c.vaultID, meta.ID, blobKindMetadata))
		must(t, err)
		checkFormatFixture(t, name, plain)
	}

	eid := mustParseID(t, "0193a6e2-5c00-7000-8000-000000000002")
	for name, sec := range formatFixtureSecrets(t) {
		blob, err := c.SealSecret(eid, sec)
		must(t, err)
		plain, err := openXChaCha20Poly1305(c.secretKey, blob, encodeEntryAAD(c.formatVersion, c.vaultID, eid, blobKindSecret))
		must(t, err)
		checkFormatFixture(t, name, plain)
	}
}

func checkFormatFixture(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join(formatFixtureDir, name+".json")
	if *recordEntryFormat {
		must(t, os.MkdirAll(formatFixtureDir, 0o755))
		must(t, os.WriteFile(path, got, 0o644))
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (run with -record-entry-format to create it): %v", path, err)
	}
	if string(got) != string(want) {
		t.Errorf("%s: sealed plaintext drifted from the pinned Entry format\n got: %s\nwant: %s", name, got, want)
	}
}

func mustParseID(t *testing.T, s string) id.UUID {
	t.Helper()
	u, err := id.Parse(s)
	must(t, err)
	return u
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
