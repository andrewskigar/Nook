package entrycodec_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/vaultfile/entrycodec"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
)

const formatVersion = 1

// trickyText matches the value the crypto package used when recording the fixtures.
const trickyText = "p\"a\\ss <w>&ord\n\t\b\x01  é 😀"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPinnedFormat_EverySecretFixtureDecodesAndReencodesByteForByte(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, p := range paths {
		name := strings.TrimSuffix(filepath.Base(p), ".json")
		t.Run(name, func(t *testing.T) {
			want := readFixture(t, name)
			var got []byte
			if strings.HasPrefix(name, "metadata_") {
				meta, err := entrycodec.DecodeMetadata(formatVersion, want)
				if err != nil {
					t.Fatalf("DecodeMetadata: %v", err)
				}
				got, err = entrycodec.EncodeMetadata(formatVersion, meta)
				if err != nil {
					t.Fatalf("EncodeMetadata: %v", err)
				}
			} else {
				sec, err := entrycodec.DecodeSecret(formatVersion, want)
				if err != nil {
					t.Fatalf("DecodeSecret: %v", err)
				}
				defer sec.Zero()
				got, err = entrycodec.EncodeSecret(formatVersion, sec)
				if err != nil {
					t.Fatalf("EncodeSecret: %v", err)
				}
			}
			if string(got) != string(want) {
				t.Fatalf("re-encoded bytes differ from the pinned format\n got: %s\nwant: %s", got, want)
			}
		})
	}
}

func TestPinnedFormat_DecodedValuesMatchWhatWasStored(t *testing.T) {
	sec, err := entrycodec.DecodeSecret(formatVersion, readFixture(t, "login_full"))
	if err != nil {
		t.Fatal(err)
	}
	login := sec.(*secret.Login)
	if login.Password.UnsafeString() != trickyText || login.Notes != "recovery codes in safe" {
		t.Fatalf("login = %q / %q", login.Password.UnsafeString(), login.Notes)
	}
	if len(login.History) != 2 || login.History[1].Value.UnsafeString() != `old-pw-2 "quoted"` ||
		!login.History[0].RotatedAt.Equal(time.Date(2026, 12, 2, 9, 30, 0, 0, time.UTC)) {
		t.Fatalf("login history = %+v", login.History)
	}

	sec, err = entrycodec.DecodeSecret(formatVersion, readFixture(t, "api_token_full"))
	if err != nil {
		t.Fatal(err)
	}
	tok := sec.(*secret.APIToken)
	if tok.Token.UnsafeString() != "tok-<live>&" || tok.ExpiresAt == nil ||
		!tok.ExpiresAt.Equal(time.Date(2027, 2, 28, 23, 0, 0, 0, time.UTC)) || strings.Join(tok.Scopes, ",") != "repo,User.Read" {
		t.Fatalf("api token = %q %v %v", tok.Token.UnsafeString(), tok.ExpiresAt, tok.Scopes)
	}

	sec, err = entrycodec.DecodeSecret(formatVersion, readFixture(t, "ssh_key_minimal"))
	if err != nil {
		t.Fatal(err)
	}
	if k := sec.(*secret.SSHKey); k.Passphrase != nil {
		t.Fatalf("absent passphrase decoded as %v, want nil", k.Passphrase)
	}

	meta, err := entrycodec.DecodeMetadata(formatVersion, readFixture(t, "metadata_full"))
	if err != nil {
		t.Fatal(err)
	}
	if meta.ID.String() != "0193a6e2-5c00-7000-8000-000000000001" || meta.Title != "GitHub "+trickyText || meta.PrimaryURL != "https://github.com/?a=1&b=<2>" {
		t.Fatalf("metadata = %+v", meta)
	}
}

func TestDecodeSecret_ValuesOwnTheirMemoryAfterTheInputIsWiped(t *testing.T) {
	for _, name := range []string{"login_full", "secure_note", "api_token_full", "ssh_key_full"} {
		input := readFixture(t, name)
		sec, err := entrycodec.DecodeSecret(formatVersion, input)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		clear(input)
		reencoded, err := entrycodec.EncodeSecret(formatVersion, sec)
		if err != nil {
			t.Fatalf("%s: re-encode after wiping input: %v", name, err)
		}
		if string(reencoded) != string(readFixture(t, name)) {
			t.Fatalf("%s: decoded Secret shared memory with the wiped input:\n%s", name, reencoded)
		}
		sec.Zero()
	}
}

func TestEncodeSecret_InvalidUTF8IsStoredAsTheReplacementCharacter(t *testing.T) {
	login, err := secret.NewLogin(secret.NewBytes([]byte{'a', 0xff, 'b'}), "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := entrycodec.EncodeSecret(formatVersion, login)
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	sec, err := entrycodec.DecodeSecret(formatVersion, b)
	if err != nil {
		t.Fatalf("DecodeSecret: %v", err)
	}
	if got := sec.(*secret.Login).Password.UnsafeString(); got != "a�b" {
		t.Fatalf("password = %q, want a\\uFFFDb", got)
	}
}

func TestDecode_RejectsMalformedUnknownAndWrongVersionPayloads(t *testing.T) {
	cases := map[string]struct {
		in   string
		want error
	}{
		"not json":         {in: `{"v":1,`},
		"unknown kind":     {in: `{"v":1,"kind":"wifi","data":{}}`, want: secret.ErrUnsupportedKind},
		"wrong version":    {in: `{"v":2,"kind":"login","data":{"password":"pw"}}`, want: entrycodec.ErrUnexpectedVersion},
		"invalid login":    {in: `{"v":1,"kind":"login","data":{"password":""}}`, want: secret.ErrEmptyLoginPassword},
		"bad secret value": {in: `{"v":1,"kind":"login","data":{"password":42}}`},
		"empty history":    {in: `{"v":1,"kind":"login","data":{"password":"pw","history":[{"password":"","rotated_at":"2026-01-01T00:00:00Z"}]}}`, want: secret.ErrInvalidRotationHistory},
		"oversized history": {
			in: `{"v":1,"kind":"api-token","data":{"token":"t","history":[` +
				`{"token":"1","rotated_at":"2026-01-01T00:00:00Z"},` +
				`{"token":"2","rotated_at":"2026-01-02T00:00:00Z"},` +
				`{"token":"3","rotated_at":"2026-01-03T00:00:00Z"},` +
				`{"token":"4","rotated_at":"2026-01-04T00:00:00Z"},` +
				`{"token":"5","rotated_at":"2026-01-05T00:00:00Z"},` +
				`{"token":"6","rotated_at":"2026-01-06T00:00:00Z"}]}}`,
			want: secret.ErrInvalidRotationHistory,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := entrycodec.DecodeSecret(formatVersion, []byte(tc.in))
			if err == nil {
				t.Fatal("want error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := entrycodec.DecodeMetadata(formatVersion, []byte(`{"v":2,"kind":"login","data":{}}`)); !errors.Is(err, entrycodec.ErrUnexpectedVersion) {
		t.Fatalf("metadata wrong version: err = %v", err)
	}
}

func TestEncode_RejectsMissingOrInvalidInput(t *testing.T) {
	if _, err := entrycodec.EncodeSecret(formatVersion, nil); !errors.Is(err, entry.ErrMissingSecret) {
		t.Fatalf("nil Secret: err = %v, want ErrMissingSecret", err)
	}
	if _, err := entrycodec.EncodeMetadata(formatVersion, entry.Metadata{}); err == nil {
		t.Fatal("invalid Metadata: want error")
	}
	if _, err := entrycodec.EncodeSecret(formatVersion, &secret.Login{}); !errors.Is(err, secret.ErrEmptyLoginPassword) {
		t.Fatalf("invalid Login: err = %v, want ErrEmptyLoginPassword", err)
	}
	if _, err := entrycodec.EncodeSecret(formatVersion, stubUnsupportedSecret{}); !errors.Is(err, secret.ErrUnsupportedKind) {
		t.Fatalf("unsupported custom Secret: err = %v, want ErrUnsupportedKind", err)
	}
}

type stubUnsupportedSecret struct{}

func (stubUnsupportedSecret) Kind() secret.Kind                { return secret.Kind("custom") }
func (stubUnsupportedSecret) Validate() error                  { return nil }
func (stubUnsupportedSecret) Zero()                            {}
func (stubUnsupportedSecret) CheckSize() error                 { return nil }
func (stubUnsupportedSecret) Fields(time.Time) secret.FieldSet { return secret.FieldSet{} }

func TestDecode_EdgeCasesForMetadataAndAllSecretKinds(t *testing.T) {
	if _, err := entrycodec.DecodeMetadata(formatVersion, []byte(`{"v":1,"kind":"login","data":"not-an-object"}`)); err == nil {
		t.Fatal("expected error for non-object metadata payload")
	}
	if _, err := entrycodec.DecodeMetadata(formatVersion, []byte(`{"v":1,"kind":"login","data":{"id":"not-a-uuid","title":"T","status":"active","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}}`)); !errors.Is(err, entrycodec.ErrInvalidEntryID) {
		t.Fatalf("bad entry ID: err = %v, want ErrInvalidEntryID", err)
	}
	if _, err := entrycodec.DecodeMetadata(formatVersion, []byte(`{"v":1,"kind":"login","data":{"id":"0193a6e2-5c00-7000-8000-000000000001","title":"","status":"active","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}}`)); !errors.Is(err, entry.ErrEmptyTitle) {
		t.Fatalf("empty metadata title: err = %v, want ErrEmptyTitle", err)
	}

	secretBadCases := map[string]string{
		"null password":          `{"v":1,"kind":"login","data":{"password":null}}`,
		"malformed login json":   `{"v":1,"kind":"login","data":"bad"}`,
		"malformed note json":    `{"v":1,"kind":"secure-note","data":{"content":123}}`,
		"empty secure note":      `{"v":1,"kind":"secure-note","data":{"content":""}}`,
		"malformed token json":   `{"v":1,"kind":"api-token","data":{"token":"ok","history":"bad"}}`,
		"empty api token":        `{"v":1,"kind":"api-token","data":{"token":""}}`,
		"malformed ssh key json": `{"v":1,"kind":"ssh-key","data":{"private_key":"ok","passphrase":123}}`,
		"invalid ssh key fields": `{"v":1,"kind":"ssh-key","data":{"private_key":"k","public_key":"","fingerprint":"SHA256:x"}}`,
		"unknown envelope field": `{"v":1,"kind":"login","extra":1,"data":{"password":"pw"}}`,
		"unknown login field":    `{"v":1,"kind":"login","data":{"password":"pw","extra":true}}`,
		"unknown history field":  `{"v":1,"kind":"login","data":{"password":"pw","history":[{"password":"old","rotated_at":"2026-01-01T00:00:00Z","extra":1}]}}`,
		"unknown note field":     `{"v":1,"kind":"secure-note","data":{"content":"abc","extra":1}}`,
		"unknown token field":    `{"v":1,"kind":"api-token","data":{"token":"tok","extra":1}}`,
		"unknown ssh key field":  `{"v":1,"kind":"ssh-key","data":{"private_key":"k","public_key":"ssh-ed25519 AAAA","fingerprint":"SHA256:x","extra":1}}`,
	}
	for name, payload := range secretBadCases {
		t.Run(name, func(t *testing.T) {
			if _, err := entrycodec.DecodeSecret(formatVersion, []byte(payload)); err == nil {
				t.Fatalf("%s: expected error", name)
			}
		})
	}
	if _, err := entrycodec.DecodeMetadata(formatVersion, []byte(`{"v":1,"kind":"login","data":{"id":"0193a6e2-5c00-7000-8000-000000000001","title":"T","status":"active","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","extra":"nope"}}`)); err == nil {
		t.Fatal("expected error for unknown member in metadata payload")
	}
}
