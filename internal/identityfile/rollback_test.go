package identityfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrewskigar/nook/internal/app"
)

// A racing process can create <path>.pub after WriteKeypair's existence pre-check and before the public key
// write; verify that WriteKeypair rolls back the just-created private key and leaves the racing .pub intact.
func TestWriter_WriteKeypairRollsBackPrivateKeyWhenPublicWriteRaces(t *testing.T) {
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "id_deploy")
	publicPath := privatePath + ".pub"

	w := &Writer{
		beforeWritePublic: func(path string) error {
			return os.WriteFile(path, []byte("racer public key"), 0o644)
		},
	}

	_, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: privatePath,
		PrivateKey:  []byte("exported-private-key"),
		PublicPath:  publicPath,
		PublicKey:   []byte("ssh-ed25519 AAAA exported"),
	})
	if !errors.Is(err, app.ErrIdentityFileExists) {
		t.Fatalf("expected ErrIdentityFileExists from racing public key, got %v", err)
	}

	if _, statErr := os.Lstat(privatePath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("private key file was left behind after failed public write (err=%v)", statErr)
	}
	got, readErr := os.ReadFile(publicPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != "racer public key" {
		t.Fatalf("racing public key file was modified: %q", got)
	}
}
