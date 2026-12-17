//go:build windows

package identityfile_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/identityfile"
	"github.com/andrewskigar/nook/internal/adapter/ownerfs/ownerfstest"
	"github.com/andrewskigar/nook/internal/app"
)

func TestWriter_WindowsPrivateFileGetsProtectedOwnerOnlyDACL(t *testing.T) {
	dir := ownerfstest.LooseDir(t)
	w := identityfile.NewWriter()
	privatePath := filepath.Join(dir, "id_ed25519")
	if _, err := w.WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: privatePath,
		PrivateKey:  []byte("key\n"),
		PublicPath:  privatePath + ".pub",
		PublicKey:   []byte("pub\n"),
	}); err != nil {
		t.Fatalf("WriteKeypair: %v", err)
	}

	ownerfstest.AssertOwnerOnly(t, privatePath, 0)

	// The public key keeps ordinary permissions: it inherits the directory's ACL, Everyone read included.
	_, pubACEs := ownerfstest.ReadDACL(t, privatePath+".pub")
	if !slices.Contains(ownerfstest.SIDs(pubACEs), ownerfstest.SIDEveryone) {
		t.Fatalf("expected public key file to keep inherited read access, got %v", ownerfstest.SIDs(pubACEs))
	}
}

func TestWriter_WindowsPrivateDirGetsInheritableOwnerOnlyDACL(t *testing.T) {
	dir := filepath.Join(ownerfstest.LooseDir(t), ".ssh")
	created, err := identityfile.NewWriter().WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: filepath.Join(dir, "id_ed25519"),
		PrivateKey:  []byte("key\n"),
		EnsureDir:   dir,
	})
	if err != nil || created != dir {
		t.Fatalf("WriteKeypair EnsureDir = %q, %v; want %q, nil", created, err, dir)
	}
	ownerfstest.AssertOwnerOnly(t, dir, ownerfstest.ObjectAndContainerInherit)

	// A file created inside by any tool inherits only the owner-only entries.
	inner := filepath.Join(dir, "config")
	if err := os.WriteFile(inner, []byte("Host *\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ownerfstest.AssertInheritedOwnerOnly(t, inner)
}

func TestWriter_WindowsReplacedPrivateKeyGetsOwnerOnlyDACL(t *testing.T) {
	dir := ownerfstest.LooseDir(t)
	target := filepath.Join(dir, "id_ed25519")
	// The original inherits the loose directory ACL (Everyone can read).
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, aces := ownerfstest.ReadDACL(t, target); !slices.Contains(ownerfstest.SIDs(aces), ownerfstest.SIDEveryone) {
		t.Fatalf("precondition: original should inherit Everyone read, got %v", ownerfstest.SIDs(aces))
	}

	if _, err := identityfile.NewWriter().WriteKeypair(app.IdentityKeypairWrite{
		PrivatePath: target,
		PrivateKey:  []byte("new\n"),
		Force:       true,
	}); err != nil {
		t.Fatal(err)
	}
	ownerfstest.AssertOwnerOnly(t, target, 0)
}
