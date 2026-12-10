//go:build windows

package cli_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/andrewskigar/nook/internal/app"
)

// On Windows another process holding the public key file open without delete sharing makes the final rename fail
// after the private key was already replaced; the export must say so explicitly and leave no temporary files.
func TestSSHExportCLI_WindowsForceReportsMismatchWhenPublicKeyIsLocked(t *testing.T) {
	h := newCLIVaultHarness(t, exportMaster)
	mustRunCLI(t, h, "", "add", "Deploy", "--kind", "ssh-key", "--generate")

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_deploy")
	if err := os.WriteFile(keyPath, []byte("old private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("old public"), 0o644); err != nil {
		t.Fatal(err)
	}

	name, err := windows.UTF16PtrFromString(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := windows.CreateFile(name, windows.GENERIC_READ, 0 /* no sharing */, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("lock public key: %v", err)
	}
	_, _, exportErr := runCLI(t, h, "", "ssh", "export", "Deploy", keyPath, "--force")
	_ = windows.CloseHandle(lock)

	if !errors.Is(exportErr, app.ErrIdentityKeypairMismatch) {
		t.Fatalf("expected ErrIdentityKeypairMismatch, got %v", exportErr)
	}
	if readFile(t, keyPath) != storedField(t, h, "Deploy", "private-key")+"\n" {
		t.Fatal("expected the private key to have been replaced before the public rename failed")
	}
	if readFile(t, keyPath+".pub") != "old public" {
		t.Fatal("locked public key should be unchanged")
	}
	assertNoTempFiles(t, dir)
}
