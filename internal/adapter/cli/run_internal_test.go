package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

func TestRunUnlock_StdinMasterPasswordIsKeptOnlyWhenTheVaultIsNeeded(t *testing.T) {
	for name, needsVault := range map[string]bool{"with Secret References": true, "without Secret References": false} {
		t.Run(name, func(t *testing.T) {
			stdin := strings.NewReader("master-pass\nfor the child\n")
			cmd := &cobra.Command{}
			cmd.SetIn(stdin)
			deps := Dependencies{Getenv: func(string) string { return "" }}
			unlock, wipe, err := runUnlock(cmd, deps, &rootOptions{vaultPath: "v.nook"}, true, needsVault)
			if err != nil {
				t.Fatalf("runUnlock: %v", err)
			}
			if rest := stdin.Len(); rest != len("for the child\n") {
				t.Fatalf("%d bytes left for the child, want its own line only", rest)
			}

			in, err := unlock(t.Context())
			if !needsVault {
				if !errors.Is(err, vault.ErrEmptyMasterPassword) {
					t.Fatalf("err = %v: an unneeded password must already be wiped before the child starts", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unlock: %v", err)
			}
			if password := in.Credential.(app.MasterPasswordCredential).Password; !password.Equal(vaulttest.MasterPassword("master-pass")) {
				t.Fatal("unlock must supply the password read from stdin")
			}
			wipe()
		})
	}
}

func TestResolveVaultPath_NoDefaultLocationSaysHowToContinue(t *testing.T) {
	for _, name := range []string{"AppData", "XDG_CONFIG_HOME", "HOME"} { // what os.UserConfigDir falls back to
		t.Setenv(name, "")
	}
	_, err := resolveVaultPath(Dependencies{
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return "", errors.New("no home") },
	}, "")
	if want := "cannot determine default Vault path; specify --vault or NOOK_VAULT"; err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}
