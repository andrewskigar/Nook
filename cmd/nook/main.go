package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/adapter/clipboard"
	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/identityfile"
	"github.com/andrewskigar/nook/internal/adapter/passkey"
	"github.com/andrewskigar/nook/internal/adapter/sqlite"
	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// version is stamped at release time via -ldflags "-X main.version=...".
var version = "dev"

// resolveVersion prefers the ldflags stamp and falls back to the module version recorded by `go install`.
func resolveVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	store := sqlite.NewStore()
	envelope := crypto.NewEnvelope(rand.Reader)
	passkeys := passkey.NewOSProvider()
	auth := app.NewVaultKeyAuthenticator(store, envelope, app.WithPasskeyAuthentication(envelope, passkeys))
	clock := app.SystemClock{}

	openSession := func(ctx context.Context, path string, header vault.Header, vaultKey *secret.Bytes) (app.VaultSession, error) {
		cipher, err := envelope.NewEntryCipher(header, vaultKey)
		if err != nil {
			return nil, err
		}
		return store.OpenSession(ctx, path, cipher)
	}

	actions := app.Actions{
		GeneratePassword:        app.NewGeneratePassword(rand.Reader),
		InitVault:               app.NewInitVault(store, envelope, rand.Reader, clock, app.WithInitPasskey(envelope, passkeys)),
		UnlockVault:             app.NewUnlockVault(auth, openSession),
		AddEntry:                app.NewAddEntry(rand.Reader, clock, app.WithAddEntrySSHCodec(envelope)),
		GetEntry:                app.NewGetEntry(),
		ListEntries:             app.NewListEntries(),
		UpdateEntry:             app.NewUpdateEntry(rand.Reader, clock, app.WithUpdateEntrySSHCodec(envelope)),
		ArchiveEntry:            app.NewArchiveEntry(clock),
		DeleteEntry:             app.NewDeleteEntry(clock),
		RestoreEntry:            app.NewRestoreEntry(clock),
		PurgeEntries:            app.NewPurgeEntries(),
		ListKeySlots:            app.NewListKeySlots(),
		AddPasskeySlot:          app.NewAddPasskeySlot(auth, store, envelope, passkeys, rand.Reader, clock),
		ChangeMasterPassword:    app.NewChangeMasterPassword(auth, store, envelope, clock),
		RemoveKeySlot:           app.NewRemoveKeySlot(),
		ExportSSHKey:            app.NewExportSSHKey(identityfile.NewWriter()),
		ResolveSecretReferences: app.NewResolveSecretReferences(clock),
	}

	err := cli.Execute(ctx, os.Args[1:], cli.Dependencies{
		Actions:     actions,
		Clipboard:   clipboard.NewOS(),
		Prompter:    cli.NewTerminalPrompter(os.Stdin, os.Stderr),
		Clock:       clock,
		Getenv:      os.Getenv,
		Environ:     os.Environ,
		UserHomeDir: os.UserHomeDir,
		In:          os.Stdin,
		Out:         os.Stdout,
		Err:         os.Stderr,
		Version:     resolveVersion(),
	})
	if err != nil {
		var exitErr *cli.ExitCodeError
		if errors.As(err, &exitErr) {
			return exitErr.Code
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}
