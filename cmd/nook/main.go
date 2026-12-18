package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/andrewskigar/nook/internal/adapter/childprocess"
	"github.com/andrewskigar/nook/internal/adapter/cli"
	"github.com/andrewskigar/nook/internal/adapter/clipboard"
	"github.com/andrewskigar/nook/internal/adapter/crypto"
	"github.com/andrewskigar/nook/internal/adapter/identityfile"
	"github.com/andrewskigar/nook/internal/adapter/passkey"
	"github.com/andrewskigar/nook/internal/adapter/vaultfile"
	"github.com/andrewskigar/nook/internal/app"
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	clock := app.SystemClock{}
	nook := app.New(app.Config{
		Store:         vaultfile.NewStore(rand.Reader),
		Crypto:        crypto.NewEnvelope(rand.Reader),
		SSHKeys:       crypto.NewSSHKeyCodec(rand.Reader),
		Passkeys:      passkey.NewOSProvider(),
		IdentityFiles: identityfile.NewWriter(),
		Processes:     childprocess.NewLauncher(),
		Entropy:       rand.Reader,
		Clock:         clock,
	})

	err := cli.Execute(ctx, os.Args[1:], cli.Dependencies{
		App:         nook,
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
		if exitErr, ok := errors.AsType[*cli.ExitCodeError](err); ok {
			return exitErr.Code
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}
