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

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/childprocess"
	"github.com/andrewskigar/nook/internal/cli"
	"github.com/andrewskigar/nook/internal/clipboard"
	"github.com/andrewskigar/nook/internal/identityfile"
	"github.com/andrewskigar/nook/internal/keyslot"
	"github.com/andrewskigar/nook/internal/passkey"
	"github.com/andrewskigar/nook/internal/sshkey"
	"github.com/andrewskigar/nook/internal/terminal"
	"github.com/andrewskigar/nook/internal/vaultfile"
)

// cli looks for this one at run time and falls back to single-line prompts without it, so check it here.
var _ cli.MultiLineSecretPrompter = (*terminal.Prompter)(nil)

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

// signalContext returns a context that SIGTERM and Ctrl+C cancel, the latter with app.ErrInterrupted as its cause.
func signalContext() (context.Context, context.CancelFunc) {
	termCtx, stopTerm := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	ctx, cancel := context.WithCancelCause(termCtx)
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	go func() {
		select {
		case <-interrupts:
			cancel(app.ErrInterrupted)
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		signal.Stop(interrupts)
		cancel(nil)
		stopTerm()
	}
}

func run() int {
	ctx, stop := signalContext()
	defer stop()

	clock := app.SystemClock{}
	nook := app.New(app.Config{
		Store:         vaultfile.NewStore(rand.Reader),
		Crypto:        keyslot.NewEnvelope(rand.Reader),
		SSHKeys:       sshkey.NewCodec(rand.Reader),
		Passkeys:      passkey.NewOSProvider(),
		IdentityFiles: identityfile.NewWriter(),
		Processes:     childprocess.NewLauncher(),
		Entropy:       rand.Reader,
		Clock:         clock,
	})

	err := cli.Execute(ctx, os.Args[1:], cli.Dependencies{
		App:         nook,
		Clipboard:   clipboard.NewOS(),
		Prompter:    terminal.NewPrompter(os.Stdin, os.Stderr),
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
