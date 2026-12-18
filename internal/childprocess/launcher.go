// Package childprocess launches child processes for `nook run`, masking sensitive values in their output.
package childprocess

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/andrewskigar/nook/internal/app"
)

// shutdownGracePeriod is how long a child told to stop may take to exit before it is killed.
const shutdownGracePeriod = 5 * time.Second

// Launcher starts child processes directly, without a shell.
type Launcher struct{}

// NewLauncher constructs a Launcher.
func NewLauncher() Launcher { return Launcher{} }

// Launch runs p until it exits, stopping it on SIGTERM or when ctx is cancelled for any reason but Ctrl+C. Streams reach
// the child unwrapped when there is nothing to mask, so a terminal stays a terminal. It wipes p.Mask before the child
// starts.
func (Launcher) Launch(ctx context.Context, p app.ChildProcess) (app.ChildProcessExit, error) {
	if err := ctx.Err(); err != nil {
		return app.ChildProcessExit{}, err
	}
	childCtx, stop := childContext(ctx)
	defer stop()

	child := exec.CommandContext(childCtx, p.Command, p.Args...)
	child.Cancel = func() error { return cancelChildProcess(child) }
	child.WaitDelay = shutdownGracePeriod
	child.Env = p.Env
	child.Stdin = p.Stdin
	child.Stdout = p.Stdout
	child.Stderr = p.Stderr

	var maskers []io.Closer
	if len(p.Mask) > 0 {
		outMasker, errMasker := newSecretMasker(p.Stdout, p.Mask), newSecretMasker(p.Stderr, p.Mask)
		child.Stdout, child.Stderr = outMasker, errMasker
		maskers = append(maskers, outMasker, errMasker)
		for _, value := range p.Mask {
			clear(value)
		}
	}

	runErr := child.Run()

	var flushErr error
	for _, m := range maskers {
		flushErr = errors.Join(flushErr, m.Close())
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](runErr); ok {
		return app.ChildProcessExit{Code: childExitCode(exitErr), FlushErr: flushErr}, nil
	}
	return app.ChildProcessExit{}, errors.Join(runErr, flushErr)
}

// childContext returns the context whose end stops the child. It ignores Ctrl+C, which the terminal also sends to the
// child: a program such as psql handles it and keeps running. It watches SIGTERM itself, because a ctx that Ctrl+C has
// already cancelled can no longer report it.
func childContext(ctx context.Context) (context.Context, context.CancelFunc) {
	childCtx, stopChild := signal.NotifyContext(context.WithoutCancel(ctx), syscall.SIGTERM)
	stopWatching := context.AfterFunc(ctx, func() {
		if !errors.Is(context.Cause(ctx), app.ErrInterrupted) {
			stopChild()
		}
	})
	return childCtx, func() {
		stopWatching()
		stopChild()
	}
}

var _ app.ProcessLauncher = Launcher{}
