//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
)

func TestSignalContext_TellsCtrlCFromSIGTERM(t *testing.T) {
	for name, tc := range map[string]struct {
		sig         syscall.Signal
		interrupted bool
	}{
		"Ctrl+C":  {syscall.SIGINT, true},
		"SIGTERM": {syscall.SIGTERM, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := signalContext()
			defer stop()
			if err := syscall.Kill(os.Getpid(), tc.sig); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("context was not cancelled")
			}
			if cause := context.Cause(ctx); errors.Is(cause, app.ErrInterrupted) != tc.interrupted {
				t.Fatalf("cause = %v, want interrupted=%v", cause, tc.interrupted)
			}
		})
	}
}
