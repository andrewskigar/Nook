//go:build unix

package childprocess_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/childprocess"
)

func runPlatformHelper(name string) {
	switch name {
	case "kill-self":
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(10 * time.Second)
	case "trap-interrupt":
		interrupted := make(chan os.Signal, 1)
		signal.Notify(interrupted, os.Interrupt)
		fmt.Println("ready")
		select {
		case <-interrupted:
			os.Exit(7)
		case <-time.After(10 * time.Second):
		}
	}
	os.Exit(3)
}

func TestLaunch_SignalledChildExitsWith128PlusSignal(t *testing.T) {
	exit, err := childprocess.NewLauncher().Launch(t.Context(), helper(io.Discard, io.Discard, "kill-self"))
	if want := 128 + int(syscall.SIGTERM); err != nil || exit.Code != want {
		t.Fatalf("got %+v, err=%v, want code %d", exit, err, want)
	}
}

// cancelOnWrite cancels a context as soon as the child reports that it is ready.
type cancelOnWrite struct{ cancel context.CancelFunc }

func (w cancelOnWrite) Write(p []byte) (int, error) {
	w.cancel()
	return len(p), nil
}

func TestLaunch_CancelInterruptsChildAndLetsItShutDown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exit, err := childprocess.NewLauncher().Launch(ctx, helper(cancelOnWrite{cancel}, io.Discard, "trap-interrupt"))
	if err != nil || exit.Code != 7 {
		t.Fatalf("got %+v, err=%v, want the child's own shutdown exit code 7", exit, err)
	}
}
