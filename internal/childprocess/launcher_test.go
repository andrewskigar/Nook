package childprocess_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/childprocess"
)

const helperEnv = "NOOK_CHILDPROCESS_HELPER=1"

// TestHelperProcess is the child that launcher tests run, in the mode named after "--".
func TestHelperProcess(t *testing.T) {
	if os.Getenv("NOOK_CHILDPROCESS_HELPER") != "1" {
		return
	}
	_, mode, _ := strings.Cut(strings.Join(os.Args, " "), " -- ")
	name, arg, _ := strings.Cut(mode, " ")
	switch name {
	case "exit":
		code, _ := strconv.Atoi(arg)
		os.Exit(code)
	case "echo-both":
		_, _ = fmt.Fprint(os.Stdout, "out:"+os.Getenv("VALUE"))
		_, _ = fmt.Fprint(os.Stderr, "err:"+os.Getenv("VALUE"))
	case "stdout-kind":
		info, err := os.Stdout.Stat()
		if err != nil {
			os.Exit(4)
		}
		_, _ = fmt.Fprintf(os.Stdout, "regular=%v", info.Mode().IsRegular())
	case "partial-then-exit":
		_, _ = fmt.Fprint(os.Stdout, "hunt") // a prefix of the masked value, held back until the output is flushed
		code, _ := strconv.Atoi(arg)
		os.Exit(code)
	case "cat":
		_, _ = io.Copy(os.Stdout, os.Stdin)
	default:
		runPlatformHelper(name)
	}
	os.Exit(0)
}

func helper(stdout, stderr io.Writer, mode ...string) app.ChildProcess {
	return app.ChildProcess{
		Command: os.Args[0],
		Args:    append([]string{"-test.run=^TestHelperProcess$", "--"}, mode...),
		Env:     append(os.Environ(), helperEnv),
		Stdout:  stdout,
		Stderr:  stderr,
	}
}

func TestLaunch_ReportsExitCodeAsResult(t *testing.T) {
	for _, code := range []int{0, 1, 42} {
		exit, err := childprocess.NewLauncher().Launch(t.Context(), helper(io.Discard, io.Discard, "exit", strconv.Itoa(code)))
		if err != nil || exit.Code != code || exit.FlushErr != nil {
			t.Fatalf("exit %d: got %+v, err=%v", code, exit, err)
		}
	}
}

func TestLaunch_CommandThatCannotStartIsAnError(t *testing.T) {
	p := app.ChildProcess{Command: filepath.Join(t.TempDir(), "no-such-command"), Mask: [][]byte{[]byte("secret")}}
	p.Stdout, p.Stderr = io.Discard, io.Discard
	if _, err := childprocess.NewLauncher().Launch(t.Context(), p); err == nil {
		t.Fatal("expected an error")
	}
	if !bytes.Equal(p.Mask[0], make([]byte, 6)) {
		t.Fatal("mask values must be wiped even when the child cannot start")
	}
}

func TestLaunch_MasksBothStreamsAndWipesMaskValues(t *testing.T) {
	var stdout, stderr bytes.Buffer
	p := helper(&stdout, &stderr, "echo-both")
	p.Env = append(p.Env, "VALUE=hunter2")
	p.Mask = [][]byte{[]byte("hunter2")}
	if _, err := childprocess.NewLauncher().Launch(t.Context(), p); err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if stdout.String() != "out:[REDACTED]" || stderr.String() != "err:[REDACTED]" {
		t.Fatalf("stdout=%q stderr=%q, want both masked", stdout.String(), stderr.String())
	}
	if !bytes.Equal(p.Mask[0], make([]byte, 7)) {
		t.Fatal("mask values must be wiped")
	}
}

func TestLaunch_PassesStdinThrough(t *testing.T) {
	var stdout bytes.Buffer
	p := helper(&stdout, io.Discard, "cat")
	p.Stdin = strings.NewReader("line 1\nline 2\n")
	if _, err := childprocess.NewLauncher().Launch(t.Context(), p); err != nil || stdout.String() != "line 1\nline 2\n" {
		t.Fatalf("stdout=%q err=%v", stdout.String(), err)
	}
}

// TestLaunch_StreamsAreUnwrappedOnlyWithoutMasking uses a regular file in place of a terminal: the child can tell
// whether it holds the caller's own stream or a pipe.
func TestLaunch_StreamsAreUnwrappedOnlyWithoutMasking(t *testing.T) {
	for name, tc := range map[string]struct {
		mask [][]byte
		want string
	}{
		"nothing to mask": {nil, "regular=true"},
		"masking":         {[][]byte{[]byte("hunter2")}, "regular=false"},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			p := helper(f, io.Discard, "stdout-kind")
			p.Mask = tc.mask
			if _, err := childprocess.NewLauncher().Launch(t.Context(), p); err != nil {
				t.Fatalf("Launch: %v", err)
			}
			if got, err := os.ReadFile(f.Name()); err != nil || string(got) != tc.want {
				t.Fatalf("child saw %q (err=%v), want %q", got, err, tc.want)
			}
		})
	}
}

type brokenWriter struct{ err error }

func (w brokenWriter) Write([]byte) (int, error) { return 0, w.err }

func TestLaunch_FlushFailureIsReportedWithoutHidingExitCode(t *testing.T) {
	broken := errors.New("stdout is gone")
	for _, code := range []int{0, 3} {
		p := helper(brokenWriter{broken}, io.Discard, "partial-then-exit", strconv.Itoa(code))
		p.Mask = [][]byte{[]byte("hunter2")}
		exit, err := childprocess.NewLauncher().Launch(t.Context(), p)
		switch code {
		case 0:
			if !errors.Is(err, broken) {
				t.Errorf("exit 0: err = %v, want the flush failure", err)
			}
		default:
			if err != nil || exit.Code != code || !errors.Is(exit.FlushErr, broken) {
				t.Errorf("exit %d: got %+v, err=%v, want the code and the flush failure", code, exit, err)
			}
		}
	}
}

func TestLaunch_CtrlCLeavesTheChildRunning(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	stdin, typed := io.Pipe()
	stdout, printed := io.Pipe()
	p := helper(printed, io.Discard, "cat")
	p.Stdin = stdin

	type result struct {
		exit app.ChildProcessExit
		err  error
	}
	done := make(chan result, 1)
	go func() {
		exit, err := childprocess.NewLauncher().Launch(ctx, p)
		_ = printed.Close()
		done <- result{exit, err}
	}()
	echo := func(line string) {
		t.Helper()
		if _, err := io.WriteString(typed, line); err != nil {
			t.Fatalf("write to child: %v", err)
		}
		got := make([]byte, len(line))
		if _, err := io.ReadFull(stdout, got); err != nil || string(got) != line {
			t.Fatalf("child echoed %q, err=%v, want %q", got, err, line)
		}
	}

	echo("before\n")
	cancel(app.ErrInterrupted)
	time.Sleep(200 * time.Millisecond) // long enough for a wrongly stopped child to be gone
	echo("after\n")
	_ = typed.Close()
	if r := <-done; r.err != nil || r.exit.Code != 0 {
		t.Fatalf("got %+v, want the child's own clean exit", r)
	}
}

func TestLaunch_StartsNothingOnceInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(app.ErrInterrupted)
	var stdout bytes.Buffer
	if _, err := childprocess.NewLauncher().Launch(ctx, helper(&stdout, io.Discard, "echo-both")); !errors.Is(err, context.Canceled) || stdout.Len() != 0 {
		t.Fatalf("stdout=%q err=%v, want context.Canceled and no child", stdout.String(), err)
	}
}
