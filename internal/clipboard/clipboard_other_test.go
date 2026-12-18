//go:build !windows

package clipboard

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUnixClipboard_CompareAndClearBySHA256(t *testing.T) {
	var buf []byte
	lookPath := func(bin string) (string, error) {
		switch bin {
		case "pbcopy", "pbpaste":
			return "/usr/bin/" + bin, nil
		default:
			return "", errors.New("not found")
		}
	}
	run := func(c clipCmd, stdin []byte) ([]byte, error) {
		switch c.bin {
		case "/usr/bin/pbcopy":
			buf = append([]byte(nil), stdin...)
			return nil, nil
		case "/usr/bin/pbpaste":
			return append([]byte(nil), buf...), nil
		default:
			return nil, errors.New("unexpected command: " + c.bin)
		}
	}

	noEnv := func(string) string { return "" }

	// 1. Unchanged clipboard is cleared.
	clearFn, err := writeUnixWith([]byte("secret-123"), true, "darwin", noEnv, lookPath, run)
	if err != nil {
		t.Fatalf("writeUnixWith failed: %v", err)
	}
	if string(buf) != "secret-123" {
		t.Fatalf("expected clipboard 'secret-123', got %q", string(buf))
	}
	cleared, err := clearFn()
	if err != nil || !cleared || len(buf) != 0 {
		t.Fatalf("expected unchanged clipboard cleared, got cleared=%v err=%v buf=%q", cleared, err, string(buf))
	}

	// 2. Modified clipboard is left untouched.
	clearFn, err = writeUnixWith([]byte("secret-456"), true, "darwin", noEnv, lookPath, run)
	if err != nil {
		t.Fatalf("writeUnixWith failed: %v", err)
	}
	buf = []byte("something-else")
	cleared, err = clearFn()
	if err != nil || cleared || string(buf) != "something-else" {
		t.Fatalf("expected modified clipboard untouched, got cleared=%v err=%v buf=%q", cleared, err, string(buf))
	}

	// 3. Read error fails cleanly without wiping clipboard.
	failingRun := func(c clipCmd, stdin []byte) ([]byte, error) {
		if c.bin == "/usr/bin/pbpaste" {
			return nil, errors.New("paste failed")
		}
		return run(c, stdin)
	}
	clearFn, err = writeUnixWith([]byte("secret-789"), true, "darwin", noEnv, lookPath, failingRun)
	if err != nil {
		t.Fatalf("writeUnixWith failed: %v", err)
	}
	cleared, err = clearFn()
	if err == nil || cleared || string(buf) != "secret-789" {
		t.Fatalf("expected read error without blind wipe, got cleared=%v err=%v buf=%q", cleared, err, string(buf))
	}
}

func TestUnixClipboard_LinuxBackendsDetachDaemonIO(t *testing.T) {
	for _, bin := range []string{"wl-copy", "xclip", "xsel"} {
		t.Run(bin, func(t *testing.T) {
			lookPath := func(name string) (string, error) {
				if name == bin || name == "wl-paste" {
					return "/usr/bin/" + name, nil
				}
				return "", errors.New("not found")
			}
			backend, err := findUnixBackend("linux", func(string) string { return "" }, lookPath)
			if err != nil {
				t.Fatalf("findUnixBackend(%s): %v", bin, err)
			}
			if !backend.write.detachIO || !backend.clear.detachIO {
				t.Fatalf("%s must set detachIO on write (%v) and clear (%v) to avoid hanging on forked selection daemons",
					bin, backend.write.detachIO, backend.clear.detachIO)
			}
			if backend.read.detachIO {
				t.Fatalf("%s read command must capture stdout (detachIO=false)", bin)
			}
		})
	}
}

func TestRunUnixCmd_DetachedIODoesNotHangOnForkedChild(t *testing.T) {
	done := make(chan error, 1)
	go func() {
		_, err := runUnixCmd(clipCmd{
			bin:      "sh",
			args:     []string{"-c", "(sleep 5) &"},
			detachIO: true,
		}, []byte("secret"))
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runUnixCmd failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runUnixCmd hung waiting on forked child stdout/stderr")
	}
}

func TestUnixClipboard_DisplayEnvSelectionAndStdoutRedactionOnError(t *testing.T) {
	allInstalled := func(name string) (string, error) {
		return "/usr/bin/" + name, nil
	}

	// On X11 without WAYLAND_DISPLAY, select xclip rather than wl-copy even when wl-copy is installed.
	x11Backend, err := findUnixBackend("linux", func(k string) string {
		if k == "DISPLAY" {
			return ":0"
		}
		return ""
	}, allInstalled)
	if err != nil {
		t.Fatalf("findUnixBackend X11: %v", err)
	}
	if !strings.HasSuffix(x11Backend.write.bin, "xclip") {
		t.Fatalf("expected xclip on X11 session, got %q", x11Backend.write.bin)
	}

	// On Wayland, prefer wl-copy even when DISPLAY is also set (XWayland).
	wlBackend, err := findUnixBackend("linux", func(k string) string {
		switch k {
		case "WAYLAND_DISPLAY":
			return "wayland-0"
		case "DISPLAY":
			return ":0"
		default:
			return ""
		}
	}, allInstalled)
	if err != nil {
		t.Fatalf("findUnixBackend Wayland: %v", err)
	}
	if !strings.HasSuffix(wlBackend.write.bin, "wl-copy") {
		t.Fatalf("expected wl-copy on Wayland session, got %q", wlBackend.write.bin)
	}

	// Failing non-detached clipboard command must never leak stdout (clipboard secret) into its error message.
	_, err = runUnixCmd(clipCmd{
		bin:  "sh",
		args: []string{"-c", "printf 'TOP-SECRET-CLIPBOARD'; exit 1"},
	}, nil)
	if err == nil {
		t.Fatal("expected error from failing clipboard command")
	}
	if strings.Contains(err.Error(), "TOP-SECRET-CLIPBOARD") {
		t.Fatalf("runUnixCmd leaked stdout secret in error: %v", err)
	}
}
