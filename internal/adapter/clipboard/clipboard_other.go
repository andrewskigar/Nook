//go:build !windows

package clipboard

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

type clipCmd struct {
	bin      string
	args     []string
	detachIO bool
}

type unixClipboardBackend struct {
	write clipCmd
	read  clipCmd
	clear clipCmd
}

type unixCmdRunner func(c clipCmd, stdin []byte) ([]byte, error)

func writeOS(value []byte, sensitive bool) (ClearFunc, error) {
	return writeUnixWith(value, sensitive, runtime.GOOS, os.Getenv, exec.LookPath, runUnixCmd)
}

func writeUnixWith(
	value []byte,
	_ bool,
	goos string,
	getenv func(string) string,
	lookPath func(string) (string, error),
	run unixCmdRunner,
) (ClearFunc, error) {
	backend, err := findUnixBackend(goos, getenv, lookPath)
	if err != nil {
		return nil, err
	}

	wantSum := sha256.Sum256(value)
	if _, writeErr := run(backend.write, value); writeErr != nil {
		return nil, writeErr
	}

	return func() (bool, error) {
		return clearUnixIfUnchanged(backend, wantSum, lookPath, run)
	}, nil
}

func clearUnixIfUnchanged(
	backend unixClipboardBackend,
	wantSum [sha256.Size]byte,
	lookPath func(string) (string, error),
	run unixCmdRunner,
) (bool, error) {
	readPath, err := lookPath(backend.read.bin)
	if err != nil {
		return false, fmt.Errorf("cannot verify clipboard before clearing (%s not found): %w", backend.read.bin, err)
	}
	readCmd := clipCmd{bin: readPath, args: backend.read.args}
	cur, err := run(readCmd, nil)
	if err != nil {
		return false, fmt.Errorf("verify clipboard before clearing: %w", err)
	}
	gotSum := sha256.Sum256(cur)
	clear(cur[:cap(cur)])
	if gotSum != wantSum {
		return false, nil
	}

	clearPath, err := lookPath(backend.clear.bin)
	if err != nil {
		return false, fmt.Errorf("cannot clear clipboard (%s not found): %w", backend.clear.bin, err)
	}
	clearCmd := backend.clear
	clearCmd.bin = clearPath
	if _, err := run(clearCmd, nil); err != nil {
		return false, fmt.Errorf("clear clipboard: %w", err)
	}
	return true, nil
}

func findUnixBackend(goos string, getenv func(string) string, lookPath func(string) (string, error)) (unixClipboardBackend, error) {
	var candidates []unixClipboardBackend
	if goos == "darwin" {
		candidates = []unixClipboardBackend{
			{
				write: clipCmd{bin: "pbcopy"},
				read:  clipCmd{bin: "pbpaste"},
				clear: clipCmd{bin: "pbcopy"},
			},
		}
	} else {
		waylandBackend := unixClipboardBackend{
			write: clipCmd{bin: "wl-copy", detachIO: true},
			read:  clipCmd{bin: "wl-paste", args: []string{"--no-newline"}},
			clear: clipCmd{bin: "wl-copy", args: []string{"--clear"}, detachIO: true},
		}
		xclipBackend := unixClipboardBackend{
			write: clipCmd{bin: "xclip", args: []string{"-selection", "clipboard"}, detachIO: true},
			read:  clipCmd{bin: "xclip", args: []string{"-selection", "clipboard", "-o"}},
			clear: clipCmd{bin: "xclip", args: []string{"-selection", "clipboard"}, detachIO: true},
		}
		xselBackend := unixClipboardBackend{
			write: clipCmd{bin: "xsel", args: []string{"--clipboard", "--input"}, detachIO: true},
			read:  clipCmd{bin: "xsel", args: []string{"--clipboard", "--output"}},
			clear: clipCmd{bin: "xsel", args: []string{"--clipboard", "--clear"}, detachIO: true},
		}

		wayland := getenv != nil && strings.TrimSpace(getenv("WAYLAND_DISPLAY")) != ""
		x11 := getenv != nil && strings.TrimSpace(getenv("DISPLAY")) != ""
		switch {
		case !wayland && x11:
			// On an X11 session without Wayland, avoid picking wl-copy even if installed.
			candidates = []unixClipboardBackend{xclipBackend, xselBackend}
		default:
			candidates = []unixClipboardBackend{waylandBackend, xclipBackend, xselBackend}
		}
	}

	for _, c := range candidates {
		path, err := lookPath(c.write.bin)
		if err != nil {
			continue
		}
		c.write.bin = path
		return c, nil
	}
	return unixClipboardBackend{}, errors.New("no system clipboard utility found")
}

func runUnixCmd(c clipCmd, stdin []byte) ([]byte, error) {
	cmd := exec.Command(c.bin, c.args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	} else {
		cmd.Stdin = bytes.NewReader(nil)
	}
	if c.detachIO {
		// Forking clipboard daemons (xclip, wl-copy, xsel) can keep inherited stdout/stderr pipes
		// open until the selection is replaced; leaving them nil connects /dev/null so Run never hangs.
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("%s failed: %w", c.bin, err)
		}
		return nil, nil
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Never embed stdout in errors: clipboard read commands (pbpaste/wl-paste/xclip) print clipboard secrets there.
		b := stdout.Bytes()
		clear(b[:cap(b)])
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("%s failed: %w (%s)", c.bin, err, msg)
		}
		return nil, fmt.Errorf("%s failed: %w", c.bin, err)
	}
	return stdout.Bytes(), nil
}
