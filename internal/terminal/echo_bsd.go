//go:build darwin || freebsd || openbsd || netbsd || dragonfly

package terminal

import (
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// disableTerminalEcho clears ECHO while preserving canonical mode (ICANON) and signal handling (ISIG)
// so multi-line pasted secrets stay hidden while Ctrl+D sends EOF.
func disableTerminalEcho(fd uintptr) (func(), error) {
	termios, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
	if err != nil {
		return nil, err
	}
	oldState := *termios
	termios.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(int(fd), unix.TIOCSETA, termios); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = unix.IoctlSetTermios(int(fd), unix.TIOCSETA, &oldState)
		})
	}, nil
}

// prepareTerminalInterrupt captures the current termios state for idempotent restoration
// and returns a cancel callback that interrupts pollable tty reads via SetReadDeadline.
func prepareTerminalInterrupt(tty *os.File) (cancel func(), restore func()) {
	fd := int(tty.Fd())
	termios, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	var oldState unix.Termios
	hasState := err == nil
	if hasState {
		oldState = *termios
	}

	cancel = func() {
		_ = tty.SetReadDeadline(time.Now())
	}
	var once sync.Once
	restore = func() {
		once.Do(func() {
			if hasState {
				_ = unix.IoctlSetTermios(fd, unix.TIOCSETA, &oldState)
			}
		})
	}
	return cancel, restore
}
