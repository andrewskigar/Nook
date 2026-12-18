//go:build linux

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
	termios, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
	if err != nil {
		return nil, err
	}
	oldState := *termios
	termios.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(int(fd), unix.TCSETS, termios); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = unix.IoctlSetTermios(int(fd), unix.TCSETS, &oldState)
		})
	}, nil
}

// prepareTerminalInterrupt captures the current termios state for idempotent restoration
// and returns a cancel callback that interrupts pollable tty reads via SetReadDeadline.
func prepareTerminalInterrupt(tty *os.File) (cancel func(), restore func()) {
	fd := int(tty.Fd())
	termios, err := unix.IoctlGetTermios(fd, unix.TCGETS)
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
				_ = unix.IoctlSetTermios(fd, unix.TCSETS, &oldState)
			}
		})
	}
	return cancel, restore
}
