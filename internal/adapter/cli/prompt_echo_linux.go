//go:build linux

package cli

import "golang.org/x/sys/unix"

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
	return func() {
		_ = unix.IoctlSetTermios(int(fd), unix.TCSETS, &oldState)
	}, nil
}
