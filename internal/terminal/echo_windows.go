//go:build windows

package terminal

import (
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

// disableTerminalEcho clears ENABLE_ECHO_INPUT on a Windows console handle while keeping
// line editing and Ctrl+Z EOF processing active, returning an idempotent restore function.
func disableTerminalEcho(fd uintptr) (func(), error) {
	h := windows.Handle(fd)
	var oldMode uint32
	if err := windows.GetConsoleMode(h, &oldMode); err != nil {
		return nil, err
	}
	newMode := oldMode &^ windows.ENABLE_ECHO_INPUT
	if err := windows.SetConsoleMode(h, newMode); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = windows.SetConsoleMode(h, oldMode)
		})
	}, nil
}

// prepareTerminalInterrupt captures the console mode for safe restoration and returns a
// cancel callback using CancelIoEx to unblock pending console reads on SIGINT/SIGTERM.
func prepareTerminalInterrupt(tty *os.File) (cancel func(), restore func()) {
	h := windows.Handle(tty.Fd())
	var oldMode uint32
	hasMode := windows.GetConsoleMode(h, &oldMode) == nil

	cancel = func() {
		_ = windows.CancelIoEx(h, nil)
	}
	var once sync.Once
	restore = func() {
		once.Do(func() {
			if hasMode {
				_ = windows.SetConsoleMode(h, oldMode)
			}
		})
	}
	return cancel, restore
}
