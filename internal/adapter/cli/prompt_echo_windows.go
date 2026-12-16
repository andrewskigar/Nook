//go:build windows

package cli

import "golang.org/x/sys/windows"

// disableTerminalEcho clears ENABLE_ECHO_INPUT on a Windows console handle while keeping
// line editing and Ctrl+Z EOF processing active, returning a restore function.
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
	return func() {
		_ = windows.SetConsoleMode(h, oldMode)
	}, nil
}
