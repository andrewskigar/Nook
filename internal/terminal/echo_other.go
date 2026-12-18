//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package terminal

import (
	"errors"
	"os"
	"time"
)

// disableTerminalEcho fails closed on unsupported platforms rather than echoing secrets in plaintext.
func disableTerminalEcho(uintptr) (func(), error) {
	return nil, errors.New("disabling terminal echo is not supported on this platform")
}

func prepareTerminalInterrupt(tty *os.File) (cancel func(), restore func()) {
	return func() {
		_ = tty.SetReadDeadline(time.Now())
	}, func() {}
}
