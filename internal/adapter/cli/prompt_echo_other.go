//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package cli

func disableTerminalEcho(uintptr) (func(), error) {
	return func() {}, nil
}
