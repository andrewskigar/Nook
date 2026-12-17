//go:build unix

package childprocess

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// cancelChildProcess sends SIGINT on Unix so child shutdown handlers run before WaitDelay triggers SIGKILL.
func cancelChildProcess(child *exec.Cmd) error {
	if child.Process == nil {
		return nil
	}
	if err := child.Process.Signal(os.Interrupt); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return nil
		}
		return child.Process.Kill()
	}
	return nil
}

// childExitCode returns the child's exit status, mapping signal-terminated processes to POSIX 128+signal.
func childExitCode(exitErr *exec.ExitError) int {
	if code := exitErr.ExitCode(); code >= 0 {
		return code
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 1
}
