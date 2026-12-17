//go:build !unix

package childprocess

import (
	"errors"
	"os"
	"os/exec"
)

// cancelChildProcess terminates the child directly on non-Unix platforms (Windows does not support Process.Signal(os.Interrupt)).
func cancelChildProcess(child *exec.Cmd) error {
	if child.Process == nil {
		return nil
	}
	if err := child.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}

func childExitCode(exitErr *exec.ExitError) int {
	if code := exitErr.ExitCode(); code >= 0 {
		return code
	}
	return 1
}
