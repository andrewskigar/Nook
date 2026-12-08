//go:build !windows

package clipboard

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

type clipCmd struct {
	bin  string
	args []string
}

func writeAllOS(text string) error {
	var candidates []clipCmd
	if runtime.GOOS == "darwin" {
		candidates = []clipCmd{{bin: "pbcopy"}}
	} else {
		candidates = []clipCmd{
			{bin: "wl-copy"},
			{bin: "xclip", args: []string{"-selection", "clipboard"}},
			{bin: "xsel", args: []string{"--clipboard", "--input"}},
		}
	}

	for _, c := range candidates {
		path, err := exec.LookPath(c.bin)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, c.args...)
		cmd.Stdin = strings.NewReader(text)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s failed: %w (%s)", c.bin, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	return errors.New("no system clipboard utility found")
}
