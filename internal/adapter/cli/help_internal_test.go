package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestAllCommandsHaveClearHelpAndExamples(t *testing.T) {
	root := newRootCommand(Dependencies{})

	var commands []*cobra.Command
	var collect func(*cobra.Command)
	collect = func(cmd *cobra.Command) {
		commands = append(commands, cmd)
		for _, sub := range cmd.Commands() {
			if sub.Hidden || sub.Name() == "help" || sub.Name() == "completion" {
				continue
			}
			collect(sub)
		}
	}
	collect(root)

	if len(commands) < 19 {
		t.Fatalf("expected at least 19 commands in tree, got %d", len(commands))
	}

	forbiddenSecretFlags := map[string]bool{
		"password":        true,
		"master-password": true,
		"secret":          true,
		"token":           true,
		"private-key":     true,
		"passphrase":      true,
	}

	for _, cmd := range commands {
		path := cmd.CommandPath()
		t.Run(path, func(t *testing.T) {
			if strings.TrimSpace(cmd.Short) == "" {
				t.Error("Short description must not be empty")
			}
			if strings.TrimSpace(cmd.Long) == "" {
				t.Error("Long description must not be empty")
			}
			if strings.TrimSpace(cmd.Example) == "" {
				t.Error("Example must not be empty")
			}
			if !strings.Contains(cmd.Example, path) {
				t.Errorf("Example should demonstrate %q, got:\n%s", path, cmd.Example)
			}

			for i, line := range strings.Split(cmd.Example, "\n") {
				if line == "" {
					continue
				}
				if !strings.HasPrefix(line, "  ") {
					t.Errorf("Example line %d should be indented by 2 spaces: %q", i+1, line)
				}
				if strings.TrimRight(line, " \t") != line {
					t.Errorf("Example line %d has trailing whitespace: %q", i+1, line)
				}
			}

			checkFlag := func(f *pflag.Flag) {
				if f.Hidden {
					return
				}
				if strings.TrimSpace(f.Usage) == "" {
					t.Errorf("flag --%s has empty usage description", f.Name)
				}
				if forbiddenSecretFlags[f.Name] && f.Value.Type() != "bool" {
					t.Errorf("flag --%s (type %s) must not accept plaintext secrets in CLI flags", f.Name, f.Value.Type())
				}
			}
			cmd.LocalFlags().VisitAll(checkFlag)
			cmd.PersistentFlags().VisitAll(checkFlag)

			args := strings.Fields(path)[1:]
			args = append(args, "--help")
			var out, errOut bytes.Buffer
			if err := Execute(t.Context(), args, Dependencies{
				Out: &out,
				Err: &errOut,
			}); err != nil {
				t.Fatalf("Execute(%v): %v", args, err)
			}
			if errOut.Len() != 0 {
				t.Fatalf("unexpected stderr for --help: %q", errOut.String())
			}

			rendered := out.String()
			for _, want := range []string{"Usage:", "Examples:"} {
				if !strings.Contains(rendered, want) {
					t.Errorf("--help output missing %q:\n%s", want, rendered)
				}
			}
			firstLongLine, _, _ := strings.Cut(cmd.Long, "\n")
			if !strings.Contains(rendered, firstLongLine) {
				t.Errorf("--help output missing Long intro %q:\n%s", firstLongLine, rendered)
			}
		})
	}
}
