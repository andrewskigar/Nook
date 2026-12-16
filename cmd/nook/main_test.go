package main

import (
	"os"
	"testing"
)

func TestResolveVersionAndRunExitCodes(t *testing.T) {
	origVersion := version
	t.Cleanup(func() { version = origVersion })

	version = "v1.2.3"
	if got := resolveVersion(); got != "v1.2.3" {
		t.Fatalf("resolveVersion() = %q, want v1.2.3", got)
	}

	version = "dev"
	if got := resolveVersion(); got == "" {
		t.Fatal("resolveVersion() returned empty string")
	}

	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })

	os.Args = []string{"nook", "--version"}
	if code := run(); code != 0 {
		t.Fatalf("run(--version) = %d, want 0", code)
	}

	os.Args = []string{"nook", "nonexistent-subcommand"}
	if code := run(); code != 1 {
		t.Fatalf("run(unknown) = %d, want 1", code)
	}
}
