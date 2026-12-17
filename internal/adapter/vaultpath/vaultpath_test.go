package vaultpath_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/andrewskigar/nook/internal/adapter/vaultpath"
)

func TestResolve_PrecedenceOSDefaultsAndXDGSpec(t *testing.T) {
	mapEnv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	noDir := func() (string, error) { return "", errors.New("unavailable") }

	// 1. Explicit path beats NOOK_VAULT and OS defaults.
	got, err := vaultpath.Resolve("  /custom/dir/../vault.nook  ", vaultpath.Env{
		GOOS:   "linux",
		Getenv: mapEnv(map[string]string{vaultpath.EnvVar: "/env/vault.nook"}),
	})
	if err != nil || got != filepath.Clean("/custom/vault.nook") {
		t.Fatalf("explicit path = %q, %v", got, err)
	}

	// 2. NOOK_VAULT beats OS defaults.
	got, err = vaultpath.Resolve("", vaultpath.Env{
		GOOS:   "linux",
		Getenv: mapEnv(map[string]string{vaultpath.EnvVar: " /env/my.nook "}),
	})
	if err != nil || got != filepath.Clean("/env/my.nook") {
		t.Fatalf("NOOK_VAULT = %q, %v", got, err)
	}

	// 3. Windows LOCALAPPDATA default.
	got, err = vaultpath.Resolve("", vaultpath.Env{
		GOOS:   "windows",
		Getenv: mapEnv(map[string]string{"LOCALAPPDATA": `C:\Users\Alice\AppData\Local`}),
	})
	if err != nil || got != filepath.Join(`C:\Users\Alice\AppData\Local`, "nook", "vault.nook") {
		t.Fatalf("windows default = %q, %v", got, err)
	}

	// 4. macOS HOME default and UserHomeDir fallback.
	got, err = vaultpath.Resolve("", vaultpath.Env{
		GOOS:   "darwin",
		Getenv: mapEnv(map[string]string{"HOME": "/Users/alice"}),
	})
	if err != nil || got != filepath.Join("/Users/alice", "Library", "Application Support", "nook", "vault.nook") {
		t.Fatalf("darwin HOME default = %q, %v", got, err)
	}
	got, err = vaultpath.Resolve("", vaultpath.Env{
		GOOS:        "darwin",
		Getenv:      mapEnv(nil),
		UserHomeDir: func() (string, error) { return "/Users/bob", nil },
	})
	if err != nil || got != filepath.Join("/Users/bob", "Library", "Application Support", "nook", "vault.nook") {
		t.Fatalf("darwin UserHomeDir fallback = %q, %v", got, err)
	}

	// 5. Linux XDG_DATA_HOME absolute path is honored; relative XDG_DATA_HOME is ignored per XDG spec!
	got, err = vaultpath.Resolve("", vaultpath.Env{
		GOOS:   "linux",
		Getenv: mapEnv(map[string]string{"XDG_DATA_HOME": "/srv/xdg", "HOME": "/home/alice"}),
	})
	if err != nil || got != filepath.Join("/srv/xdg", "nook", "vault.nook") {
		t.Fatalf("linux absolute XDG_DATA_HOME = %q, %v", got, err)
	}
	got, err = vaultpath.Resolve("", vaultpath.Env{
		GOOS:   "linux",
		Getenv: mapEnv(map[string]string{"XDG_DATA_HOME": "relative/xdg", "HOME": "/home/alice"}),
	})
	if err != nil || got != filepath.Join("/home/alice", ".local", "share", "nook", "vault.nook") {
		t.Fatalf("linux relative XDG_DATA_HOME should fall back to HOME, got %q, %v", got, err)
	}

	// 6. Linux falls back to injected UserHomeDir when HOME is unset.
	got, err = vaultpath.Resolve("", vaultpath.Env{
		GOOS:          "linux",
		Getenv:        mapEnv(map[string]string{"XDG_DATA_HOME": "./relative"}),
		UserHomeDir:   func() (string, error) { return "/home/injected", nil },
		UserConfigDir: noDir,
	})
	if err != nil || got != filepath.Join("/home/injected", ".local", "share", "nook", "vault.nook") {
		t.Fatalf("linux UserHomeDir fallback = %q, %v", got, err)
	}

	// 7. Fails cleanly when no directory hook succeeds.
	if _, err := vaultpath.Resolve("", vaultpath.Env{
		GOOS:          "linux",
		Getenv:        mapEnv(nil),
		UserHomeDir:   noDir,
		UserConfigDir: noDir,
	}); !errors.Is(err, vaultpath.ErrNoDefault) {
		t.Fatalf("no default vault directory: err = %v, want ErrNoDefault", err)
	}
}
