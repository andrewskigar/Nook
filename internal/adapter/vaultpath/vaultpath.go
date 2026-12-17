// Package vaultpath finds the Vault file on the host, for any driving adapter.
package vaultpath

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// EnvVar is the environment variable overriding the default OS Vault path when no explicit path is passed.
	EnvVar               = "NOOK_VAULT"
	defaultVaultDirName  = "nook"
	defaultVaultFileName = "vault.nook"
)

// ErrNoDefault reports that the host offers no standard location for the Vault.
var ErrNoDefault = errors.New("cannot determine default Vault path")

// Env supplies the OS and environment hooks used by Resolve; nil or empty fields default to the host OS.
type Env struct {
	GOOS          string
	Getenv        func(string) string
	UserHomeDir   func() (string, error)
	UserConfigDir func() (string, error)
}

// Resolve returns the canonical Vault file path with precedence:
// explicit path > NOOK_VAULT > OS-standard application data directory.
// On Linux, relative XDG_DATA_HOME values are ignored per the XDG Base Directory Specification.
func Resolve(explicit string, env Env) (string, error) {
	if v := strings.TrimSpace(explicit); v != "" {
		return filepath.Clean(v), nil
	}
	goos := env.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	getenv := env.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := strings.TrimSpace(getenv(EnvVar)); v != "" {
		return filepath.Clean(v), nil
	}
	return defaultOSVaultPath(goos, getenv, env.UserHomeDir, env.UserConfigDir)
}

func defaultOSVaultPath(
	goos string,
	getenv func(string) string,
	userHomeDir func() (string, error),
	userConfigDir func() (string, error),
) (string, error) {
	if p := defaultVaultPathFromEnv(goos, getenv); p != "" {
		return p, nil
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}
	if goos == "linux" {
		if home, err := userHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			return filepath.Join(strings.TrimSpace(home), ".local", "share", defaultVaultDirName, defaultVaultFileName), nil
		}
	}
	if goos == "darwin" {
		if home, err := userHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			return filepath.Join(strings.TrimSpace(home), "Library", "Application Support", defaultVaultDirName, defaultVaultFileName), nil
		}
	}

	if userConfigDir == nil {
		userConfigDir = os.UserConfigDir
	}
	cfgDir, err := userConfigDir()
	if err != nil || strings.TrimSpace(cfgDir) == "" {
		return "", ErrNoDefault
	}
	return filepath.Join(strings.TrimSpace(cfgDir), defaultVaultDirName, defaultVaultFileName), nil
}

func defaultVaultPathFromEnv(goos string, getenv func(string) string) string {
	switch goos {
	case "windows":
		if dir := strings.TrimSpace(getenv("LOCALAPPDATA")); dir != "" {
			return filepath.Join(dir, defaultVaultDirName, defaultVaultFileName)
		}
	case "darwin":
		if home := strings.TrimSpace(getenv("HOME")); home != "" {
			return filepath.Join(home, "Library", "Application Support", defaultVaultDirName, defaultVaultFileName)
		}
	case "linux":
		if dir := strings.TrimSpace(getenv("XDG_DATA_HOME")); dir != "" && isAbsPathForOS(goos, dir) {
			return filepath.Join(dir, defaultVaultDirName, defaultVaultFileName)
		}
		if home := strings.TrimSpace(getenv("HOME")); home != "" {
			return filepath.Join(home, ".local", "share", defaultVaultDirName, defaultVaultFileName)
		}
	}
	return ""
}

func isAbsPathForOS(goos, p string) bool {
	if goos == "windows" {
		return filepath.IsAbs(p)
	}
	return strings.HasPrefix(p, "/") || filepath.IsAbs(p)
}
