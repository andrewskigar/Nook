package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	vaultEnvVar          = "NOOK_VAULT"
	defaultVaultDirName  = "nook"
	defaultVaultFileName = "vault.nook"
)

func resolveVaultPath(flagValue string, getenv func(string) string) (string, error) {
	if v := strings.TrimSpace(flagValue); v != "" {
		return filepath.Clean(v), nil
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := strings.TrimSpace(getenv(vaultEnvVar)); v != "" {
		return filepath.Clean(v), nil
	}
	return defaultOSVaultPath(getenv)
}

func defaultOSVaultPath(getenv func(string) string) (string, error) {
	if p := defaultVaultPathFromEnv(runtime.GOOS, getenv); p != "" {
		return p, nil
	}
	if runtime.GOOS == "linux" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".local", "share", defaultVaultDirName, defaultVaultFileName), nil
		}
	}

	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return "", errors.New("cannot determine default Vault path; specify --vault or NOOK_VAULT")
	}
	return filepath.Join(cfgDir, defaultVaultDirName, defaultVaultFileName), nil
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
		if dir := strings.TrimSpace(getenv("XDG_DATA_HOME")); dir != "" {
			return filepath.Join(dir, defaultVaultDirName, defaultVaultFileName)
		}
		if home := strings.TrimSpace(getenv("HOME")); home != "" {
			return filepath.Join(home, ".local", "share", defaultVaultDirName, defaultVaultFileName)
		}
	}
	return ""
}
