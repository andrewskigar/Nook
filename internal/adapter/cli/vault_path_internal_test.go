package cli

import (
	"path/filepath"
	"testing"
)

func TestDefaultVaultPathFromEnv_CrossPlatform(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		goos string
		env  map[string]string
		want string
	}{
		{
			name: "windows uses LOCALAPPDATA",
			goos: "windows",
			env:  map[string]string{"LOCALAPPDATA": "/app-data"},
			want: filepath.Join("/app-data", "nook", "vault.nook"),
		},
		{
			name: "darwin uses HOME Library Application Support",
			goos: "darwin",
			env:  map[string]string{"HOME": "/Users/alice"},
			want: filepath.Join("/Users/alice", "Library", "Application Support", "nook", "vault.nook"),
		},
		{
			name: "linux prefers XDG_DATA_HOME",
			goos: "linux",
			env:  map[string]string{"XDG_DATA_HOME": "/xdg-data", "HOME": "/home/alice"},
			want: filepath.Join("/xdg-data", "nook", "vault.nook"),
		},
		{
			name: "linux falls back to HOME .local/share",
			goos: "linux",
			env:  map[string]string{"HOME": "/home/alice"},
			want: filepath.Join("/home/alice", ".local", "share", "nook", "vault.nook"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := defaultVaultPathFromEnv(tc.goos, func(k string) string {
				return tc.env[k]
			})
			if got != tc.want {
				t.Fatalf("defaultVaultPathFromEnv(%q) = %q, want %q", tc.goos, got, tc.want)
			}
		})
	}
}
