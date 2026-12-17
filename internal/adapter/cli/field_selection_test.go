package cli_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/adapter/cli"
)

// TestGetAndRun_AgreeOnAPITokenExpiry gives the CLI a clock that lags the application's, so a command judging expiry
// by its own clock would disagree with Secret Reference resolution.
func TestGetAndRun_AgreeOnAPITokenExpiry(t *testing.T) {
	expiry := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	h := newCLIVaultHarness(t, "master-pass")
	h.clock = fixedClock{now: expiry.Add(time.Hour)}

	var out, errOut bytes.Buffer
	execute := func(in string, args ...string) {
		t.Helper()
		out.Reset()
		errOut.Reset()
		deps := h.deps(in, &out, &errOut, nil, nil)
		deps.Clock = fixedClock{now: expiry.Add(-time.Hour)}
		if err := cli.Execute(t.Context(), args, deps); err != nil {
			t.Fatalf("%v: %v (stderr=%q)", args, err, errOut.String())
		}
	}

	execute("master-pass\ntok-1\n", "add", "CI", "--kind", "api-token",
		"--expires-at", expiry.Format(time.RFC3339), "--secret-stdin", "--master-password-stdin")

	execute("master-pass\n", append([]string{
		"run", "-e", helperSentinelEnv + "=1", "-e", "TOKEN=nook://CI", "--master-password-stdin", "--",
	}, helperCmd("exit", "0")...)...)
	if !strings.Contains(errOut.String(), `API Token "CI" expired`) {
		t.Fatalf("nook run should report the token expired, stderr=%q", errOut.String())
	}

	execute("master-pass\n", "get", "CI", "--json", "--master-password-stdin")
	if !strings.Contains(out.String(), `"expired":true`) {
		t.Fatalf("nook get should agree with nook run that the token expired, got %s", out.String())
	}
}

// TestGetAndRun_ReportUnknownFieldAlike pins one wording for an unknown Secret Field, whichever command asked for it.
func TestGetAndRun_ReportUnknownFieldAlike(t *testing.T) {
	h := newCLIVaultHarness(t, "master-pass")
	var out, errOut bytes.Buffer
	if err := cli.Execute(t.Context(), []string{"add", "GitHub", "--secret-stdin", "--master-password-stdin"},
		h.deps("master-pass\npw-1\n", &out, &errOut, nil, nil)); err != nil {
		t.Fatalf("add: %v", err)
	}

	const want = `unknown Entry field "no_such" for kind "login"`
	for name, args := range map[string][]string{
		"get --field": {"get", "GitHub", "--field", "no_such", "--master-password-stdin"},
		"get --clip":  {"get", "GitHub", "--field", "no_such", "--clip", "--master-password-stdin"},
		"run":         append([]string{"run", "-e", "X=nook://GitHub/no_such", "--master-password-stdin", "--"}, helperCmd("exit", "0")...),
	} {
		t.Run(name, func(t *testing.T) {
			err := cli.Execute(t.Context(), args, h.deps("master-pass\n", &out, &errOut, nil, nil))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want it to contain %q", err, want)
			}
		})
	}
}
