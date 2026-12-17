package app_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
	"github.com/andrewskigar/nook/internal/domain/vault/vaulttest"
)

// vaultWatch counts how many sessions hold an open store and live Entry subkeys.
type vaultWatch struct {
	opened     int
	openStores int
	liveKeys   int
}

type watchedStore struct {
	app.VaultStore
	watch *vaultWatch
}

func (s watchedStore) OpenSession(ctx context.Context, path string) (app.SessionStore, error) {
	sess, err := s.VaultStore.OpenSession(ctx, path)
	if err != nil {
		return nil, err
	}
	s.watch.opened++
	s.watch.openStores++
	return watchedSessionStore{SessionStore: sess, watch: s.watch}, nil
}

type watchedSessionStore struct {
	app.SessionStore
	watch *vaultWatch
}

func (s watchedSessionStore) Close() error {
	s.watch.openStores--
	return s.SessionStore.Close()
}

type watchedCrypto struct {
	app.VaultCrypto
	watch *vaultWatch
}

func (c watchedCrypto) OpenEntryCipher(header vault.Header, vaultKey *secret.Bytes) (app.EntryCipher, error) {
	cipher, err := c.VaultCrypto.OpenEntryCipher(header, vaultKey)
	if err != nil {
		return nil, err
	}
	c.watch.liveKeys++
	return watchedCipher{EntryCipher: cipher, watch: c.watch}, nil
}

type watchedCipher struct {
	app.EntryCipher
	watch *vaultWatch
}

func (c watchedCipher) Zero() {
	c.watch.liveKeys--
	c.EntryCipher.Zero()
}

// recordingLauncher stands in for the operating system and records what is true at the moment of launch.
type recordingLauncher struct {
	watch  *vaultWatch
	events *[]string
	exit   app.ChildProcessExit
	err    error

	launched      int
	child         app.ChildProcess
	mask          []string
	vaultAtLaunch vaultWatch
}

func (l *recordingLauncher) Launch(_ context.Context, p app.ChildProcess) (app.ChildProcessExit, error) {
	l.launched++
	l.child = p
	for _, value := range p.Mask {
		l.mask = append(l.mask, string(value))
	}
	l.vaultAtLaunch = *l.watch
	*l.events = append(*l.events, "launch")
	return l.exit, l.err
}

type runHarness struct {
	nook     *app.Nook
	launcher *recordingLauncher
	watch    *vaultWatch
	events   []string
	unlocks  int
	password vault.MasterPassword
	path     string
}

func newRunHarness(t *testing.T) *runHarness {
	t.Helper()
	ctx := t.Context()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	h := newEntryTestHarness(t, now)
	sess := h.unlock(t)
	for _, in := range []app.AddEntryInput{
		{Title: "Prod DB", Username: "admin", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("db-pass")}}},
		{Title: "Old Token", Secret: &app.AddAPITokenInput{Token: secret.NewString("tok-old"), ExpiresAt: new(now.Add(-time.Hour))}},
		{Title: "Retired", Secret: &app.AddLoginInput{Password: app.ExplicitPassword{Value: secret.NewString("retired-pass")}}},
	} {
		if _, err := sess.AddEntry(ctx, in); err != nil {
			t.Fatalf("AddEntry %q: %v", in.Title, err)
		}
	}
	if _, err := sess.ArchiveEntry(ctx, app.TransitionEntryInput{Selector: "Retired"}); err != nil {
		t.Fatalf("ArchiveEntry: %v", err)
	}

	r := &runHarness{watch: &vaultWatch{}, path: h.vaultPath, password: vaulttest.MasterPassword("master-secret-123")}
	r.launcher = &recordingLauncher{watch: r.watch, events: &r.events}
	r.nook = app.New(app.Config{
		Store:     watchedStore{VaultStore: h.store, watch: r.watch},
		Crypto:    watchedCrypto{VaultCrypto: h.env, watch: r.watch},
		Processes: r.launcher,
		Clock:     h.clock,
	})
	return r
}

func (r *runHarness) input(env ...app.EnvVar) app.RunCommandInput {
	return app.RunCommandInput{
		Command: "deploy",
		Args:    []string{"--fast"},
		Env:     env,
		Unlock: func(context.Context) (app.UnlockVaultInput, error) {
			r.unlocks++
			return app.UnlockVaultInput{Path: r.path, Credential: app.MasterPasswordCredential{Password: r.password}}, nil
		},
		OnExpiredToken: func(tok app.ExpiredToken) { r.events = append(r.events, "expired "+tok.Title) },
	}
}

func TestRunCommand_ClosesVaultSessionAndWipesKeysBeforeLaunch(t *testing.T) {
	r := newRunHarness(t)
	if _, err := r.nook.RunCommand(t.Context(), r.input(app.EnvVar{Name: "DB_PASS", Value: "nook://Prod DB"})); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if r.launcher.launched != 1 || r.launcher.vaultAtLaunch.opened != 1 {
		t.Fatalf("launched %d times after opening %d sessions, want 1 and 1", r.launcher.launched, r.launcher.vaultAtLaunch.opened)
	}
	if at := r.launcher.vaultAtLaunch; at.openStores != 0 || at.liveKeys != 0 {
		t.Fatalf("at launch: %d open stores and %d live key sets, want none (ADR-0004)", at.openStores, at.liveKeys)
	}
	if !r.password.IsZeroed() {
		t.Fatal("the Unlock Credential must be wiped")
	}
}

func TestRunCommand_InjectsValuesAndMasksOnlySensitiveOnes(t *testing.T) {
	env := []app.EnvVar{
		{Name: "MODE", Value: "staging"},
		{Name: "DB_PASS", Value: "nook://Prod DB"},
		{Name: "DB_USER", Value: "nook://Prod DB/username"},
		{Name: "DB_NOTES", Value: "nook://Prod DB/notes"},
	}
	wantEnv := []string{"MODE=staging", "DB_PASS=db-pass", "DB_USER=admin", "DB_NOTES="}

	for name, tc := range map[string]struct {
		env            []app.EnvVar
		wantEnv        []string
		disableMasking bool
		wantMask       []string
	}{
		"default":              {env, wantEnv, false, []string{"db-pass"}},
		"masking disabled":     {env, wantEnv, true, nil},
		"only non-sensitive":   {env[2:3], []string{"DB_USER=admin"}, false, nil},
		"no Secret References": {env[:1], []string{"MODE=staging"}, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRunHarness(t)
			in := r.input(tc.env...)
			in.DisableMasking = tc.disableMasking
			if _, err := r.nook.RunCommand(t.Context(), in); err != nil {
				t.Fatalf("RunCommand: %v", err)
			}
			got := r.launcher.child
			if got.Command != "deploy" || !slices.Equal(got.Args, []string{"--fast"}) || !slices.Equal(got.Env, tc.wantEnv) {
				t.Fatalf("launched %q %q with env %q, want env %q", got.Command, got.Args, got.Env, tc.wantEnv)
			}
			if !slices.Equal(r.launcher.mask, tc.wantMask) {
				t.Fatalf("mask = %q, want %q", r.launcher.mask, tc.wantMask)
			}
		})
	}
	if env[1].Value != "nook://Prod DB" {
		t.Fatal("RunCommand must not write Secrets into the caller's environment")
	}
}

func TestRunCommand_UnlocksOnceAndOnlyWhenNeeded(t *testing.T) {
	r := newRunHarness(t)
	in := r.input(
		app.EnvVar{Name: "A", Value: "nook://Prod DB"},
		app.EnvVar{Name: "B", Value: "nook://Prod DB/username"},
		app.EnvVar{Name: "C", Value: "nook://Old Token"},
	)
	if _, err := r.nook.RunCommand(t.Context(), in); err != nil || r.unlocks != 1 {
		t.Fatalf("three references: asked to unlock %d times (err=%v), want once", r.unlocks, err)
	}

	r = newRunHarness(t)
	in = r.input(app.EnvVar{Name: "MODE", Value: "staging"})
	if _, err := r.nook.RunCommand(t.Context(), in); err != nil || r.unlocks != 0 || r.watch.opened != 0 {
		t.Fatalf("no references: asked %d times and opened %d sessions (err=%v), want none", r.unlocks, r.watch.opened, err)
	}
	in.Unlock = nil
	if _, err := r.nook.RunCommand(t.Context(), in); err != nil {
		t.Fatalf("no references and no way to unlock: %v", err)
	}
}

func TestRunCommand_ReportsEachExpiredTokenOnceBeforeLaunch(t *testing.T) {
	r := newRunHarness(t)
	if _, err := r.nook.RunCommand(t.Context(), r.input(
		app.EnvVar{Name: "TOKEN", Value: "nook://Old Token"},
		app.EnvVar{Name: "EXPIRY", Value: "nook://Old Token/expires_at"},
	)); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if want := []string{"expired Old Token", "launch"}; !slices.Equal(r.events, want) {
		t.Fatalf("events = %q, want %q", r.events, want)
	}
	if !slices.Contains(r.launcher.child.Env, "TOKEN=tok-old") {
		t.Fatal("an expired token is still injected")
	}
}

func TestRunCommand_LaunchesNothingWhenResolutionFails(t *testing.T) {
	cancelled := errors.New("prompt cancelled")
	for name, tc := range map[string]struct {
		ref     string
		change  func(r *runHarness, in *app.RunCommandInput)
		want    error
		text    string
		unlocks int
	}{
		"malformed reference": {ref: "nook://", text: "env X: "},
		"unknown field":       {ref: "nook://Prod DB/nope", text: "unknown Entry field", unlocks: 1},
		"missing Entry":       {ref: "nook://Nope", want: entry.ErrEntryNotFound, unlocks: 1},
		"Archived Entry":      {ref: "nook://Retired", want: entry.ErrInactiveSecretReference, unlocks: 1},
		"wrong password": {ref: "nook://Prod DB", want: app.ErrInvalidUnlockCredential, unlocks: 1, change: func(r *runHarness, _ *app.RunCommandInput) {
			r.password = vaulttest.MasterPassword("wrong")
		}},
		"cancelled prompt": {ref: "nook://Prod DB", want: cancelled, change: func(_ *runHarness, in *app.RunCommandInput) {
			in.Unlock = func(context.Context) (app.UnlockVaultInput, error) { return app.UnlockVaultInput{}, cancelled }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRunHarness(t)
			in := r.input(app.EnvVar{Name: "OK", Value: "nook://Prod DB"}, app.EnvVar{Name: "X", Value: tc.ref})
			if tc.change != nil {
				tc.change(r, &in)
			}
			_, err := r.nook.RunCommand(t.Context(), in)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err = %v, want %v containing %q", err, tc.want, tc.text)
			}
			if r.launcher.launched != 0 {
				t.Fatal("nothing may be launched")
			}
			if r.unlocks != tc.unlocks {
				t.Fatalf("asked to unlock %d times, want %d", r.unlocks, tc.unlocks)
			}
			if r.watch.openStores != 0 || r.watch.liveKeys != 0 {
				t.Fatalf("left %d open stores and %d live key sets", r.watch.openStores, r.watch.liveKeys)
			}
		})
	}
}

func TestRunCommand_ReportsHowTheChildEnded(t *testing.T) {
	r := newRunHarness(t)
	flushErr := errors.New("stdout is gone")
	r.launcher.exit = app.ChildProcessExit{Code: 42, FlushErr: flushErr}
	out, err := r.nook.RunCommand(t.Context(), r.input())
	if err != nil || out.ExitCode != 42 || !errors.Is(out.FlushErr, flushErr) {
		t.Fatalf("got %+v, err=%v, want the child's exit code and flush failure as a result", out, err)
	}

	r = newRunHarness(t)
	r.launcher.err = errors.New("no such command")
	if _, err := r.nook.RunCommand(t.Context(), r.input(app.EnvVar{Name: "P", Value: "nook://Prod DB"})); !errors.Is(err, r.launcher.err) {
		t.Fatalf("err = %v, want the launch failure", err)
	}
	if masked := r.launcher.child.Mask; len(masked) != 1 || !bytes.Equal(masked[0], make([]byte, len("db-pass"))) {
		t.Fatal("mask values must be wiped when launching fails")
	}
}

func TestRunCommand_RejectsIncompleteRequestsBeforeUnlocking(t *testing.T) {
	r := newRunHarness(t)
	ref := app.EnvVar{Name: "P", Value: "nook://Prod DB"}

	noCommand := r.input(ref)
	noCommand.Command = " "
	if _, err := r.nook.RunCommand(t.Context(), noCommand); err == nil {
		t.Fatal("expected an error without a command")
	}
	if _, err := app.New(app.Config{}).RunCommand(t.Context(), r.input(ref)); err == nil {
		t.Fatal("expected an error without a process launcher")
	}
	if r.unlocks != 0 {
		t.Fatal("must not ask to unlock for a request that cannot run")
	}

	noUnlock := r.input(ref)
	noUnlock.Unlock = nil
	if _, err := r.nook.RunCommand(t.Context(), noUnlock); !errors.Is(err, app.ErrMissingUnlockCredential) {
		t.Fatalf("reference without a way to unlock: err = %v, want ErrMissingUnlockCredential", err)
	}
	var nilNook *app.Nook
	if _, err := nilNook.RunCommand(t.Context(), r.input()); err == nil {
		t.Fatal("expected an error on a nil Nook")
	}
}
