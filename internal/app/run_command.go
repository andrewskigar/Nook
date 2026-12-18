package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/andrewskigar/nook/internal/domain/entry"
	"github.com/andrewskigar/nook/internal/domain/id"
)

// ErrInterrupted is the cancellation cause of a context that ended because the user pressed Ctrl+C. The terminal sends
// that interrupt to every process attached to it, so a child process has already received its own.
var ErrInterrupted = errors.New("interrupted by the user")

// EnvVar is one environment variable of a child process.
type EnvVar struct {
	Name  string
	Value string
}

// ExpiredToken names an API Token that was injected although it has expired.
type ExpiredToken struct {
	Title     string
	ExpiresAt time.Time
}

// RunCommandInput describes a child process whose environment may hold whole-value Secret References (ADR-0004).
type RunCommandInput struct {
	Command string
	Args    []string
	// Env is the child's complete environment. Values that are Secret References are replaced by what they refer to.
	Env    []EnvVar
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// DisableMasking passes the child's output through as it is, including injected Secrets.
	DisableMasking bool
	// Unlock supplies the Vault path and Unlock Credential. RunCommand calls it once, and only if Env holds a
	// Secret Reference, so it may prompt the user. RunCommand owns and wipes the credential.
	Unlock func(ctx context.Context) (UnlockVaultInput, error)
	// OnExpiredToken, when set, is called before the child starts, once per expired API Token.
	OnExpiredToken func(ExpiredToken)
}

// Validate reports whether the request names a command, before any Vault access.
func (in RunCommandInput) Validate() error {
	if strings.TrimSpace(in.Command) == "" {
		return errors.New("command is required")
	}
	return nil
}

// RunCommandOutput reports how the child ended. FlushErr is set when a child that exited non-zero also left masked
// output that could not be written.
type RunCommandOutput struct {
	ExitCode int
	FlushErr error
}

// RunCommand resolves the Secret References in the environment and runs the command with them. The Vault Session is
// closed and its key material wiped before the child starts, and resolved sensitive Secret Fields are masked in the
// child's output unless masking is disabled (ADR-0004). A non-zero exit code is a result, not an error.
func (n *Nook) RunCommand(ctx context.Context, in RunCommandInput) (RunCommandOutput, error) {
	if err := n.checkConfigured(ctx); err != nil {
		return RunCommandOutput{}, err
	}
	if err := in.Validate(); err != nil {
		return RunCommandOutput{}, err
	}
	if n.launcher == nil {
		return RunCommandOutput{}, errors.New("process launcher is not configured")
	}

	bindings, positions, err := findSecretReferences(in.Env)
	if err != nil {
		return RunCommandOutput{}, err
	}
	resolved, err := n.resolveInOwnSession(ctx, bindings, in.Unlock)
	if err != nil {
		return RunCommandOutput{}, err
	}
	reportExpiredTokens(resolved.Bindings, in.OnExpiredToken)

	env := slices.Clone(in.Env)
	var mask [][]byte
	defer func() {
		for _, value := range mask {
			clear(value)
		}
	}()
	for i, b := range resolved.Bindings {
		env[positions[i]].Value = b.Value.UnsafeString()
		if b.Sensitive && b.Value.Len() > 0 && !in.DisableMasking {
			mask = append(mask, b.Value.CloneBytes())
		}
	}
	resolved.Zero() // the child may run for hours, so do not keep the values until it exits

	exit, err := n.launcher.Launch(ctx, ChildProcess{
		Command: in.Command,
		Args:    in.Args,
		Env:     formatEnv(env),
		Stdin:   in.Stdin,
		Stdout:  in.Stdout,
		Stderr:  in.Stderr,
		Mask:    mask,
	})
	if err != nil {
		return RunCommandOutput{}, err
	}
	return RunCommandOutput{ExitCode: exit.Code, FlushErr: exit.FlushErr}, nil
}

// findSecretReferences parses every Secret Reference in env and returns each one's position in env alongside it.
func findSecretReferences(env []EnvVar) (bindings []SecretReferenceBinding, positions []int, err error) {
	for i, v := range env {
		if !entry.IsSecretReference(v.Value) {
			continue
		}
		ref, err := entry.ParseSecretReference(v.Value)
		if err != nil {
			return nil, nil, fmt.Errorf("env %s: %w", v.Name, err)
		}
		bindings = append(bindings, SecretReferenceBinding{Name: v.Name, Reference: ref})
		positions = append(positions, i)
	}
	return bindings, positions, nil
}

// resolveInOwnSession resolves bindings in a Vault Session that is closed by the time it returns.
// Without bindings it neither asks for a credential nor opens the Vault.
func (n *Nook) resolveInOwnSession(
	ctx context.Context,
	bindings []SecretReferenceBinding,
	unlock func(ctx context.Context) (UnlockVaultInput, error),
) (ResolveSecretReferencesOutput, error) {
	if len(bindings) == 0 {
		return ResolveSecretReferencesOutput{}, nil
	}
	if unlock == nil {
		return ResolveSecretReferencesOutput{}, ErrMissingUnlockCredential
	}
	unlockIn, err := unlock(ctx)
	if err != nil {
		zeroCredential(unlockIn.Credential)
		return ResolveSecretReferencesOutput{}, err
	}
	sess, err := n.UnlockVault(ctx, unlockIn)
	if err != nil {
		return ResolveSecretReferencesOutput{}, err
	}
	// Close wipes the key material before it closes the store, so a store failure does not weaken ADR-0004.
	defer func() { _ = sess.Close() }()
	return sess.ResolveSecretReferences(ctx, ResolveSecretReferencesInput{Bindings: bindings})
}

func reportExpiredTokens(bindings []ResolvedSecretBinding, report func(ExpiredToken)) {
	if report == nil {
		return
	}
	reported := make(map[id.UUID]bool)
	for _, b := range bindings {
		if !b.Expired || b.ExpiresAt == nil || reported[b.EntryID] {
			continue
		}
		reported[b.EntryID] = true
		report(ExpiredToken{Title: b.EntryTitle, ExpiresAt: *b.ExpiresAt})
	}
}

func formatEnv(env []EnvVar) []string {
	out := make([]string, 0, len(env))
	for _, v := range env {
		out = append(out, v.Name+"="+v.Value)
	}
	return out
}

// ChildProcess describes one child process to run. Mask lists sensitive values to replace in Stdout and Stderr;
// when it is empty the child gets the streams as they are.
type ChildProcess struct {
	Command string
	Args    []string
	Env     []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Mask    [][]byte
}

// ChildProcessExit reports how a child process ended. FlushErr is set when a child that exited non-zero also left
// masked output that could not be written.
type ChildProcessExit struct {
	Code     int
	FlushErr error
}

// ProcessLauncher is the narrow consumer-defined port that runs child processes.
// Launch waits for the child and reports a non-zero exit code as a result, not an error. Cancelling ctx stops the child,
// unless the cause is ErrInterrupted: then the child decides what its own interrupt means, and Launch keeps waiting.
// It owns and wipes Mask before the child starts.
type ProcessLauncher interface {
	Launch(ctx context.Context, p ChildProcess) (ChildProcessExit, error)
}
