---
name: code-quality
description: Nook's Go code quality rules - when to share code and when to copy it, which layer a rule belongs in, how to keep packages cohesive and loosely coupled, how Secret buffers are owned and wiped, and how to name, comment, and test. Use whenever writing, changing, refactoring, or reviewing Go code in this repo, including small fixes and new commands, flags, actions, adapters, or Secret kinds.
---

# Code quality in Nook

These are the judgement calls that the linter cannot make. `.golangci.yml` already enforces formatting, modern syntax, exhaustive switches, and the import rule between layers.

Where this file and an ADR in `docs/adr/` disagree, the ADR wins. If a change needs to go against an ADR, tell the user which one and why before writing the code.

## Read first

- `CONTEXT.md` for the words to use. Identifiers, help text, errors, and comments use its terms, not the ones it lists under _Avoid_: a soft-deleted Entry is Trashed, not "deleted", and a Login keeps Rotation History, not "password history". A new concept gets an entry there in the same change.
- "Extending Nook" in `README.md` when adding an action, an adapter, or a Secret kind.
- ADR-0005 when adding or moving a check, and ADR-0006 when touching how Entries are stored.

## Rules have one home, shapes wait for three

Ask what is repeated before you remove a repetition.

**A rule** is a fact about Nook that must change everywhere at once: a size limit, what makes a Title valid, when an Entry may be read. Give it one home the first time it appears, and call it from there. A second copy of a rule is a bug, because the two will disagree one day and this is a password manager. `entry.ValidateDetails` is the pattern: `nook add` calls it to fail before unlocking, and the constructor calls it again to enforce it.

**A shape** is code that only looks alike. Leave two copies alone and extract at the third, once it is clear that they change for the same reason. Sharing too early ties unrelated code together, and the shared helper then grows a parameter for each caller. `vaultfile` and `keyslot` each keep their own AEAD helpers for this reason (ADR-0006).

If a shared helper already needs flags to serve its callers, inline it back into them, delete the branches each one does not use, and look again.

In a review, this section overrides any general advice to extract duplicated code.

## Put a rule where it can be known

ADR-0005 splits validation three ways. The question to ask is who could know the answer:

| Question | Home |
| --- | --- |
| Is the request well formed? Do these flags go together? | the command, in `internal/cli` |
| Is it allowed right now, given this Vault? | the action, in `internal/app` |
| Can it ever be valid? | the domain type |

A useful test: if someone wrote an HTTP adapter tomorrow, would it have to repeat this check? Then the check is too far out. Errors that name a `--flag` belong in `internal/cli`.

Prefer a type that cannot hold a bad value over a check that callers must remember. `vault.MasterPassword` can only be made by a constructor that checks it, which replaced ten separate calls to the same check. Use an unexported field and a constructor when there is something to protect, and plain exported fields when there is not.

Ask a domain value to judge itself. Write `meta.EnsureSecretReadable()` rather than testing `meta.Status` in the caller, so that the rule and its error stay together. Reading plain data through fields, such as `e.Metadata.ID`, is fine and needs no wrapper method.

## High cohesion, low coupling

Nook combines Domain-Driven Design, Hexagonal Architecture (Ports & Adapters), and a deep application module. Each one keeps related code together and unrelated code apart:

- **Deep module.** `app.Nook` and `*app.VaultSession` offer few methods and hide a lot: locking, transactions, sealing, wiping. A driving adapter makes one call per use case. If a command has to call several actions in the right order to stay correct, that sequence belongs inside one action.
- **Ports & Adapters.** A port speaks the domain's language and hides the adapter's mechanics: `UnlockedVault` deals in Entries, never ciphertext or SQL. If a change inside one adapter forces edits in `internal/app`, the port is leaking.
- **Adapters do not know each other.** An adapter may import `internal/app`, the domain, and small support packages such as `ownerfs` and `vaultpath`, but not another adapter that `cmd/nook` plugs in. `depguard` enforces this, so add each new adapter to its `adapters` rule.
- **Aggregate.** Change an Entry through its own methods. `Entry.Update` validates Entry Metadata and the Secret together, so neither can be saved half changed.
- **One purpose per package.** A package is named for what it provides (`keyslot`, `vaultfile`). Put a helper beside the code that uses it, not in a `utils` or `common` package. Code that changes together lives together: an action's file holds its input, its result, and any port only it needs.
- **Pass what is needed.** A whole domain value or an action's input struct is fine. A struct passed for one unrelated field is not, and neither is reaching through a dependency to use something inside it.

## Keep abstractions earned

- **Ports** are interfaces that belong to the code that calls them and are declared beside it (`ProcessLauncher` sits in `run_command.go`, `Clipboard` in `internal/cli`). Add an interface when that code must reach something outside the hexagon, or when two real implementations exist. Until then, use the concrete type.
- **A bool that picks between two operations** should be two functions. `ArchiveEntry`, `TrashEntry`, and `RestoreEntry` are separate actions, and the steps they share take the differing step as a function value. A bool that describes the data or the output (`sensitive`, `reveal`) is fine. Pass several options as named struct fields so that call sites read clearly.
- **Dependencies** are wired by explicit struct composition: they arrive through a constructor, `app.Config`, or `cli.Dependencies`, and only `cmd/nook` chooses the concrete adapters. In `internal/app` and `internal/domain`, the time comes from the `Clock` or a `now` parameter and randomness from the `Entropy` reader, because tests depend on controlling both. Package-level variables hold only sentinel errors and fixed data.
- **Functions** split where the level of detail changes, not at a line count. `UpdateEntry` is long but reads as a list of steps. Cutting it into pieces with one caller each would only make the reader jump around.

Build what was asked for. An option, a port, or a hook with no caller is removed, not kept for later.

## Every Secret buffer has one owner

Plaintext that outlives its use is a security bug that no test will notice, so work out who owns each buffer as you write the code.

- Hold Secrets in `*secret.Bytes`. A Go string cannot be wiped, so convert with `UnsafeString` only at the point of output.
- A function that takes ownership says so in its doc comment and wipes the buffer on every error path. `entry.New` is the pattern.
- The owner defers the wipe on the line after it gets the buffer, before anything else can fail:

  ```go
  e, err := w.OpenEntry(ctx, meta)
  if err != nil {
      return entry.Metadata{}, err
  }
  defer e.Zero()
  ```

- `CloneBytes` makes a new buffer with a new owner. Wipe the copy too.
- Errors, logs, and test failure messages name the Entry or the field, never its value.
- Ask the user for input outside any Vault scope, then check again inside the write scope, since the Entry may have changed while they were typing.

## Errors

Add a sentinel `Err...` when a caller branches on the condition, and an error type when the caller needs data from it (`AmbiguousSelectorError`). Otherwise a plain message is enough. Wrap with `%w` and say what was being attempted. Reuse the existing sentinel for an existing condition, so that "not found" is always `entry.ErrEntryNotFound`.

## Comments

A doc comment states the contract that the signature cannot show: who owns a buffer, what happens on failure, whether it is safe for concurrent use. An inline comment gives the reason for something surprising:

```go
// The Entry may have been Archived or Trashed while the user was typing: check before decrypting its Secret.
```

If a comment would only say what the next line does, improve the name instead. Update the comments, help text, and README lines that your change makes untrue.

## Tests

- Test through the public API from an external `_test` package. Use an internal test only for something that cannot be reached that way.
- Action tests run against a real Vault file in `t.TempDir()`, through the harness in `internal/app/entry_actions_test.go`. Replace only what a test cannot run or must control: the clock, Passkeys, the clipboard, child processes.
- Write fakes by hand. To break one call, embed the real interface and override that method, as `panickingStore` does.
- Assert which error came back with `errors.Is` or `errors.AsType`. Match text only when the message itself is the behaviour, such as proving that it does not leak a value.
- A fixture or golden file that changes without a deliberate format change means the code is wrong. Existing Vaults depend on the `entrycodec` fixtures. Do not regenerate them to make a test pass.

## The Go here is newer than it may look

`go.mod` sets the version. Generic methods (`s.read[T]`), `new("value")`, `errors.AsType`, and `encoding/json/v2` are all in use and correct. Do not "fix" them.

## Before you finish

1. Run every command under "Development, Testing & Linting" in `README.md`. The race detector needs a C toolchain. If there is none, say that it was not run.
2. If you touched a file with an OS suffix or build tag, or something such a file calls, also run `go vet` and `golangci-lint run` with `GOOS` set to `linux`, `windows`, and `darwin`. A local run checks only your own OS.
3. Read the diff once against each heading above, and fix what you find.

The work is done when the commands pass and no heading has an open finding. Report anything you skipped.
