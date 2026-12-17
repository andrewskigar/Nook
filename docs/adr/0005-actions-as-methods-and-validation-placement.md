# Actions are methods with one shape, and each layer validates what only it can know

Every use case is an action: a method on `app.Nook`, or on `app.VaultSession` when it needs an unlocked Vault, that takes a context and at most one input struct and returns one result. Each action has its own file. Commands check that a request is well formed, actions decide whether it is allowed right now, and the domain decides whether it can ever be valid. This keeps business rules out of driving adapters, so a GUI or HTTP adapter can call the same actions, without a constructor, struct, and wiring entry per use case.

## Considered Options

- **One struct per action with an `Execute` method**: rejected. Nook had 17 of these until `eeb6eef`. Each carried its own constructor and dependencies for a single method (archiving an Entry took 57 lines), and every one had to be wired in the composition root. An action still gets its own struct if it needs dependencies that `Nook` or `VaultSession` does not already hold.
- **A generic `Action[In, Out]` interface, command bus, or DI container**: rejected because nothing in Nook handles actions uniformly, so the abstraction would have no caller.
- **Struct-tag validation**: rejected because it splits rules between tags and domain constructors, and tags cannot express rules that depend on Vault state.
- **All validation in commands**: rejected because every other driving adapter would have to repeat it.

## Consequences

- A domain struct that already is the whole request (`entry.Filter`, `secret.PasswordPolicy`) is the input and is not wrapped. Results are output structs or immutable summaries such as Entry Metadata, never a live Entry.
- An input with rules that do not depend on Vault state has a `Validate` method. The action always calls it first. A command may call it early, for example before prompting for a Master Password, but must not restate the rule. Errors that name CLI flags stay in commands.
- Actions reach an unlocked Vault through scopes that own the session lock and speak Entries instead of ciphertexts. Scopes do not nest and never wait on the user, so actions share steps by passing the scope's handle, not by calling each other inside a scope.
- An action that needs something from the user mid-way takes a callback on its input (a confirmation, a passphrase, a new Secret). It checks first, asks outside any scope, then re-checks and commits in a second scope.
