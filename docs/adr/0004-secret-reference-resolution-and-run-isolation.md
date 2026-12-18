# Whole-value Secret References, Active-only resolution, and masked-by-default subprocess execution

`nook run` resolves environment bindings using whole-value `nook://<selector>[/<field>]` Secret References against Active Entries only, closes the Vault Session and wipes the Vault Key before spawning the child process, and masks resolved sensitive Secret Fields as `[REDACTED]` on stdout and stderr by default (`--no-masking` opts into raw TTY passthrough). This keeps reference parsing unambiguous when Entry titles contain spaces or URL punctuation, stops retired Archived credentials from silently entering live scripts, and preserves Nook's safe-by-default posture against accidental log or terminal scrollback leaks.

## Considered Options

- **Inline string interpolation (e.g., `postgres://u:{{nook://Prod DB/password}}@host`)**: rejected because embedding references inside arbitrary strings introduces delimiter, escaping, and title-whitespace ambiguities; whole-value references stay unambiguous and mirror `op run`.
- **Reusing `nook get`'s Active-and-Archived readability rule**: rejected because Archived Entries are retired historical references; allowing `nook run` to inject them risks silently authenticating live commands with stale credentials and creates title collisions with active replacements.
- **Direct TTY stdio passthrough by default (with opt-in `--mask-output`)**: rejected because accidental `env`, verbose HTTP logs, or error traces would leak injected secrets into terminal scrollback and CI logs unless every caller remembered to opt in; `--no-masking` gives interactive TUIs and colored tools an explicit escape hatch.

## Consequences

- Entry titles containing `/` cannot be addressed by title in a `nook://<selector>/<field>` reference and must be referenced by UUIDv7 or unique ID prefix.
- Child processes launched under default masking receive piped stdout/stderr (so `isatty()` is false) and must be invoked with `--no-masking` when interactive TTY behavior or automatic terminal color is required.
- Ctrl+C does not stop the child: the terminal already sends it the interrupt, and an interactive program may handle it and keep running. Nook waits for the child to exit, and stops it only on SIGTERM.
- No Vault Key or HKDF subkey remains in memory while the child process runs, and commands with zero `nook://` references skip unlocking the Vault entirely.
