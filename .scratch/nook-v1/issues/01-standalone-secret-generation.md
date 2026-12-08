# 01: Standalone Secret Generation and Go Module Scaffold

**What to build:** Enable users to run `nook generate` from the command line—without needing an initialized or unlocked Vault—to generate either a cryptographically random character password or a multi-word Passphrase governed by a validated Password Policy, with options to customize generation parameters, print raw or JSON output for scripting, or copy the generated secret directly to the OS clipboard while zeroing sensitive byte buffers before exit.

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] Go 1.27 module (`nook`) builds and runs cleanly with zero `cgo` dependencies, wiring the `GeneratePassword` Usecase Action through an explicit Composition Root into the CLI driving adapter.
- [x] Character password generation defaults to 24 characters across uppercase, lowercase, digits, and symbols using unbiased CSPRNG rejection sampling, and supports toggling each character class as well as excluding visually ambiguous characters.
- [x] Passphrase generation produces multi-word secrets from an embedded wordlist with configurable word count and word separator.
- [x] Invalid Password Policy inputs (such as length below minimum bounds, zero enabled character classes, or word count below minimum bounds) fail cleanly with descriptive domain validation errors.
- [x] `nook generate` supports copying the generated secret to the OS clipboard (`-c` / `--clip`), raw newline-clean output for piping, and structured `--json` output, without requiring any Vault file to exist.
- [x] Sensitive secret buffers are wrapped in a zeroing byte container that clears underlying memory on cleanup, verified by domain unit tests alongside `GeneratePassword` Action and CLI stream tests.
