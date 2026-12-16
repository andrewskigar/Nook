# Releasing nook

Releases are fully automated: pushing a `v*` tag runs
[`.github/workflows/release.yml`](../.github/workflows/release.yml), which tests the code and then
runs [GoReleaser](https://goreleaser.com) with [`.goreleaser.yaml`](../.goreleaser.yaml).

Each release publishes six archives plus checksums to GitHub Releases:

| Asset | Platform |
| :--- | :--- |
| `nook_windows_amd64.zip`, `nook_windows_arm64.zip` | Windows |
| `nook_darwin_arm64.tar.gz`, `nook_darwin_amd64.tar.gz` | macOS (Apple silicon, Intel) |
| `nook_linux_amd64.tar.gz`, `nook_linux_arm64.tar.gz` | Linux |
| `checksums.txt` | SHA-256 of every archive |

Asset names are deliberately **unversioned** so that
`https://github.com/andrewskigar/nook/releases/latest/download/<asset>` always resolves to the
newest build. The landing page's download button and install commands depend on this.

## Cutting a release

1. Make sure `main` is pushed, green in CI, and your working tree is clean:

   ```bash
   git switch main
   git pull
   git push origin main
   git status
   ```

2. Pick the version using [SemVer](https://semver.org). While nook is in preview, stay on `v0.x.y`
   (`v0.2.0` for new features, `v0.1.1` for fixes). Clean `v0.x.y` tags publish as the **Latest**
   GitHub Release (required for `/releases/latest/download/<asset>` links on the website); GoReleaser
   marks `-rc`, `-beta`, and `-alpha` tags as pre-releases automatically.

3. Create an annotated tag and push it:

   ```bash
   git tag -a v0.1.0 -m "nook v0.1.0"
   git push origin v0.1.0
   ```

4. Watch **Actions → Release**. In about two minutes the release appears under **Releases**, with
   a changelog generated from commit messages (`docs:`, `test:`, `ci:` and `chore:` commits are
   left out).

5. Check it:

   ```bash
   nook --version   # prints: nook version 0.1.0
   ```

   and edit the release notes on GitHub if you want to add highlights.

## If something goes wrong

- **The workflow failed before publishing** (tests, build): fix it on `main`, then move the tag:

  ```bash
  git tag -d v0.1.0
  git push origin :refs/tags/v0.1.0
  git tag -a v0.1.0 -m "nook v0.1.0"
  git push origin v0.1.0
  ```

- **A broken release was published**: delete the release and its tag in the GitHub UI, or, better,
  publish a fixed `v0.1.1`. Don't reuse a version people may already have downloaded.

## Dry run locally

```bash
go run github.com/goreleaser/goreleaser/v2@latest release --snapshot --clean
```

This builds every archive into `dist/` (git-ignored) without publishing anything.
