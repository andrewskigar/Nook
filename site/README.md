# nook landing page

Static, dependency-free landing page published to <https://andrewskigar.github.io/nook/> by
[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) on every push to `main` that touches `site/`.

Preview locally from the repository root:

```bash
python -m http.server 8000 --directory site
# open http://localhost:8000/
```

## Rules

- **Zero third-party requests.** No analytics, CDNs, or remote fonts. The `Content-Security-Policy`
  meta tag in `index.html` enforces `'self'` only; keep it that way.
- **Relative paths only.** The site is served under the `/nook/` subpath.
- **Download links** point at `releases/latest/download/nook_<os>_<arch>.<ext>`, which relies on the
  unversioned archive names in [`.goreleaser.yaml`](../.goreleaser.yaml). Rename one, update the other.
- **Version badge** (`#release-version` in `index.html`) defaults to `v0.1.0` and is stamped automatically with the
  latest GitHub Release tag at deploy time by `pages.yml` (dispatched automatically by `release.yml` on new releases).
- **Claims must match the code.** Passkey unlock is Windows-only (`internal/adapter/passkey`);
  say so wherever it is mentioned.

## Brand

| Token | Hex | Use |
| :--- | :--- | :--- |
| Graphite | `#0e0f11` | Page background |
| Slate | `#16171a` | Surfaces, terminal |
| Seam | `#2a2d33` | Hairlines, borders |
| Fog | `#8f949c` | Secondary text |
| Bone | `#ececec` | Primary text, logo ink |
| Ember | `#ff8a3d` | The single accent: primary button, prompt, focus ring, logo door |

- `assets/logo.svg` is the site copy of the logo with dark-mode colours **hard-coded**. The canonical
  logo switches colours with `prefers-color-scheme`, which would render near-black ink on this
  always-dark page for visitors in light mode.
- `favicon.svg` uses only the arch-and-door mark.
- Type: Instrument Sans (variable, `wdth` + `wght`) for text, JetBrains Mono for code. Both are
  self-hosted under the SIL Open Font License (see `assets/fonts/`).
