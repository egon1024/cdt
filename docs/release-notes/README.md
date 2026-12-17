# CDT utility release notes

Per-utility, operator-facing changelogs. Each file lists versions newest-first
with **New**, **Changed**, **Removed**, and **Fixed** subsections as needed.

### File format

- Top-level **`## <version>`** headings (newest first). Versions MAY include
  Semver prerelease identifiers (for example **`## 1.0.0-alpha.1`** or
  **`## 1.0.0-beta.2`**). Use **`## Unreleased`** for work not yet tagged.
- Under each version, optional **`### New`**, **`### Changed`**, **`### Removed`**,
  and **`### Fixed`** sections with bullet lists.
- Describe **operator-visible** behavior (commands, flags, outcomes), not
  internal refactors or crate layout.

### When to update

Add or extend bullets under **`## Unreleased`** in every affected utility file
in the same change that ships user-facing behavior. If a PR touches multiple
utilities, update each corresponding `docs/release-notes/<utility>.md`.

In-flight work stays under **`## Unreleased`**. Do not add a **`## x.y.z`** heading
for the next release by hand — release prep promotes **Unreleased** to the new
component version (see below).

| Utility | Release notes |
|---------|---------------|
| `cdt` (bundle) | [cdt.md](cdt.md) |
| `delve` | [delve.md](delve.md) |

Utilities listed here match [cdt-manifest.toml](../../cdt-manifest.toml)
components. See [docs/cdt.md](../cdt.md) for the documentation hub.

## Maintainer workflow

When cutting a release, automation runs:

```bash
python3 .github/scripts/cdt-versions.py component-versions-json
python3 .github/scripts/cdt-versions.py release-notes \
  --version "$(python3 -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("cdt-manifest.toml").read_text())["bundle"]["version"])')" \
  --component-versions "$(python3 .github/scripts/cdt-versions.py component-versions-json)"
```

While features are in flight, add bullets under **`## Unreleased`** in each
affected utility file.

**Semver on merge:** version preview and release automation share one resolver
(`.github/scripts/cdt-versions.py`). The merged PR description can set bundle and
utility versions with one directive per line:

| Form | Effect |
|------|--------|
| `#cdt:major` / `#cdt:minor` / `#cdt:patch` | Bundle bump level (at most one bundle directive per PR) |
| `#major` / `#minor` / `#patch` | Shorthand for the bundle |
| `#<utility>:major` / `:minor` / `:patch` | Explicit core bump for that utility |
| `#<utility>:alpha` / `:beta` / `:stable` | Prerelease channel transitions |
| `#<utility>:<bump>` and `#<utility>:<channel>` on separate lines | Compose: bump the stable core, then start that channel at `.1` (for example `#delve:major` + `#delve:alpha` → `2.0.0-alpha.1` from `1.1.0`) |
| `#<utility>:version <semver>` | Exact utility version (cannot mix with other `#<utility>:*` lines) |
| `#<utility>:skip` | Keep utility version unchanged (preview warns if code relevancy says otherwise) |

**Relevancy** is not limited to `crates/<utility>/`: changes under shared path
dependencies (for example `crates/dns-core/`) count toward utilities that depend on
them. Changes under **`crates/cdt/`** alone do not bump utilities.

**Defaults when relevant and no utility directive:**

| Current utility version | Next version (default) |
|-------------------------|-------------------------|
| Stable `M.m.p` | `M.(m+1).0` (**minor** on core — not an automatic patch) |
| `M.m.p-alpha.N` | Same core, `alpha.(N+1)` |
| `M.m.p-beta.N` | Same core, `beta.(N+1)` |

The bundle default bump on merge remains **minor** when `#cdt` is omitted. Use
**`#cdt:patch`** for bundle-only patch iterations while utilities move through
prerelease channels.

**BREAKING (behaviour change):** utilities on a stable core no longer receive an
implicit **patch** when relevant code changes; they receive an implicit **minor**
unless you set `#<utility>:skip` or an explicit bump/`#<utility>:version`.

Pull requests receive a version-preview comment with **Current**, **After merge**,
and **Source** columns, plus **Warnings** (for example channel regression,
`#skip` with relevancy, or bundle bump without utility movement).

During **release preparation**, `bump-cdt-versions.sh` (invoked from
`.github/workflows/release.yml`) bumps manifest and crate versions, then
promotes release notes for every bumped utility:

1. Renames **`## Unreleased`** → **`## <new-component-version>`** (newest-first)
2. Inserts a fresh empty **`## Unreleased`** at the top for the next cycle
3. Commits the updated files with the manifest bump PR

You can run the same step locally:

```bash
python3 .github/scripts/cdt-versions.py promote-release-notes \
  --bundle-version 0.8.0 \
  --component-versions '{"delve":"0.1.2"}'
```

When the release is published, `.github/scripts/publish-cdt-release.sh` runs
`release-notes` and passes the Markdown to `gh release create`. That subcommand
pulls the **`## <version>`** sections for bumped utilities and links to the
full file in this directory (for example `docs/release-notes/delve.md`).
