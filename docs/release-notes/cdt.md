# cdt bundle release notes

Sparse, bundle-level notes for the meta `cdt` utility and cross-cutting release
changes. Per-utility changelogs live in sibling files (see
[README.md](README.md)).

## Unreleased

### Changed

- PR version preview lists the bundle and each manifest utility with **Current**,
  **After merge**, and **Source**, plus structured warnings and errors.
- Utility versions support Semver prerelease channels (`alpha`, `beta`); release
  note promotion accepts headings such as `## 1.0.0-alpha.1`.
- Relevant utility changes default to a **minor** core bump on stable versions
  (replacing the previous implicit patch); use `#<utility>:skip` or explicit
  directives to override.

## 0.7.0

### Changed

- Bundle releases continue to ship `cdt` and bundled utilities from a single
  manifest; use `cdt version` to print bundle and component versions together.
