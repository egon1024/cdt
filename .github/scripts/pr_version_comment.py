#!/usr/bin/env python3
"""Render the CDT PR version-preview bot comment from preview JSON."""

from __future__ import annotations

import json
import sys
from typing import Any

MARKER = "<!-- cdt-version-preview -->"


def render_error_body(error_code: str, preview: dict[str, Any] | None) -> str:
    errors: list[str] = []
    if preview:
        errors.extend(preview.get("errors") or [])
    detail = errors[0] if errors else error_code or "version_resolution_failed"

    lines = [
        MARKER,
        "## Version preview — failed",
        "",
        "Version resolution failed for this pull request. Fix the PR description directives "
        "or semver values and push again.",
        "",
    ]
    if error_code == "directive_conflict":
        lines.append(
            "Use at most one bundle directive (`#cdt:major|minor|patch` or lone "
            "`#major` / `#minor` / `#patch`). For each utility, `#<utility>:version` "
            "cannot appear with other `#<utility>:*` lines on the same PR."
        )
    elif error_code == "invalid_semver":
        lines.append(
            "`#<utility>:version` must be a valid Semver 2.0 string "
            "(for example `1.0.0-alpha.1`)."
        )
    elif error_code == "unknown_utility":
        lines.append(
            "Directive targets a utility name that is not in `cdt-manifest.toml` "
            "`[[components]]`."
        )
    else:
        lines.append(
            "See conflicting directives, invalid `#<utility>:version` values, or unknown "
            "utility names in the errors below."
        )

    lines.extend(["", f"**Error code:** `{error_code or 'version_resolution_failed'}`", ""])
    if errors:
        lines.append("**Details:**")
        for message in errors:
            lines.append(f"- {message}")
    elif detail:
        lines.append(f"**Details:** `{detail}`")

    return "\n".join(lines) + "\n"


def _source_label(source: str) -> str:
    return source or "unchanged"


def render_success_body(preview: dict[str, Any]) -> str:
    current_bundle = preview.get("current_bundle_version", "")
    next_bundle = preview.get("next_bundle_version", "")
    bundle_level = preview.get("bundle_bump_level", "minor")
    bundle_source = preview.get("bundle_bump_source", "implicit")

    rows: list[tuple[str, str, str, str]] = [
        (
            "`cdt` (bundle)",
            f"`{current_bundle}`",
            f"`{next_bundle}`",
            _source_label(bundle_source),
        )
    ]

    components = preview.get("components") or {}
    for name in sorted(components):
        row = components[name]
        current = row.get("current", "")
        if current == "— (new)":
            current_display = "— (new)"
        else:
            current_display = f"`{current}`"
        rows.append(
            (
                f"`{name}`",
                current_display,
                f"`{row.get('after', '')}`",
                _source_label(str(row.get("source", "unchanged"))),
            )
        )

    table_lines = [
        "| Utility | Current | After merge | Source |",
        "|---------|---------|-------------|--------|",
    ]
    for utility, current, after, source in rows:
        table_lines.append(f"| {utility} | {current} | {after} | {source} |")

    lines = [
        MARKER,
        "## Version preview",
        "",
        *table_lines,
        "",
        f"Release tag: `cdt-v{next_bundle}` (bundle bump **{bundle_level}**, {_source_label(bundle_source)})",
        "",
        "### Directives",
        "",
        "- Bundle: `#cdt:major|minor|patch` or shorthand `#major` / `#minor` / `#patch` (default: **minor**)",
        "- Utility: `#<name>:major|minor|patch`, `#<name>:alpha|beta|stable`, "
        "`#<name>:version <semver>`, `#<name>:skip` "
        "(bump + channel lines on the same utility compose, e.g. `#delve:major` + `#delve:alpha`)",
        "- Relevancy follows path-dependency closure from each utility crate (not `crates/cdt/` alone)",
        "",
    ]

    warnings = list(preview.get("warnings") or [])
    for row in components.values():
        warnings.extend(row.get("warnings") or [])

    if warnings:
        lines.append("### Warnings")
        lines.append("")
        for message in warnings:
            lines.append(f"- {message}")
        lines.append("")

    return "\n".join(lines) + "\n"


def render_comment(preview: dict[str, Any] | None, error_code: str = "") -> str:
    if error_code:
        return render_error_body(error_code, preview)
    if preview is None:
        return render_error_body("version_resolution_failed", None)
    return render_success_body(preview)


def emit_workflow_warnings(preview: dict[str, Any]) -> None:
    warnings = list(preview.get("warnings") or [])
    for row in (preview.get("components") or {}).values():
        warnings.extend(row.get("warnings") or [])
    for message in warnings:
        print(f"::warning::{message}", file=sys.stderr)


def main() -> int:
    import os

    error_code = (os.environ.get("VERSION_ERROR") or "").strip()
    raw_json = (os.environ.get("PREVIEW_JSON") or os.environ.get("VERSION_PREVIEW_JSON") or "").strip()

    preview: dict[str, Any] | None = None
    if raw_json:
        try:
            preview = json.loads(raw_json)
        except json.JSONDecodeError:
            print("::error::Invalid PREVIEW_JSON for version preview comment", file=sys.stderr)
            return 1

    if preview and not error_code:
        emit_workflow_warnings(preview)

    print(render_comment(preview, error_code))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())