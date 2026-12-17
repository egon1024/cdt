#!/usr/bin/env python3
"""Manage CDT bundle and component versions via cdt-manifest.toml."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]

from cdt_version_resolve import (
    bump_bundle_semver,
    compute_component_versions,
    parse_directives as parse_directives_extended,
    resolve_preview,
)

ROOT = Path(__file__).resolve().parents[2]
CRATES_ROOT = ROOT / "crates"
MANIFEST_PATH = ROOT / "cdt-manifest.toml"
ROOT_CARGO = ROOT / "Cargo.toml"
RELEASE_NOTES_DIR = ROOT / "docs" / "release-notes"

VERSION_HEADING_RE = re.compile(
    r"^##\s+(?P<label>Unreleased|\d+\.\d+\.\d+(?:-(?:alpha|beta)\.\d+)?)(?:\s+\([^)]*\))?\s*$",
    re.MULTILINE,
)
UNRELEASED_HEADING_RE = re.compile(
    r"^##\s+Unreleased(?:\s+\([^)]*\))?\s*$",
    re.MULTILINE,
)


@dataclass
class Component:
    name: str
    crate: str
    binary: str
    version: str
    description: str
    path: Path

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Component:
        crate = data["crate"]
        return cls(
            name=data["name"],
            crate=crate,
            binary=data.get("binary", crate),
            version=data["version"],
            description=data.get("description", ""),
            path=ROOT / "crates" / crate,
        )


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def set_manifest_bundle_version(version: str, path: Path = MANIFEST_PATH) -> None:
    text = path.read_text(encoding="utf-8")
    new_text, count = re.subn(
        r'(\[bundle\][\s\S]*?^version = )"[^"]+"',
        rf'\1"{version}"',
        text,
        count=1,
        flags=re.MULTILINE,
    )
    if count != 1:
        raise RuntimeError("could not update bundle version in cdt-manifest.toml")
    path.write_text(new_text, encoding="utf-8")


def set_manifest_component_version(
    component_name: str, version: str, path: Path = MANIFEST_PATH
) -> None:
    text = path.read_text(encoding="utf-8")
    pattern = (
        rf'(\[\[components\]\][\s\S]*?^name = "{re.escape(component_name)}"'
        rf'[\s\S]*?^version = )"[^"]+"'
    )
    new_text, count = re.subn(pattern, rf'\1"{version}"', text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise RuntimeError(
            f"could not update component {component_name} version in cdt-manifest.toml"
        )
    path.write_text(new_text, encoding="utf-8")


def parse_directives(pr_body: str) -> dict[str, str]:
    """Legacy map of target → major|minor|patch for tests and narrow callers."""
    parsed = parse_directives_extended(pr_body)
    result: dict[str, str] = {}
    if parsed.bundle_level:
        result["cdt"] = parsed.bundle_level
    for name, utility in parsed.utilities.items():
        if utility.bump_level:
            result[name] = utility.bump_level
    return result


def set_crate_version(crate_toml: Path, version: str) -> None:
    text = crate_toml.read_text(encoding="utf-8")
    pattern = r'(^version = )"[^"]+"'
    new_text, count = re.subn(pattern, rf'\1"{version}"', text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise RuntimeError(f"could not update version in {crate_toml}")
    crate_toml.write_text(new_text, encoding="utf-8")


def set_workspace_version(version: str) -> None:
    text = ROOT_CARGO.read_text(encoding="utf-8")
    pattern = r'(\[workspace\.package\][\s\S]*?^version = )"[^"]+"'
    new_text, count = re.subn(
        pattern, rf'\1"{version}"', text, count=1, flags=re.MULTILINE
    )
    if count != 1:
        raise RuntimeError("could not update [workspace.package].version")
    ROOT_CARGO.write_text(new_text, encoding="utf-8")


def apply_release(bundle_version: str, component_versions: dict[str, str]) -> None:
    set_manifest_bundle_version(bundle_version)
    for name, version in component_versions.items():
        set_manifest_component_version(name, version)

    set_workspace_version(bundle_version)
    set_crate_version(ROOT / "crates" / "cdt" / "Cargo.toml", bundle_version)

    manifest = load_manifest()
    for entry in manifest.get("components", []):
        component = Component.from_dict(entry)
        version = component_versions.get(component.name, component.version)
        set_crate_version(component.path / "Cargo.toml", version)


def normalize_release_tag(tag: str) -> str | None:
    tag = tag.strip()
    for prefix in ("cdt-v", "cdt-V", "v", "V"):
        if tag.startswith(prefix):
            tag = tag[len(prefix) :]
            break
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", tag):
        return tag
    return None


def resolve_current_bundle_version() -> str:
    versions: list[str] = []
    if MANIFEST_PATH.exists():
        versions.append(load_manifest()["bundle"]["version"])

    import subprocess

    for args in (
        ["git", "tag", "--list", "cdt-v*"],
        ["git", "tag", "--list", "v*"],
        ["git", "tag", "--list", "[0-9]*.[0-9]*.[0-9]*"],
    ):
        result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=False)
        for line in result.stdout.splitlines():
            normalized = normalize_release_tag(line)
            if normalized:
                versions.append(normalized)

    if not versions:
        return "0.0.0"
    return sorted(versions, key=lambda v: tuple(int(p) for p in v.split(".")))[-1]


def classify_preview_errors(errors: list[str]) -> str:
    if not errors:
        return ""
    lowered = [message.lower() for message in errors]
    if any("conflicting" in message for message in lowered):
        return "directive_conflict"
    if any("invalid semver" in message for message in lowered) or any(
        ":version" in message for message in errors
    ):
        return "invalid_semver"
    if any("unknown utility" in message for message in lowered):
        return "unknown_utility"
    return "version_resolution_failed"


def preview_payload(preview: Any) -> dict[str, Any]:
    components: dict[str, Any] = {}
    for name, res in preview.components.items():
        components[name] = {
            "current": res.current,
            "after": res.after,
            "source": res.source,
            "warnings": res.warnings,
            "errors": res.errors,
        }
    return {
        "current_bundle_version": preview.current_bundle_version,
        "next_bundle_version": preview.next_bundle_version,
        "bundle_bump_level": preview.bundle_bump_level,
        "bundle_bump_source": preview.bundle_bump_source,
        "component_versions": preview.component_versions,
        "components": components,
        "warnings": preview.warnings,
        "errors": preview.errors,
    }


def cmd_preview(args: argparse.Namespace) -> int:
    current = resolve_current_bundle_version()
    changed_files = [
        line.strip() for line in (args.changed_files or "").splitlines() if line.strip()
    ]
    manifest = load_manifest()
    default_bump = args.default_bump
    if default_bump not in ("major", "minor", "patch"):
        default_bump = "minor"
    preview = resolve_preview(
        manifest=manifest,
        changed_files=changed_files,
        pr_body=args.pr_body or "",
        current_bundle_version=current,
        default_bundle_bump=default_bump,  # type: ignore[arg-type]
        crates_root=CRATES_ROOT,
    )

    annotation_stream = sys.stderr
    for message in preview.errors:
        print(f"::error::{message}", file=annotation_stream)
    for message in preview.warnings:
        print(f"::warning::{message}", file=annotation_stream)

    error_code = classify_preview_errors(preview.errors)

    if args.format == "github-output" and args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as handle:
            handle.write(f"error={error_code}\n")
            handle.write(f"current_bundle_version={preview.current_bundle_version}\n")
            handle.write(f"next_bundle_version={preview.next_bundle_version}\n")
            handle.write(f"bundle_bump_level={preview.bundle_bump_level}\n")
            handle.write(f"bundle_bump_source={preview.bundle_bump_source}\n")
            handle.write(
                "component_versions="
                + json.dumps(preview.component_versions, separators=(",", ":"))
                + "\n"
            )
            handle.write(
                "preview_json="
                + json.dumps(preview_payload(preview), separators=(",", ":"))
                + "\n"
            )
    else:
        print(json.dumps(preview_payload(preview), indent=2))

    return 1 if preview.errors else 0


def cmd_apply(args: argparse.Namespace) -> int:
    component_versions = json.loads(args.component_versions)
    apply_release(args.bundle_version, component_versions)
    print(f"Updated bundle to {args.bundle_version}")
    for name, version in component_versions.items():
        print(f"  {name}: {version}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    print(json.dumps(load_manifest(), indent=2))
    return 0


def cmd_packages(_: argparse.Namespace) -> int:
    manifest = load_manifest()
    packages = ["cdt"]
    for entry in manifest.get("components", []):
        crate = entry["crate"]
        if crate not in packages:
            packages.append(crate)
    print("\n".join(packages))
    return 0


def cmd_binaries(_: argparse.Namespace) -> int:
    manifest = load_manifest()
    binaries = ["cdt"]
    for entry in manifest.get("components", []):
        binaries.append(entry.get("binary", entry["crate"]))
    print("\n".join(binaries))
    return 0


def cmd_component_versions_json(_: argparse.Namespace) -> int:
    manifest = load_manifest()
    versions = {entry["name"]: entry["version"] for entry in manifest.get("components", [])}
    print(json.dumps(versions, separators=(",", ":")))
    return 0


def semver_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def list_release_tags() -> list[str]:
    result = subprocess.run(
        ["git", "tag", "--list", "cdt-v*"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    tags: list[str] = []
    for line in result.stdout.splitlines():
        tag = line.strip()
        if tag.startswith("cdt-v"):
            tags.append(tag)
    return sorted(tags, key=lambda tag: semver_tuple(tag.removeprefix("cdt-v")))


def previous_release_tag(bundle_version: str) -> str | None:
    current = semver_tuple(bundle_version)
    previous: str | None = None
    for tag in list_release_tags():
        tag_version = semver_tuple(tag.removeprefix("cdt-v"))
        if tag_version >= current:
            break
        previous = tag
    return previous


def component_versions_at_git_ref(ref: str) -> dict[str, str]:
    result = subprocess.run(
        ["git", "show", f"{ref}:cdt-manifest.toml"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        return {}
    raw = result.stdout
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    manifest = tomllib.loads(raw)
    return {entry["name"]: entry["version"] for entry in manifest.get("components", [])}


def bumped_component_names(
    new_versions: dict[str, str], bundle_version: str
) -> set[str]:
    current_tag = f"cdt-v{bundle_version}"
    tags = list_release_tags()
    if current_tag in tags:
        baseline_tag = current_tag
    else:
        baseline_tag = previous_release_tag(bundle_version)
    if not baseline_tag:
        return set(new_versions)
    baseline = component_versions_at_git_ref(baseline_tag)
    if not baseline:
        return set(new_versions)
    return {
        name
        for name, version in new_versions.items()
        if baseline.get(name) != version
    }


def extract_version_section(markdown: str, version: str) -> str | None:
    """Return markdown body under ## <version> until the next ## heading."""
    label = version.strip()
    start_pattern = re.compile(
        rf"^##\s+{re.escape(label)}(?:\s+\([^)]*\))?\s*$",
        re.MULTILINE,
    )
    start = start_pattern.search(markdown)
    if not start:
        return None
    rest = markdown[start.end() :]
    next_heading = VERSION_HEADING_RE.search(rest)
    body = rest[: next_heading.start()] if next_heading else rest
    body = body.strip()
    return body or None


def release_notes_path_for_utility(name: str) -> Path:
    return RELEASE_NOTES_DIR / f"{name}.md"


def promote_unreleased_section(markdown: str, version: str) -> tuple[str, bool]:
    """Move ## Unreleased content to ## <version> and leave an empty ## Unreleased."""
    if extract_version_section(markdown, version):
        return markdown, False
    match = UNRELEASED_HEADING_RE.search(markdown)
    if not match:
        return markdown, False
    rest_after_heading = markdown[match.end() :]
    next_heading = VERSION_HEADING_RE.search(rest_after_heading)
    unreleased_body = (
        rest_after_heading[: next_heading.start()]
        if next_heading
        else rest_after_heading
    )
    remove_end = match.end() + (
        next_heading.start() if next_heading else len(rest_after_heading)
    )
    without = markdown[: match.start()] + markdown[remove_end:]
    promoted_block = f"## {version}\n{unreleased_body}".rstrip() + "\n\n"
    fresh_unreleased = "## Unreleased\n\n"
    insertion = fresh_unreleased + promoted_block
    first_heading = VERSION_HEADING_RE.search(without)
    if first_heading:
        new_md = without[: first_heading.start()] + insertion + without[first_heading.start() :]
    else:
        new_md = without.rstrip() + "\n\n" + insertion
    return new_md, True


def promote_release_notes_files(
    bundle_version: str, component_versions: dict[str, str]
) -> list[str]:
    bumped = bumped_component_names(component_versions, bundle_version)
    updated: list[str] = []
    for name in sorted(bumped):
        version = component_versions[name]
        path = release_notes_path_for_utility(name)
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        new_text, changed = promote_unreleased_section(text, version)
        if changed:
            path.write_text(new_text, encoding="utf-8")
            updated.append(f"docs/release-notes/{path.name}")
    return updated


def format_utility_release_section(name: str, version: str) -> list[str]:
    path = release_notes_path_for_utility(name)
    rel_link = f"docs/release-notes/{name}.md"
    lines = [f"### {name} `{version}`", ""]
    if path.is_file():
        section = extract_version_section(path.read_text(encoding="utf-8"), version)
        if section:
            lines.append(section)
            lines.append("")
        else:
            lines.append(f"See [{name} release notes]({rel_link}) for details.")
            lines.append("")
    else:
        lines.append(f"See [{name} release notes]({rel_link}) for details.")
        lines.append("")
    lines.append(f"Full history: [{rel_link}]({rel_link})")
    return lines


def render_release_notes(bundle_version: str, component_versions: dict[str, str]) -> str:
    bumped = bumped_component_names(component_versions, bundle_version)
    lines = [f"## CDT bundle {bundle_version}", ""]

    if bumped:
        for name in sorted(bumped):
            version = component_versions[name]
            lines.extend(format_utility_release_section(name, version))
            lines.append("")
    else:
        lines.append("### Utilities")
        lines.append("")
        for name in sorted(component_versions):
            lines.append(f"- **{name}**: `{component_versions[name]}`")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def cmd_release_notes(args: argparse.Namespace) -> int:
    versions = json.loads(args.component_versions)
    print(render_release_notes(args.version, versions), end="")
    return 0


def cmd_promote_release_notes(args: argparse.Namespace) -> int:
    versions = json.loads(args.component_versions)
    updated = promote_release_notes_files(args.bundle_version, versions)
    for path in updated:
        print(path)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    preview = sub.add_parser("preview")
    preview.add_argument("--pr-body", default="")
    preview.add_argument("--default-bump", default="minor")
    preview.add_argument("--changed-files", default="")
    preview.add_argument("--format", choices=("json", "github-output"), default="json")
    preview.add_argument("--github-output")
    preview.set_defaults(func=cmd_preview)

    apply_cmd = sub.add_parser("apply")
    apply_cmd.add_argument("--bundle-version", required=True)
    apply_cmd.add_argument("--component-versions", required=True)
    apply_cmd.set_defaults(func=cmd_apply)

    show = sub.add_parser("show")
    show.set_defaults(func=cmd_show)

    packages = sub.add_parser("packages")
    packages.set_defaults(func=cmd_packages)

    binaries = sub.add_parser("binaries")
    binaries.set_defaults(func=cmd_binaries)

    component_versions_json = sub.add_parser("component-versions-json")
    component_versions_json.set_defaults(func=cmd_component_versions_json)

    release_notes = sub.add_parser("release-notes")
    release_notes.add_argument("--version", required=True)
    release_notes.add_argument("--component-versions", required=True)
    release_notes.set_defaults(func=cmd_release_notes)

    promote_release_notes = sub.add_parser("promote-release-notes")
    promote_release_notes.add_argument("--bundle-version", required=True)
    promote_release_notes.add_argument("--component-versions", required=True)
    promote_release_notes.set_defaults(func=cmd_promote_release_notes)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
