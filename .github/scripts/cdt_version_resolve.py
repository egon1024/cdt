"""Semver component version resolution for CDT manifest utilities."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

try:
    from packaging.version import InvalidVersion, Version
except ImportError:  # pragma: no cover - CI installs packaging
    InvalidVersion = ValueError  # type: ignore[misc, assignment]
    Version = None  # type: ignore[misc, assignment]

COMPONENT_VERSION_RE = re.compile(
    r"^(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)"
    r"(?:-(?P<channel>alpha|beta)\.(?P<serial>\d+))?$"
)

BumpLevel = Literal["major", "minor", "patch"]
Source = Literal["explicit", "default", "skip", "unchanged"]


@dataclass
class UtilityDirectiveSet:
    bump_level: BumpLevel | None = None
    channel: Literal["alpha", "beta", "stable"] | None = None
    exact_version: str | None = None
    skip: bool = False

    def has_explicit_bump(self) -> bool:
        return (
            self.bump_level is not None
            or self.channel is not None
            or self.exact_version is not None
            or self.skip
        )


@dataclass
class ParseResult:
    bundle_level: BumpLevel | None = None
    bundle_levels_seen: set[BumpLevel] = field(default_factory=set)
    utilities: dict[str, UtilityDirectiveSet] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class ComponentResolution:
    current: str
    after: str
    source: Source
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class PreviewResult:
    current_bundle_version: str
    next_bundle_version: str
    bundle_bump_level: str
    bundle_bump_source: str
    components: dict[str, ComponentResolution]
    component_versions: dict[str, str]
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def bump_bundle_semver(version: str, level: BumpLevel) -> str:
    major, minor, patch = (int(part) for part in version.split("."))
    if level == "major":
        return f"{major + 1}.0.0"
    if level == "minor":
        return f"{major}.{minor + 1}.0"
    if level == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError(f"invalid bump level: {level}")


def parse_component_version(version: str) -> tuple[int, int, int, str | None, int | None]:
    match = COMPONENT_VERSION_RE.fullmatch(version.strip())
    if not match:
        raise ValueError(f"invalid component version: {version}")
    return (
        int(match.group("major")),
        int(match.group("minor")),
        int(match.group("patch")),
        match.group("channel"),
        int(match.group("serial")) if match.group("serial") else None,
    )


def format_component_version(
    major: int, minor: int, patch: int, channel: str | None = None, serial: int | None = None
) -> str:
    base = f"{major}.{minor}.{patch}"
    if channel is not None and serial is not None:
        return f"{base}-{channel}.{serial}"
    return base


def validate_semver_string(version: str) -> str:
    if Version is None:
        parse_component_version(version)
        return version
    try:
        Version(version)
    except InvalidVersion as exc:
        raise ValueError(f"invalid semver: {version}") from exc
    parse_component_version(version)
    return version


def parse_directives(pr_body: str) -> ParseResult:
    result = ParseResult()
    for raw_line in pr_body.splitlines():
        line = raw_line.strip()
        if not line.startswith("#"):
            continue

        match = re.fullmatch(
            r"#(?P<target>[a-z0-9-]+):version\s+(?P<ver>\S+)",
            line,
            re.I,
        )
        if match:
            target = match.group("target").lower()
            utility = result.utilities.setdefault(target, UtilityDirectiveSet())
            if utility.has_explicit_bump() and utility.exact_version is None:
                result.errors.append(
                    f"Conflicting directives for #{target}: :version cannot combine with other #{target}:* lines"
                )
            elif utility.exact_version is not None:
                result.errors.append(f"Duplicate #{target}:version directive")
            else:
                utility.exact_version = match.group("ver")
            continue

        match = re.fullmatch(r"#(?P<target>[a-z0-9-]+):skip", line, re.I)
        if match:
            target = match.group("target").lower()
            utility = result.utilities.setdefault(target, UtilityDirectiveSet())
            if utility.exact_version is not None:
                result.errors.append(
                    f"Conflicting directives for #{target}: :skip cannot combine with #{target}:version"
                )
            utility.skip = True
            continue

        match = re.fullmatch(
            r"#(?P<target>[a-z0-9-]+):(?P<channel>alpha|beta|stable)",
            line,
            re.I,
        )
        if match:
            target = match.group("target").lower()
            channel = match.group("channel").lower()
            utility = result.utilities.setdefault(target, UtilityDirectiveSet())
            if utility.exact_version is not None:
                result.errors.append(
                    f"Conflicting directives for #{target}: :{channel} cannot combine with #{target}:version"
                )
            utility.channel = channel  # type: ignore[assignment]
            continue

        match = re.fullmatch(
            r"#(?P<target>[a-z0-9-]+):(?P<level>major|minor|patch)",
            line,
            re.I,
        )
        if match:
            target = match.group("target").lower()
            level = match.group("level").lower()  # type: ignore[assignment]
            if target == "cdt":
                result.bundle_levels_seen.add(level)
                result.bundle_level = level
            else:
                utility = result.utilities.setdefault(target, UtilityDirectiveSet())
                if utility.exact_version is not None:
                    result.errors.append(
                        f"Conflicting directives for #{target}: :{level} cannot combine with #{target}:version"
                    )
                utility.bump_level = level
            continue

        match = re.fullmatch(r"#(?P<level>major|minor|patch)", line, re.I)
        if match:
            level = match.group("level").lower()  # type: ignore[assignment]
            result.bundle_levels_seen.add(level)
            result.bundle_level = level

    if len(result.bundle_levels_seen) > 1:
        result.errors.append(
            "Conflicting bundle semver directives (#cdt:... or lone #major/#minor/#patch)"
        )
    return result


def _load_toml(path: Path) -> dict[str, Any]:
    try:
        import tomllib

        with path.open("rb") as handle:
            return tomllib.load(handle)
    except ModuleNotFoundError:
        import tomli

        with path.open("rb") as handle:
            return tomli.load(handle)


def direct_path_dependency_crates(cargo_toml: Path) -> list[str]:
    if not cargo_toml.is_file():
        return []
    data = _load_toml(cargo_toml)
    found: list[str] = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps = data.get(section, {})
        if not isinstance(deps, dict):
            continue
        for _, spec in deps.items():
            if isinstance(spec, dict) and "path" in spec:
                dep_dir = (cargo_toml.parent / spec["path"]).resolve()
                found.append(dep_dir.name)
    return found


def utility_dep_closure(
    root_crate: str,
    crates_root: Path,
    cache: dict[str, set[str]] | None = None,
) -> set[str]:
    if cache is None:
        cache = {}
    if root_crate in cache:
        return cache[root_crate]
    visited: set[str] = set()
    queue = [root_crate]
    while queue:
        name = queue.pop()
        if name in visited:
            continue
        visited.add(name)
        cargo = crates_root / name / "Cargo.toml"
        for dep in direct_path_dependency_crates(cargo):
            if dep not in visited:
                queue.append(dep)
    cache[root_crate] = visited
    return visited


def path_touches_crate(changed_path: str, crate_name: str) -> bool:
    prefix = f"crates/{crate_name}/"
    return changed_path.startswith(prefix)


def component_is_relevant(
    root_crate: str,
    changed_files: list[str],
    closures: dict[str, set[str]],
) -> bool:
    crate_set = closures.get(root_crate, {root_crate})
    for path in changed_files:
        for crate_name in crate_set:
            if path_touches_crate(path, crate_name):
                return True
    return False


def _apply_channel_directive(
    major: int,
    minor: int,
    patch: int,
    channel: str | None,
    serial: int | None,
    directive: Literal["alpha", "beta", "stable"],
    warnings: list[str],
) -> str:
    if directive == "stable":
        return format_component_version(major, minor, patch)

    if directive == "alpha":
        if channel == "beta":
            warnings.append("Channel regression: moving from beta prerelease to alpha")
            return format_component_version(major, minor, patch, "alpha", 1)
        if channel == "alpha" and serial is not None:
            return format_component_version(major, minor, patch, "alpha", serial + 1)
        return format_component_version(major + 0, minor + 1, 0, "alpha", 1)

    # beta
    if channel == "alpha":
        return format_component_version(major, minor, patch, "beta", 1)
    if channel == "beta" and serial is not None:
        return format_component_version(major, minor, patch, "beta", serial + 1)
    return format_component_version(major, minor, patch, "beta", 1)


def _bump_stable_core(major: int, minor: int, patch: int, level: BumpLevel) -> tuple[int, int, int]:
    """Apply major/minor/patch to the stable core triple, ignoring any prerelease tag."""
    if level == "major":
        return major + 1, 0, 0
    if level == "minor":
        return major, minor + 1, 0
    return major, minor, patch + 1


def _apply_bump_level_and_channel(
    major: int,
    minor: int,
    patch: int,
    level: BumpLevel,
    channel_directive: Literal["alpha", "beta", "stable"],
) -> str:
    """Compose `#utility:<bump>` with `#utility:<channel>` on the same pull request."""
    bumped_major, bumped_minor, bumped_patch = _bump_stable_core(major, minor, patch, level)
    if channel_directive == "stable":
        return format_component_version(bumped_major, bumped_minor, bumped_patch)
    if channel_directive == "alpha":
        return format_component_version(bumped_major, bumped_minor, bumped_patch, "alpha", 1)
    return format_component_version(bumped_major, bumped_minor, bumped_patch, "beta", 1)


def _apply_bump_level(
    major: int,
    minor: int,
    patch: int,
    channel: str | None,
    serial: int | None,
    level: BumpLevel,
) -> str:
    if channel is None:
        if level == "major":
            return format_component_version(major + 1, 0, 0)
        if level == "minor":
            return format_component_version(major, minor + 1, 0)
        return format_component_version(major, minor, patch + 1)

    if level == "patch":
        return format_component_version(major, minor, patch)
    if level == "major":
        return format_component_version(major + 1, 0, 0)
    return format_component_version(major, minor + 1, 0)


def default_bump_when_relevant(
    major: int,
    minor: int,
    patch: int,
    channel: str | None,
    serial: int | None,
) -> str:
    if channel == "alpha" and serial is not None:
        return format_component_version(major, minor, patch, "alpha", serial + 1)
    if channel == "beta" and serial is not None:
        return format_component_version(major, minor, patch, "beta", serial + 1)
    return format_component_version(major, minor + 1, 0)


def resolve_component_version(
    component_name: str,
    current: str,
    relevant: bool,
    directives: UtilityDirectiveSet | None,
) -> ComponentResolution:
    warnings: list[str] = []
    errors: list[str] = []
    directives = directives or UtilityDirectiveSet()

    if directives.exact_version is not None:
        try:
            after = validate_semver_string(directives.exact_version)
        except ValueError as exc:
            errors.append(f"#{component_name}:version {exc}")
            after = current
            return ComponentResolution(current, after, "explicit", warnings, errors)
        return ComponentResolution(current, after, "explicit", warnings, errors)

    if directives.skip:
        if relevant:
            warnings.append(
                f"#{component_name}:skip with relevant code changes; version stays at {current}"
            )
        return ComponentResolution(current, current, "skip", warnings, errors)

    try:
        major, minor, patch, channel, serial = parse_component_version(current)
    except ValueError as exc:
        errors.append(str(exc))
        return ComponentResolution(current, current, "unchanged", warnings, errors)

    if directives.bump_level is not None and directives.channel is not None:
        after = _apply_bump_level_and_channel(
            major,
            minor,
            patch,
            directives.bump_level,
            directives.channel,
        )
        return ComponentResolution(current, after, "explicit", warnings, errors)

    if directives.bump_level is not None:
        after = _apply_bump_level(
            major, minor, patch, channel, serial, directives.bump_level
        )
        return ComponentResolution(current, after, "explicit", warnings, errors)

    if directives.channel is not None:
        after = _apply_channel_directive(
            major, minor, patch, channel, serial, directives.channel, warnings
        )
        return ComponentResolution(current, after, "explicit", warnings, errors)

    if relevant:
        after = default_bump_when_relevant(major, minor, patch, channel, serial)
        return ComponentResolution(current, after, "default", warnings, errors)

    return ComponentResolution(current, current, "unchanged", warnings, errors)


def resolve_preview(
    *,
    manifest: dict[str, Any],
    changed_files: list[str],
    pr_body: str,
    current_bundle_version: str,
    default_bundle_bump: BumpLevel = "minor",
    crates_root: Path,
    base_component_versions: dict[str, str] | None = None,
) -> PreviewResult:
    parsed = parse_directives(pr_body)
    errors = list(parsed.errors)

    bundle_level: BumpLevel = parsed.bundle_level or default_bundle_bump
    bundle_source = "explicit" if parsed.bundle_level is not None else "implicit"
    next_bundle = bump_bundle_semver(current_bundle_version, bundle_level)

    closures: dict[str, set[str]] = {}
    components_out: dict[str, ComponentResolution] = {}
    component_versions: dict[str, str] = {}
    global_warnings: list[str] = []

    utilities_in_body = {name for name in parsed.utilities if name != "cdt"}
    manifest_names = {entry["name"] for entry in manifest.get("components", [])}

    for entry in manifest.get("components", []):
        name = entry["name"]
        crate = entry["crate"]
        current_manifest = entry["version"]
        current = (base_component_versions or {}).get(name, current_manifest)
        if name not in (base_component_versions or {}) and base_component_versions is not None:
            display_current = "— (new)"
        else:
            display_current = current

        closure = utility_dep_closure(crate, crates_root, closures)
        relevant = component_is_relevant(crate, changed_files, closures)
        resolution = resolve_component_version(
            name, current_manifest, relevant, parsed.utilities.get(name)
        )
        if display_current == "— (new)":
            resolution = ComponentResolution(
                display_current,
                resolution.after,
                resolution.source,
                resolution.warnings,
                resolution.errors,
            )
        components_out[name] = resolution
        component_versions[name] = resolution.after
        errors.extend(resolution.errors)
        global_warnings.extend(resolution.warnings)

    utility_moved = {
        name
        for name, res in components_out.items()
        if res.after != manifest_by_name(manifest, name)
    }
    if next_bundle != current_bundle_version and not utility_moved:
        global_warnings.append(
            "Bundle version will bump but no utility component versions change on this PR"
        )

    if len(utility_moved) > 1:
        shared_roots = [
            path
            for path in changed_files
            if path.startswith("crates/") and not path.startswith("crates/cdt/")
        ]
        if shared_roots:
            global_warnings.append(
                "Shared dependency or multi-utility paths changed; multiple utilities may bump: "
                + ", ".join(sorted(utility_moved))
            )

    for unknown in sorted(utilities_in_body - manifest_names - {"cdt"}):
        errors.append(f"Unknown utility in directive: #{unknown}")

    return PreviewResult(
        current_bundle_version=current_bundle_version,
        next_bundle_version=next_bundle,
        bundle_bump_level=bundle_level,
        bundle_bump_source=bundle_source,
        components=components_out,
        component_versions=component_versions,
        warnings=global_warnings,
        errors=errors,
    )


def manifest_by_name(manifest: dict[str, Any], name: str) -> str:
    for entry in manifest.get("components", []):
        if entry["name"] == name:
            return entry["version"]
    raise KeyError(name)


def compute_component_versions(
    manifest: dict[str, Any],
    changed_files: list[str],
    directives: dict[str, str],
    *,
    crates_root: Path,
) -> dict[str, str]:
    """Backward-compatible wrapper using legacy major|minor|patch map per utility."""
    body_lines = []
    for target, level in directives.items():
        body_lines.append(f"#{target}:{level}")
    pr_body = "\n".join(body_lines)
    preview = resolve_preview(
        manifest=manifest,
        changed_files=changed_files,
        pr_body=pr_body,
        current_bundle_version=manifest.get("bundle", {}).get("version", "0.0.0"),
        crates_root=crates_root,
    )
    return preview.component_versions