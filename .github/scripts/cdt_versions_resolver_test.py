#!/usr/bin/env python3
"""Tests for component semver resolution (cdt_version_resolve.py)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent


def load_module(name: str, filename: str):
    path = SCRIPT_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


resolve = load_module("cdt_version_resolve", "cdt_version_resolve.py")
cdt_versions = load_module("cdt_versions_main", "cdt-versions.py")

ROOT = SCRIPT_DIR.parents[1]
CRATES = ROOT / "crates"


DELVE_MANIFEST = {
    "bundle": {"version": "0.9.0"},
    "components": [
        {
            "name": "delve",
            "crate": "delve",
            "binary": "delve",
            "version": "1.0.0",
        }
    ],
}

FLUX_ALPHA_MANIFEST = {
    "bundle": {"version": "0.9.0"},
    "components": [
        {
            "name": "flux",
            "crate": "flux",
            "binary": "flux",
            "version": "1.0.0-alpha.1",
        },
        {
            "name": "delve",
            "crate": "delve",
            "binary": "delve",
            "version": "1.0.0",
        },
    ],
}


class ResolverDirectiveTests(unittest.TestCase):
    def test_prerelease_serial_default(self) -> None:
        preview = resolve.resolve_preview(
            manifest=FLUX_ALPHA_MANIFEST,
            changed_files=["crates/flux/src/lib.rs"],
            pr_body="",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["flux"], "1.0.0-alpha.2")

    def test_stable_default_minor_on_relevancy(self) -> None:
        preview = resolve.resolve_preview(
            manifest=DELVE_MANIFEST,
            changed_files=["crates/dns-core/src/lib.rs"],
            pr_body="",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["delve"], "1.1.0")

    def test_flux_version_directive_wins(self) -> None:
        preview = resolve.resolve_preview(
            manifest=FLUX_ALPHA_MANIFEST,
            changed_files=["crates/flux/src/lib.rs"],
            pr_body="#flux:version 1.0.0-alpha.9",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["flux"], "1.0.0-alpha.9")
        self.assertEqual(preview.components["flux"].source, "explicit")

    def test_delve_skip_with_relevancy_warns(self) -> None:
        preview = resolve.resolve_preview(
            manifest=DELVE_MANIFEST,
            changed_files=["crates/delve/src/lib.rs"],
            pr_body="#delve:skip",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["delve"], "1.0.0")
        self.assertEqual(preview.components["delve"].source, "skip")
        joined = " ".join(preview.warnings + preview.components["delve"].warnings)
        self.assertIn("skip", joined.lower())

    def test_dns_core_relevant_not_cdt_meta(self) -> None:
        dns_preview = resolve.resolve_preview(
            manifest=DELVE_MANIFEST,
            changed_files=["crates/dns-core/src/lib.rs"],
            pr_body="",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(dns_preview.component_versions["delve"], "1.1.0")

        meta_preview = resolve.resolve_preview(
            manifest=DELVE_MANIFEST,
            changed_files=["crates/cdt/src/main.rs"],
            pr_body="",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(meta_preview.component_versions["delve"], "1.0.0")

    def test_beta_to_alpha_warning(self) -> None:
        manifest = {
            "bundle": {"version": "0.9.0"},
            "components": [
                {
                    "name": "flux",
                    "crate": "flux",
                    "binary": "flux",
                    "version": "1.0.0-beta.1",
                }
            ],
        }
        preview = resolve.resolve_preview(
            manifest=manifest,
            changed_files=[],
            pr_body="#flux:alpha",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["flux"], "1.0.0-alpha.1")
        joined = " ".join(preview.warnings + preview.components["flux"].warnings)
        self.assertIn("regression", joined.lower())

    def test_conflicting_version_and_minor_errors(self) -> None:
        preview = resolve.resolve_preview(
            manifest=FLUX_ALPHA_MANIFEST,
            changed_files=[],
            pr_body="#flux:version 1.0.0-alpha.1\n#flux:minor",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertTrue(preview.errors)

    def test_major_and_alpha_compose_on_stable(self) -> None:
        preview = resolve.resolve_preview(
            manifest=DELVE_MANIFEST,
            changed_files=["crates/delve/src/lib.rs"],
            pr_body="#delve:major\n#delve:alpha",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["delve"], "2.0.0-alpha.1")
        self.assertEqual(preview.components["delve"].source, "explicit")

    def test_minor_and_beta_compose(self) -> None:
        preview = resolve.resolve_preview(
            manifest=DELVE_MANIFEST,
            changed_files=["crates/delve/src/lib.rs"],
            pr_body="#delve:minor\n#delve:beta",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["delve"], "1.1.0-beta.1")

    def test_major_and_stable_graduates_prerelease(self) -> None:
        manifest = {
            "bundle": {"version": "0.9.0"},
            "components": [
                {
                    "name": "flux",
                    "crate": "flux",
                    "binary": "flux",
                    "version": "1.0.0-alpha.5",
                }
            ],
        }
        preview = resolve.resolve_preview(
            manifest=manifest,
            changed_files=["crates/flux/src/lib.rs"],
            pr_body="#flux:major\n#flux:stable",
            current_bundle_version="0.9.0",
            crates_root=CRATES,
        )
        self.assertEqual(preview.component_versions["flux"], "2.0.0")


class ReleaseNotesPrereleaseTests(unittest.TestCase):
    def test_promote_prerelease_heading(self) -> None:
        text = "# flux\n\n## Unreleased\n\n- Alpha work.\n"
        new_md, changed = cdt_versions.promote_unreleased_section(text, "1.0.0-alpha.1")
        self.assertTrue(changed)
        self.assertIn("## 1.0.0-alpha.1", new_md)

    def test_extract_prerelease_section(self) -> None:
        text = "# flux\n\n## 1.0.0-alpha.1\n\n- Item.\n\n## 1.0.0\n\n- Stable.\n"
        section = cdt_versions.extract_version_section(text, "1.0.0-alpha.1")
        self.assertIsNotNone(section)
        self.assertIn("Item", section)


if __name__ == "__main__":
    unittest.main()