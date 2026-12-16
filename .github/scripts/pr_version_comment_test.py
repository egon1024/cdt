#!/usr/bin/env python3
"""Tests for PR version-preview comment rendering."""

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


render = load_module("pr_version_comment", "pr_version_comment.py")
cdt_versions = load_module("cdt_versions_main", "cdt-versions.py")


SAMPLE_PREVIEW = {
    "current_bundle_version": "0.9.0",
    "next_bundle_version": "0.10.0",
    "bundle_bump_level": "minor",
    "bundle_bump_source": "implicit",
    "component_versions": {"delve": "1.1.0", "flux": "1.0.0-alpha.2"},
    "components": {
        "delve": {
            "current": "1.0.0",
            "after": "1.1.0",
            "source": "default",
            "warnings": [],
            "errors": [],
        },
        "flux": {
            "current": "1.0.0-alpha.1",
            "after": "1.0.0-alpha.2",
            "source": "default",
            "warnings": [],
            "errors": [],
        },
    },
    "warnings": ["Bundle bumps without utility version changes"],
    "errors": [],
}


class PrVersionCommentTests(unittest.TestCase):
    def test_success_table_columns(self) -> None:
        body = render.render_comment(SAMPLE_PREVIEW, "")
        self.assertIn("| Utility | Current | After merge | Source |", body)
        self.assertIn("`cdt` (bundle)", body)
        self.assertIn("`delve`", body)
        self.assertIn("`1.0.0`", body)
        self.assertIn("`1.1.0`", body)
        self.assertIn("### Warnings", body)
        self.assertIn("Bundle bumps without utility version changes", body)

    def test_error_directive_conflict(self) -> None:
        preview = {
            "errors": [
                "Conflicting bundle semver directives (#cdt:... or lone #major/#minor/#patch)"
            ]
        }
        body = render.render_comment(preview, "directive_conflict")
        self.assertIn("directive_conflict", body)
        self.assertIn("Conflicting bundle semver directives", body)

    def test_error_invalid_semver(self) -> None:
        preview = {"errors": ["#flux:version invalid semver: not.a.version"]}
        body = render.render_comment(preview, "invalid_semver")
        self.assertIn("invalid_semver", body)
        self.assertIn("Semver 2.0", body)


class ErrorClassificationTests(unittest.TestCase):
    def test_classify_conflict(self) -> None:
        code = cdt_versions.classify_preview_errors(
            ["Conflicting directives for #flux: :minor cannot combine with #flux:version"]
        )
        self.assertEqual(code, "directive_conflict")

    def test_classify_invalid_semver(self) -> None:
        code = cdt_versions.classify_preview_errors(
            ["#flux:version invalid semver: xyzzy"]
        )
        self.assertEqual(code, "invalid_semver")

    def test_classify_unknown_utility(self) -> None:
        code = cdt_versions.classify_preview_errors(["Unknown utility in directive: #foo"])
        self.assertEqual(code, "unknown_utility")


if __name__ == "__main__":
    unittest.main()