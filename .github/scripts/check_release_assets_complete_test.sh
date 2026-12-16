#!/usr/bin/env bash
# Regression tests for release asset completeness expectations.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT/.."

source "${ROOT}/release-asset-names.sh"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

mapfile -t all_expected < <(release_expected_asset_names "1.2.3")
if ((${#all_expected[@]} != 14)); then
  fail "expected 14 release assets, got ${#all_expected[@]}"
fi

for name in \
  "cdt_1.2.3_arm64.deb" \
  "cdt-1.2.3-1.aarch64.rpm" \
  "cdt-1.2.3-arm64.tar.gz"; do
  if ! printf '%s\n' "${all_expected[@]}" | grep -qx "$name"; then
    fail "missing arm64 asset name: $name"
  fi
done

amd64_only="$(release_arch_asset_names 1.2.3 amd64)"
CHECK_RELEASE_ASSETS_MOCK="${amd64_only}" bash "${ROOT}/check-release-assets-complete.sh" 1.2.3 \
  && fail "expected failure when arm64 assets missing"

full_list="$(release_expected_asset_names 1.2.3)"
CHECK_RELEASE_ASSETS_MOCK="${full_list}" bash "${ROOT}/check-release-assets-complete.sh" 1.2.3 \
  || fail "expected success with full asset list"

mapfile -t legacy_expected < <(release_expected_asset_names "0.6.0")
if ((${#legacy_expected[@]} != 8)); then
  fail "expected 8 amd64-only assets for 0.6.0, got ${#legacy_expected[@]}"
fi
if printf '%s\n' "${legacy_expected[@]}" | grep -q 'arm64\|aarch64'; then
  fail "0.6.0 should not expect arm64 assets"
fi
legacy_list="$(release_expected_asset_names 0.6.0)"
CHECK_RELEASE_ASSETS_MOCK="${legacy_list}" bash "${ROOT}/check-release-assets-complete.sh" 0.6.0 \
  || fail "expected 0.6.0 amd64-only release to be complete"

[[ -z "$(release_arch_asset_names 0.6.0 arm64)" ]] || fail "0.6.0 arm64 names should be empty"
release_has_arm64 0.7.0 || fail "0.7.0 should have arm64"
release_has_arm64 0.10.0 || fail "0.10.0 should have arm64"
release_has_arm64 1.0.0 || fail "1.0.0 should have arm64"
! release_has_arm64 0.6.0 || fail "0.6.0 should not have arm64"
! release_has_arm64 0.3.0 || fail "0.3.0 should not have arm64"

echo "check-release-assets-complete tests passed"
