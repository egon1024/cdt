# Local checks aligned with .github/workflows/ci.yml
#
# make test      — fmt-check, clippy, unit tests, and script regressions (CI parity)
# make fmt-check — verify formatting only
# make clippy    — workspace clippy with warnings denied
# make unit      — cargo test --workspace
# make fmt       — apply rustfmt (fix formatting)
# make build     — cargo build --workspace
# make check     — cargo check --workspace --all-targets
# make bench-flux — flux replay throughput on a synthetic capture (BENCH_ARGS="--packets N")
#

CARGO ?= cargo
CLIPPY_FLAGS := --workspace --all-targets -- -D warnings
VERSION ?= $(shell python3 -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("cdt-manifest.toml").read_text())["bundle"]["version"])')

.PHONY: help test fmt fmt-check clippy unit build check bench-flux version release-artifacts verify-release-artifacts script-test

help:
	@echo "cdt Makefile targets:"
	@echo "  make test       Run fmt-check, clippy, unit tests, and script tests (same order as CI)"
	@echo "  make fmt-check  Check formatting (cargo fmt --check)"
	@echo "  make fmt        Apply rustfmt"
	@echo "  make clippy     Run clippy (-D warnings)"
	@echo "  make unit       Run cargo test --workspace"
	@echo "  make build      Build all workspace crates"
	@echo "  make check      Run cargo check --workspace --all-targets"
	@echo "  make bench-flux Time flux replay on a synthetic capture (BENCH_ARGS=\"--packets 120000 --runs 3\")"
	@echo "  make version    Show CDT bundle manifest"
	@echo "  make release-artifacts  Build local .deb/tarballs (VERSION=0.1.0)"
	@echo "  make verify-release-artifacts  Verify build outputs and SHA256SUMS"

script-test:
	python3 -m unittest discover -s .github/scripts -p 'cdt_versions*.py'
	python3 -m unittest discover -s .github/scripts -p 'pr_version_comment_test.py'
	bash .github/scripts/check_release_assets_complete_test.sh
	bash .github/scripts/release_arch_build_needed_test.sh

test: fmt-check clippy unit script-test

fmt-check:
	$(CARGO) fmt --all -- --check

fmt:
	$(CARGO) fmt --all

clippy:
	$(CARGO) clippy $(CLIPPY_FLAGS)

unit:
	$(CARGO) build -p flux --bin flux --example make-fixtures
	$(CARGO) test --workspace

build:
	$(CARGO) build --workspace

check:
	$(CARGO) check --workspace --all-targets

bench-flux:
	$(CARGO) build --release -p flux --bin flux --example flux-bench
	$(CARGO) run --release -q -p flux --example flux-bench -- $(BENCH_ARGS)

version:
	@python3 .github/scripts/cdt-versions.py show
	@$(CARGO) run -q -p cdt -- version

release-artifacts:
	VERSION=$(VERSION) bash .github/scripts/build-release-artifacts.sh

verify-release-artifacts:
	VERSION=$(VERSION) bash .github/scripts/verify-release-artifacts.sh
