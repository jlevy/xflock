# Makefile for xflock multi-language development workflows.
# See docs/development.md for repository layout and workflow details.
# Note: GitHub Actions call toolchains directly, not this Makefile.

.DEFAULT_GOAL := default

# Use only the checked-in python/uv.toml (which sets required-version and exclude-newer).
# Otherwise uv merges user- and system-level settings into python/uv.lock, which can make
# it fail on another machine.
UV_CONFIG_FILE := $(CURDIR)/python/uv.toml
export UV_CONFIG_FILE

# Keep python/uv.toml as the single source of truth for exclude-newer so an ambient
# UV_EXCLUDE_NEWER never makes python/uv.lock appear stale under --locked targets.
unexport UV_EXCLUDE_NEWER

PYTHON_DIR := python
RUST_DIR := rust
TS_DIR := typescript
DIST_DIR := dist

.PHONY: default install install-locked lint lint-check test check upgrade build verify-package clean \
	conformance diff-fuzz verify-release-plan generate-vectors-check check-spec-coverage check-test-mapping \
	python-install python-install-locked python-lint python-lint-check python-test python-check \
	python-upgrade python-build python-verify-package \
	rust-lint rust-lint-check rust-cross-lint rust-test rust-coverage rust-check rust-build rust-verify-package \
	ts-install ts-install-locked ts-lint ts-lint-check ts-test ts-check ts-build ts-verify-package

default: install lint test

install: python-install ts-install

# Locked sync for verification and build targets; fails instead of rewriting lockfiles.
install-locked: python-install-locked ts-install-locked

lint: python-lint rust-lint ts-lint

# Check-only lint, matching CI (does not modify files or lockfiles).
lint-check: python-lint-check rust-lint-check ts-lint-check

test: python-test rust-test ts-test

# Verify-only handoff gate, matching CI (does not modify files or lockfiles).
check: python-check rust-check ts-check generate-vectors-check check-spec-coverage check-test-mapping verify-release-plan diff-fuzz
	uv run --project $(PYTHON_DIR) --locked pytest conformance/tests

diff-fuzz:
	uv run --project $(PYTHON_DIR) --locked python conformance/diff_fuzz.py
	uv run --project $(PYTHON_DIR) --locked python conformance/diff_fuzz.py --count 140 --self-test-detect-divergence

verify-release-plan:
	uv run --project $(PYTHON_DIR) --locked python devtools/verify_release_plan.py

generate-vectors-check:
	uv run --project $(PYTHON_DIR) --locked python devtools/generate_vectors.py --check

check-spec-coverage:
	uv run --project $(PYTHON_DIR) --locked python devtools/check_spec_coverage.py

check-test-mapping:
	uv run --project $(PYTHON_DIR) --locked python devtools/check_test_mapping.py

conformance:
	uv run --project $(PYTHON_DIR) --locked pytest conformance/tests
	uv run --project $(PYTHON_DIR) --locked python conformance/run_packaged_suite.py --build-python-wheel --build-rust-crate --build-ts-package
	uv run --project $(PYTHON_DIR) --locked python conformance/cli/run_cli_conformance.py --build-python-wheel

upgrade: python-upgrade

build: python-build rust-build ts-build

verify-package: python-verify-package rust-verify-package ts-verify-package

# ---- Python targets (simple-modern-uv) ----

python-install:
	uv sync --project $(PYTHON_DIR) --all-extras --all-groups

python-install-locked:
	uv sync --project $(PYTHON_DIR) --locked --all-extras --all-groups

python-lint:
	uv run --project $(PYTHON_DIR) python devtools/lint.py

python-lint-check:
	uv run --project $(PYTHON_DIR) --locked python devtools/lint.py --check

python-test:
	uv run --project $(PYTHON_DIR) --locked pytest $(PYTHON_DIR)/tests

python-check:
	uv lock --project $(PYTHON_DIR) --check
	uv run --project $(PYTHON_DIR) --locked python devtools/lint.py --check
	uv run --project $(PYTHON_DIR) --locked pytest $(PYTHON_DIR)/tests

python-upgrade:
	uv sync --project $(PYTHON_DIR) --upgrade --all-extras --all-groups

# Install only the locked build group so `--no-build-isolation` cannot silently
# drift from `[build-system].requires` (matching CI).
python-build:
	uv sync --project $(PYTHON_DIR) --locked --only-group build
	py="$$(uv run --project $(PYTHON_DIR) --no-sync python -c 'import sys; sys.stdout.write(sys.executable)')" && \
		uv build --clear --no-build-isolation --offline --python "$$py" --out-dir $(DIST_DIR) $(PYTHON_DIR)
	rm -f $(DIST_DIR)/.gitignore

python-verify-package: python-build
	uv run --project $(PYTHON_DIR) --locked python devtools/verify_package.py --dist-dir $(DIST_DIR)

# ---- Rust targets (Edition 2024, MSRV 1.85) ----

rust-lint:
	cargo fmt --manifest-path $(RUST_DIR)/Cargo.toml --all

rust-lint-check:
	cargo fmt --manifest-path $(RUST_DIR)/Cargo.toml --all -- --check
	cargo clippy --manifest-path $(RUST_DIR)/Cargo.toml --locked --all-targets -- -D warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path $(RUST_DIR)/Cargo.toml --locked --no-deps
	cargo deny --manifest-path $(RUST_DIR)/Cargo.toml --locked check

rust-cross-lint:
	uv run --project $(PYTHON_DIR) --locked python devtools/check_rust_cross_lint.py

rust-test:
	XFLOCK_CONFORMANCE_DIR="$(CURDIR)/conformance" cargo test --manifest-path $(RUST_DIR)/Cargo.toml --locked

# Needs the cargo-llvm-cov and llvm-tools that docs/development.md names. Not part of rust-check.
rust-coverage:
	XFLOCK_CONFORMANCE_DIR="$(CURDIR)/conformance" cargo llvm-cov --manifest-path $(RUST_DIR)/Cargo.toml --locked --summary-only --fail-under-lines 90

rust-check: rust-lint-check rust-cross-lint rust-test

rust-build:
	cargo build --manifest-path $(RUST_DIR)/Cargo.toml --locked --release

rust-verify-package:
	uv run --project $(PYTHON_DIR) --locked python devtools/verify_rust_package.py

# ---- TypeScript targets (pnpm, zero runtime deps) ----

ts-install:
	pnpm --dir $(TS_DIR) install

ts-install-locked:
	pnpm --dir $(TS_DIR) install --frozen-lockfile

ts-lint:
	pnpm --dir $(TS_DIR) run lint:fix
	pnpm --dir $(TS_DIR) run format

ts-lint-check:
	pnpm --dir $(TS_DIR) run typecheck
	pnpm --dir $(TS_DIR) run lint
	pnpm --dir $(TS_DIR) run lint:contract
	pnpm --dir $(TS_DIR) run format:check

ts-test:
	pnpm --dir $(TS_DIR) run test:coverage

ts-check: ts-install-locked ts-lint-check ts-test
	pnpm --dir $(TS_DIR) run build
	pnpm --dir $(TS_DIR) run publint

ts-build:
	pnpm --dir $(TS_DIR) run build

ts-verify-package: ts-install-locked
	uv run --project $(PYTHON_DIR) --locked python devtools/verify_ts_package.py

clean:
	-rm -rf $(DIST_DIR)/
	-rm -rf $(PYTHON_DIR)/dist/
	-rm -rf $(PYTHON_DIR)/*.egg-info/
	-rm -rf $(PYTHON_DIR)/.pytest_cache/
	-rm -rf $(RUST_DIR)/target/
	-rm -rf $(TS_DIR)/dist/
	-rm -rf $(TS_DIR)/coverage/
	-rm -rf .pytest_cache/
	-rm -rf .ruff_cache/
	-rm -rf $(PYTHON_DIR)/.ruff_cache/
	-rm -rf .mypy_cache/
	-rm -rf $(PYTHON_DIR)/.venv/
	-rm -rf .venv/
	-find . -type d -name "__pycache__" -exec rm -rf {} +
