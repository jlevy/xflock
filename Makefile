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
DIST_DIR := dist

.PHONY: default install install-locked lint lint-check test check upgrade build verify-package clean \
	conformance generate-vectors-check check-spec-coverage check-test-mapping \
	python-install python-install-locked python-lint python-lint-check python-test python-check \
	python-upgrade python-build python-verify-package

default: install lint test

install: python-install

# Locked sync for verification and build targets; fails instead of rewriting lockfiles.
install-locked: python-install-locked

lint: python-lint

# Check-only lint, matching CI (does not modify files or lockfiles).
lint-check: python-lint-check

test: python-test

# Verify-only handoff gate, matching CI (does not modify files or lockfiles).
check: python-check generate-vectors-check check-spec-coverage check-test-mapping
	uv run --project $(PYTHON_DIR) --locked pytest conformance/tests

generate-vectors-check:
	uv run --project $(PYTHON_DIR) --locked python devtools/generate_vectors.py --check

check-spec-coverage:
	uv run --project $(PYTHON_DIR) --locked python devtools/check_spec_coverage.py

check-test-mapping:
	uv run --project $(PYTHON_DIR) --locked python devtools/check_test_mapping.py --check

conformance:
	uv run --project $(PYTHON_DIR) --locked pytest conformance/tests
	uv run --project $(PYTHON_DIR) --locked python conformance/run_conformance.py --build-python-wheel
	uv run --project $(PYTHON_DIR) --locked python conformance/interop.py --build-python-wheel
	uv run --project $(PYTHON_DIR) --locked python conformance/interop.py --build-python-wheel --self-test-broken-lock

upgrade: python-upgrade

build: python-build

verify-package: python-verify-package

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

clean:
	-rm -rf $(DIST_DIR)/
	-rm -rf $(PYTHON_DIR)/dist/
	-rm -rf $(PYTHON_DIR)/*.egg-info/
	-rm -rf $(PYTHON_DIR)/.pytest_cache/
	-rm -rf .pytest_cache/
	-rm -rf .ruff_cache/
	-rm -rf $(PYTHON_DIR)/.ruff_cache/
	-rm -rf .mypy_cache/
	-rm -rf $(PYTHON_DIR)/.venv/
	-rm -rf .venv/
	-find . -type d -name "__pycache__" -exec rm -rf {} +
