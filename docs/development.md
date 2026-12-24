# Development

## Setting Up `uv` (Python)

The Python package in `python/` uses [uv](https://docs.astral.sh/uv/) following
[simple-modern-uv](https://github.com/jlevy/simple-modern-uv) practices.
Install `uv` (`>=0.13.10,<0.14`, matching `python/uv.toml`) before running local targets.

## Basic Developer Workflows

The root `Makefile` provides one quality entry point in both fix and verify-only modes.
(GitHub Actions call `uv` directly rather than going through `make`.)

```shell
# Select only the checked-in python/uv.toml so ambient user configuration cannot alter
# dependency resolution or make python/uv.lock nonportable. The Makefile sets this itself.
export UV_CONFIG_FILE="$PWD/python/uv.toml"

# Install all dependencies and create python/.venv:
make install

# Locked install matching CI: fails if python/uv.lock is stale and never rewrites it.
make install-locked

# Run install, lint (fix mode), and tests:
make

# Auto-fix formatting and lint issues:
make lint

# Verify-only lint matching CI (does not modify files or python/uv.lock):
make lint-check

# Run tests against the locked lockfile:
make test

# Full verify-only handoff gate, matching CI (uv lock --check, lint-check, and tests):
make check

# Build the Python wheel and sdist offline from the locked build group:
make build

# Build and verify sdist hygiene, sdist pytest, wheel metadata, and isolated venv smoke test:
make verify-package

# Upgrade dependencies within the 14-day cool-off window:
make upgrade

# Remove build and cache artifacts:
make clean
```

Language-scoped targets (`make python-check`, `make python-test`, `make python-build`,
etc.) run the Python subset explicitly; future Rust and TypeScript ports will register
`rust-*` and `ts-*` targets behind the same root targets.

To run `pytest` directly on one test file:

```shell
UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked pytest python/tests/test_mkdir_locking.py -k basic
```

## Supply-Chain Hardening

See [SUPPLY-CHAIN-SECURITY.md](../SUPPLY-CHAIN-SECURITY.md) for the repository-wide
14-day dependency cool-off and lockfile policy.

For Python specifically:

- `python/uv.toml` is the single source of truth for `required-version` and
  `exclude-newer = "14 days"`.
- Both `Makefile` (`unexport UV_EXCLUDE_NEWER`) and CI set `UV_CONFIG_FILE` to
  `python/uv.toml` and never override `UV_EXCLUDE_NEWER` in the environment.
- Package builds use `uv sync --project python --locked --only-group build` followed by
  `uv build --clear --no-build-isolation --offline` so build backends cannot drift from
  `python/uv.lock`.

## Testing on Network Filesystems

See [network-fs-qa.md](network-fs-qa.md) for loopback NFS/SMB, disk-format, and
multi-host QEMU VM verification commands.

## Publishing Releases

See [publishing.md](publishing.md) for the tag-driven OIDC release process.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
