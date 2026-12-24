# Development

`xflock` is a multi-language repository housing independent, wire-compatible
implementations of one normative on-disk locking protocol in **Python**, **Rust**, and
**TypeScript**.

## Repository Layout

```text
xflock/
├── python/                  # Python package (simple-modern-uv: uv, ruff, basedpyright, pytest)
│   ├── pyproject.toml
│   ├── uv.toml              # Single source of truth for uv required-version and 14-day cool-off
│   ├── uv.lock
│   ├── README.md            # Self-contained PyPI package README
│   ├── LICENSE
│   ├── src/xflock/
│   └── tests/
├── rust/                    # Planned Rust crate (xf-t1q8; modeled on fdu / tbd Rust guidelines)
│   └── README.md
├── typescript/              # Planned TypeScript package (xf-qtim; tbd TypeScript guidelines)
│   └── README.md
├── docs/                    # Shared normative specification, QA runbooks, and project guides
│   ├── xflock-reference.md
│   ├── xflock-spec.md
│   ├── xflock-notes.md
│   ├── network-fs-qa.md
│   ├── development.md
│   └── publishing.md
├── devtools/                # Shared linting, package verification, and live network-FS QA harness
│   ├── lint.py
│   ├── verify_package.py
│   ├── verify_network_fs.py
│   └── netfs/
├── .github/workflows/       # CI, pre-release network-FS verification, and OIDC publishing
├── Makefile                 # Unified local quality entry point across all languages
├── SUPPLY-CHAIN-SECURITY.md
├── AGENTS.md
└── README.md
```

### Why Symmetric Language Subdirectories

Unlike a single-engine binding repository (where Python wraps a Rust core via PyO3),
`xflock` ships **independent native implementations** with zero third-party runtime
dependencies in each language:

- **No manifest collisions:** `python/pyproject.toml`, `rust/Cargo.toml`, and
  `typescript/package.json` each own their ecosystem lockfile, cool-off policy, and
  packaged distribution metadata cleanly without escaping `..`.
- **One normative wire contract:** [xflock-spec.md](xflock-spec.md) is the single
  language-neutral specification. Any Python, Rust, or TypeScript process conforming to
  it safely shares lock paths on Linux, macOS, Windows, NFS, and SMB.
- **One unified local gate:** Root `Makefile` exposes `make check`, `make lint`,
  `make lint-check`, `make test`, `make build`, and `make verify-package`, delegating to
  language-scoped targets (`python-*`, and later `rust-*`, `ts-*`, and `interop-*`).

## Roadmap

Work is tracked in `tbd` under epic `xf-gwxu`:

1. **Python reference package (`python/`):** Zero-dependency `xflock/v1.0`
   implementation, full test suite, and live kernel NFS/SMB verification harness.
2. **`xf-2h2e`:** Language-neutral conformance suite (`conformance/`) with `XF-*`
   requirement coverage, declarative vectors, black-box scenarios, fault catalog, and
   residual test mapping.
3. **`xf-t1q8`:** Wire-compatible Rust crate in `rust/` following
   [xflock-spec.md](xflock-spec.md), the Rust implementation notes in
   [xflock-notes.md](xflock-notes.md#implementing-xflockv10-in-rust), and `tbd` Rust
   guidelines.
4. **`xf-qtim`:** Wire-compatible TypeScript/Node.js package in `typescript/` following
   `tbd` TypeScript guidelines.
5. **`xf-obj2`:** Three-way cross-language conformance and interoperability test suite
   verifying Python, Rust, and TypeScript processes contending on the same lock paths.
6. **`xf-5z8h`:** Synchronized multi-channel release workflow across PyPI, crates.io, and
   npm.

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
UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked pytest python/tests/test_xflock.py -k basic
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
