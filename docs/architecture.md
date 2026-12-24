# Repository Architecture

`xflock` is a multi-language repository housing independent, wire-compatible
implementations of one normative on-disk locking protocol in **Python**, **Rust**, and
**TypeScript**.

## Symmetric Multi-Language Layout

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
│   ├── architecture.md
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

## Why Symmetric Language Subdirectories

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

1. **`xf-1q7g`:** Multi-language repository layout, CI, and exact Python port from
   `strif` PR #25 (preserving `mkdir_lock` names for end-to-end verification).
2. **`xf-2r3o`:** Systematic rename (`mkdir_lock` → `xflock`, `MkdirLock` → `XfLock`,
   `mkdir_lock/v1.0` → `xflock/v1.0`, and HMAC domain + normative test vectors) using
   `repren`.
3. **`xf-t1q8`:** Wire-compatible Rust crate in `rust/` following
   [xflock-spec.md](xflock-spec.md), the Rust implementation notes in
   [xflock-notes.md](xflock-notes.md#implementing-xflockv10-in-rust), and `tbd` Rust
   guidelines.
4. **`xf-qtim`:** Wire-compatible TypeScript/Node.js package in `typescript/` following
   `tbd` TypeScript guidelines.
5. **`xf-obj2`:** Shared cross-language conformance and interoperability test suite
   verifying Python, Rust, and TypeScript processes contending on the same lock paths.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
