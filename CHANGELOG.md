# Changelog

All notable user-facing changes to `xflock` are documented here.
The repository version in [`VERSION`](VERSION) follows
[Semantic Versioning](https://semver.org/) and is shared across the Python, Rust, and
TypeScript packages.

## [Unreleased]

## [0.1.0]

Initial multi-language release implementing the normative `xflock/v1.0` wire protocol
across Python, Rust, and TypeScript.

### Features

- **Normative `xflock/v1.0` directory mutex protocol**: Cross-platform, `flock`-free
  advisory file locking safe across local disks, VM and container volumes, SMB,
  FAT/exFAT, and default-option NFSv3/v4, using staged `owner-<token>.json` commits,
  token-named ABA-safe retirement, bounded sidecar pruning, and fail-closed local
  dead-owner reclamation.
- **Python package (`xflock`, Python 3.11 or newer)**: Zero-dependency standard-library
  implementation providing `xflock`, `acquire_xflock`, `release_xflock`, `XfLock`,
  `LockTimeoutError`, `LockLostError`, and `LockHolderState`.
- **Rust crate (`xflock`, Edition 2024, MSRV 1.85)**: Native library with minimal OS
  bindings (`libc` on Unix, narrow `windows-sys` features on Windows) providing
  `with_xflock`, `acquire_xflock`, `release_xflock`, `XfLock` with explicit consuming
  `release` and panic-safe `Drop`, `LockOptions`, and typed `LockError`.
- **TypeScript package (`xflock`, Node.js 20 or newer)**: Zero-dependency ESM package
  with `.d.mts` declarations, strict RFC 8259 `bigint` JSON parsing, non-blocking async
  contention with `AbortSignal`, and `Symbol.dispose` and `Symbol.asyncDispose` support,
  providing `withXflock`, `withXflockSync`, `acquireXflock`, `acquireXflockSync`,
  `releaseXflock`, `releaseXflockSync`, `XfLock`, `LockTimeoutError`, and
  `LockLostError`.
- **Cross-language interoperability**: Python, Rust, and TypeScript processes contend
  safely on shared lock directories, support cross-language operator release by token,
  reclaim proven-dead local holders across languages, and preserve forward compatibility
  with additive `xflock/v1.x` owner records.

### Documentation

- **Protocol and operations documentation**: Added the normative `xflock/v1.0` wire
  specification (`docs/xflock-spec.md`), design rationale and operational boundaries
  (`docs/xflock-reference.md`), implementation notes (`docs/xflock-notes.md`),
  network-filesystem QA runbook (`docs/network-fs-qa.md`), and release publishing guide
  (`docs/publishing.md`).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
