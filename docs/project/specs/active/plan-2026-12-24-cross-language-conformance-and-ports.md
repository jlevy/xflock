---
title: Cross-Language Conformance Testing and Synchronized Rust and TypeScript Ports
description: Architectural plan for a language-neutral five-tier conformance and parity verification suite applied to Python first, then used to drive exact wire-compatible Rust and TypeScript implementations and synchronized multi-channel releases.
author: Joshua Levy (github.com/jlevy) with LLM assistance
date: 2026-12-24
status: active
---
# Feature: Cross-Language Conformance Testing and Synchronized Rust and TypeScript Ports

**Date:** 2026-12-24 (last updated 2026-12-24)

**Author:** Joshua Levy (with LLM assistance)

**Status:** Active (Phases 1–4 implemented; pending post-`v0.1.0` compat fixtures and live registry bootstrap `xf-gk07`)

## Overview

This specification defines the architecture, language-neutral testing strategy, quality
gates, and multi-channel release choreography required to port `xflock/v1.0` from Python
into exact, wire-compatible **Rust** (`rust/`) and **TypeScript** (`typescript/`)
implementations without duplicating test logic or allowing behavioral drift.

The central design rule is **one normative wire contract, one shared language-neutral
conformance corpus, and one explicit parity classifier**, applied to the Python
reference implementation first and then executed identically against the packaged Rust
and TypeScript artifacts on every commit.

## Goals

- **Spec-to-test and reference-suite traceability:** Assign stable requirement
  identifiers (`XF-*`) to every normative RFC 2119 clause in `docs/xflock-spec.md`,
  prefer shared language-neutral tests wherever possible, and backstop them with a
  cross-language test map (`conformance/test-mapping/test-mapping.json`) in which every
  Python test in `test_xflock.py` names a catalog fault, a scenario, a vector, a native
  test per port, or a reason why it is Python-only.
- **Language-neutral verification first:** Strengthen Python’s pre-port line and branch
  coverage first, enumerate finite Layer 0 input surfaces up front, generate expected
  conformance outputs directly from the pinned Python reference implementation, and run
  the five-tier verification pyramid (`conformance/` and `devtools/netfs/`) unchanged
  against Python, Rust, and TypeScript.
- **Exact parity with zero silent drift:** Enforce cross-language wire, liveness,
  error-category, and on-disk state parity using `fdu`-style explicit artifact paths,
  surface provenance sentinels, and mechanically checked deviation classes with
  zero-orphan and polluted-fixture meta-tests.
- **Live cross-language interoperability:** Verify Python, Rust, and TypeScript
  processes contending simultaneously on the same lock directories—including `SIGKILL`
  crash recovery, operator release by token, mixed-case volume aliasing, forward
  `xflock/v1.1` compatibility, and live host identity agreement—across Linux, macOS,
  Windows, loopback NFSv4.2/4.1/3, loopback SMB 3.0 (`serverino` and `noserverino`),
  local disk formats, and multi-host QEMU VMs.
- **Symmetric four-module architecture:** Mirror Python’s strictly acyclic four-layer
  module DAG (`protocol` → `fs` → `liveness` → `locking`) identically in Rust and
  TypeScript so every implementation shares one mental model and one narrow internal
  fault-injection boundary.
- **Unified quality and supply-chain floor across all ecosystems:** Apply the combined
  engineering defaults of `simple-modern-uv`, `../fdu`, `../tbd`,
  `../rust-porting-playbook`, and `tbd` guidelines—14-day dependency cool-offs,
  committed lockfiles, disabled install scripts, SHA-pinned workflows, quantitative
  coverage floors, offline packaged-artifact smoke tests, strict verify-only CI gates,
  and a unified rehearse-and-publish release workflow.

## Non-Goals

- **Changing `xflock/v1.0` wire semantics:** The protocol in `xflock/v1.0` is already
  hardened and verified against live NFS and SMB kernels; this plan ports and verifies
  it faithfully rather than redesigning it.
- **PyO3 or single-engine language bindings for Python:** Python stays a zero-dependency
  pure-stdlib package (`python/`, universal `py3-none-any` wheel); Rust (`rust/`) is an
  independent native crate. See
  [Performance Profile and Why Python Stays Pure-Stdlib](#performance-profile-and-why-python-stays-pure-stdlib-no-pyo3)
  for the measured breakdown showing why PyO3 is unnecessary for Python while TypeScript
  faces a distinct syscall trade-off ([Open Question 1](#open-questions)).
- **Supporting object-store or SFTP FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`,
  `sshfs`):** These remain unsupported across all three languages.
- **Rewriting `python/tests/test_xflock.py` from scratch:** Standalone Python tests
  remain active inside the sdist while authoritative shared vectors and black-box
  scenarios live in `conformance/`.

## Background

### Current Baseline (`python/` and `devtools/netfs/`)

On `main` (`f89f91d`, with PR #5 splitting documentation into `xflock-reference.md`,
`xflock-spec.md`, and `xflock-notes.md` and PR #6 splitting `locking.py` into the
four-layer DAG `_protocol.py` → `_fs.py` → `_liveness.py` → `locking.py`), the
repository already provides a substantial single-language test foundation:

| Surface | Volume | Measured Breakdown |
| --- | ---: | --- |
| `python/tests/test_xflock.py` | 11,083 LOC (194 test functions, 303 collected items) | 4 meta/surface/AST tests; 4 pure wire/schema/parser tests; 11 pure Rule 6 liveness and `/proc` decision tests; 59 real-FS black-box and real-process tests (including Linux `unshare` PID namespaces and fork-into-PID-1); 116 fault-injection and OS-boundary tests (lost NFSv3 `RENAME`, `ESTALE`, SMB `EIO`/`ENOTDIR`/`.__smb*`/`noserverino`, `fsync` ordering, close-time flush errors, Win32 handle/reparse retries, sticky parent and `overflowuid`) |
| `python/tests/test_{docs_and_workflows,verify_network_fs,verify_package}.py` | 373 LOC (11 test functions, 12 collected items) | Workflow security invariants, README execution, package hygiene, overlap-oracle negative probe |
| `devtools/verify_network_fs.py` and `devtools/netfs/*` | 2,337 LOC (7 files) | `CLOCK_MONOTONIC` overlap oracle (with `--self-test-broken-lock` negative probe), `SIGKILL` stress, loopback NFSv4.2/4.1/3, SMB 3.0, and btrfs/xfs/vfat/exfat/tmpfs/overlayfs (`loopback.sh`), stale-cache fuzzer (`stale_cache_fuzz.py`), Linux SMB client bug reproducers (`smb_client_bugs.py`), cross-host witness (`lock_witness.py`), and QEMU multi-host VM lab (`multihost_lab.py`) |

### Performance Profile and Why Python Stays Pure-Stdlib (No PyO3)

Unlike CPU-bound tools where a Rust port delivers 10–40× speedups, `xflock` is
**kernel-syscall and I/O bound**: every acquire-and-release cycle executes roughly 25
filesystem metadata operations (`mkdir`, `open`, `write`, `fsync`, `rename`, `lstat`,
`listdir`, `utime`, `unlink`, `rmdir`). Measured uncontended Python `acquire_xflock()`
and `release()` cycles (`getrusage` over 200 iterations on local Apple Silicon APFS SSD,
warm identity cache, plus Linux ext4 and network-mount figures from
[xflock-reference.md](../../../xflock-reference.md)) show where time is spent:

| Workload | Total wall / cycle | Python user CPU | OS kernel / I/O | Max theoretical Rust speedup |
| --- | ---: | ---: | ---: | --- |
| Local APFS SSD, `fsync=False` | `1.230 ms` | `0.273 ms` (22.2%) | `0.957 ms` (77.8%) | ~1.25–1.3× (~0.25 ms saved) |
| Local APFS SSD, `fsync=True` | `1.369 ms` | `0.315 ms` (23.0%) | `1.054 ms` (77.0%) | ~1.25–1.3× (~0.25 ms saved) |
| Linux ext4, `fsync=True` | `~2.25 ms` | `~0.30 ms` (~13%) | `~1.95 ms` (~87%) | ~1.15× |
| NFS / SMB mounts or contended waits | `5–50+ ms` (plus `50–1000 ms` poll) | `~0.30 ms` (<1–5%) | `5–50+ ms` RPCs | ~1.0× (indistinguishable) |

Four architectural conclusions follow directly from this profile:

1. **No PyO3 wheel for Python:** Wrapping Rust `xflock` in PyO3 would replace a single
   ~35 KB universal `py3-none-any.whl` (working out of the box on glibc, musl, arm64,
   riscv64, FreeBSD, PyPy, free-threaded 3.13t/3.14t, and upcoming Python minors) with a
   10–15 target binary wheel matrix just to save ~0.25 ms on local uncontended locks—an
   API explicitly designed for coarse critical sections (for microsecond local-only
   locking, kernel `flock(2)` is ~0.03 ms regardless of language).
2. **Python already has 100% syscall completeness:** Through stdlib `os` and lazy
   `ctypes`, Python already calls exact `MoveFileExW(..., 0)`, `fsync`, `close(2)`,
   `O_NOFOLLOW | O_NONBLOCK`, `statfs64`, `proc_pidinfo`, `gethostuuid`, `O_PATH` and
   `fdinfo`, and `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)`. There is no OS correctness
   gap for Rust to close in Python. (If local Python latency ever matters, `cProfile`
   shows ~55 `pathlib.Path` allocations per cycle, so replacing hot-path `Path` joins
   with `str` and `os.path.join` would trim Python’s ~0.27 ms share without leaving
   stdlib.)
3. **Independent implementations strengthen correctness:** Keeping Python and Rust as
   genuinely independent implementations allows Tier 2 parity and Tier 3 differential
   fuzzing to catch subtle protocol bugs that a single Rust core wrapped in PyO3 would
   share identically across both languages.
4. **Why Rust and TypeScript have different economics:** Native Rust applications gain
   zero-Python startup, minimal memory, and native RAII/`tokio` ergonomics from a
   first-class `rust/` crate. TypeScript (`Open Question 1`) has real Node.js/libuv OS
   gaps—unsafe Windows `MOVEFILE_REPLACE_EXISTING` rename semantics and macOS
   `F_FULLFSYNC` (~10–40 ms per `fsync`, 10–20× slower than `fsync(2)`). A separate native
   package would therefore have a correctness and latency case that PyO3 lacks in Python.

### Why Naive Porting Fails

Porting a 4.6k-LOC systems library by hand-translating tests into each language creates
four predictable failure modes:

1. **Coverage mistaken for parity:** Independent test suites can each pass while two
   implementations silently disagree on `machine_id` normalization, `start_ticks`
   bounds, Windows hostname casing, or SMB `ENOTDIR` handling.
2. **Fixture divergence:** Copying JSON records or edge-case inputs into `python/`,
   `rust/`, and `typescript/` causes edge cases fixed in one language to go untested in
   the others.
3. **Host-runtime syscall and parser traps:** Higher-level standard libraries silently
   violate `xflock/v1.0` invariants:
   - Rust’s `std::fs::rename` and Node.js/libuv’s `uv_fs_rename` on Windows both pass
     `MOVEFILE_REPLACE_EXISTING`, which can overwrite a directory symlink, NTFS
     junction, or existing retire receipt.
   - Rust’s `File::sync_all()` and Node.js’s `fs.fsyncSync()` on macOS invoke
     `F_FULLFSYNC` (~10–40 ms per call; `ENOTSUP`/`ENOTTY` on some mounts) instead of
     `fsync(2)`.
   - Rust’s `File::drop` discards Unix NFS `close(2)` flush errors.
   - JavaScript’s `JSON.parse()` decodes every number as IEEE-754 float64, corrupting
     64-bit `start_ticks` values above `2^53 - 1` and accepting float literals such as
     `1.0` as integers (Node 20 LTS ships V8 11.3, which lacks ES2024 `context.source`).
4. **Silent test weakening and empty gates:** Skipping OS-specific tests when a runner
   lacks privileges, falling back to `PATH` binaries during parity runs, or letting a
   broad deviation matcher absorb unrelated regressions turns failures into silent
   passes.

### Precedents in Sibling Repositories and `tbd` Guidelines

This plan combines verified controls from five sources:

- **`tbd` guidelines:** `general-testing-rules`, `golden-testing-guidelines`,
  `filesystem-rules`, `rust-project-setup`, `rust-lint-format-rules`,
  `rust-testing-rules`, `rust-filesystem-rules`, `rust-release-rules`,
  `typescript-lint-format-rules`, `typescript-rules`, `ci-and-gates-rules`,
  `release-engineering-rules`, `supply-chain-hardening`, and
  `general-eng-agent-principles`.
- **`simple-modern-uv`:** `uv.toml` single-source 14-day cool-off, `--locked` offline
  `--no-build-isolation` builds, isolated wheel/sdist verification, and live kernel
  NFS/SMB CI gates.
- **`../fdu`:** Single authoritative product version, rehearse-and-publish release
  workflow with protected `release` environment, `cargo-deny`, `cargo-semver-checks`,
  two-mode cross-target Rust linting (`make cross-lint`), and mechanical parity
  deviation classes with zero-orphan and polluted-fixture meta-tests.
- **`../tbd` and `supply-chain-hardening`:** `pnpm` workspace lockfile discipline
  (`--frozen-lockfile`, `onlyBuiltDependencies`/`allowBuilds`, and `pnpm-workspace.yaml`
  `minimumReleaseAge: 20160` with `ignoreScripts: true` and `blockExoticSubdeps: true`),
  ESM `tsdown` with `.d.mts`, `publint`, ESLint config-contract checks, and npm
  provenance publishing.
- **`../rust-porting-playbook`:** Non-negotiable porting governance principles
  (`porting-principles-and-antipatterns.md`), pre-port coverage strengthening and
  preemptive syntactic surface enumeration (`test-coverage-for-porting.md`,
  `python-to-rust-test-coverage-playbook.md`), filesystem operation policy matrices and
  isolated full-tree error-parity validation (`filesystem-heavy-cli-porting.md`),
  auto-discovered cross-language test mapping (`cross-language-test-mapping.md`),
  module-level traceability and `HACK:`/`FIXME:` inventories
  (`python-to-rust-porting-rules.md`), and two-mode ongoing synchronization with
  empirical pre-port verification (`python-to-rust-sync-release-workflow.md`).

## Design

### Approach

#### 1. Symmetric Four-Layer Acyclic Architecture Across All Languages

Every implementation obeys the same strict, acyclic four-layer dependency DAG enforced
by automated structural checks:

```text
Layer 0: protocol   Pure wire contract, constants, error taxonomy, strict RFC 8259
                    parser (bigint u64 in TS), token/name/path/JSON validation,
                    HMAC-SHA256 machine_id derivation, and two-stage lazy pure Rule 6
                    liveness decision functions (zero OS syscalls)
            ▲
Layer 1: fs         Narrow platform OS and filesystem boundary: non-replacing rename
                    (MoveFileExW(..., 0) on Windows), direct fsync and checked close(2),
                    O_NOFOLLOW|O_NONBLOCK regular-file reads, statfs and mountinfo
                    local-FS gate, Linux SMB detection, utimensat no-follow touch,
                    Win32 retries, \\?\ verbatim long-path normalization
            ▲   ▲
Layer 2: liveness   Platform process identity and lazy probing: live host, raw machine
                    ID, authentic boot_id, Linux /proc NStgid/pidns/timens/stat, macOS
                    proc_pidinfo/gethostuuid, Windows OpenProcess/GetProcessTimes,
                    fork-generation counter, immutable identity cache -> calls Layer 0’s
                    two-stage Rule 6 evaluator without eager OS probes
            ▲   ▲   ▲
Layer 3: locking    100% platform-neutral core state machine and public API: staging,
                    commit, inspection, Rule 5 bounded sidecar pruning, Rule 4 unified
                    retirement and dead-owner reclaim, contention/reconcile/rollback,
                    timeout diagnostics, handle lifecycle
```

| Layer | Python (`python/src/xflock/`) | Rust (`rust/src/`) | TypeScript (`typescript/src/`) |
| --- | --- | --- | --- |
| Layer 0 | `_protocol.py` | `protocol.rs` (`#![forbid(unsafe_code)]`) | `protocol.ts` |
| Layer 1 | `_fs.py` | `fs.rs` (scoped `#[expect(unsafe_code)]` FFI only) | `fs.ts` |
| Layer 2 | `_liveness.py` | `liveness.rs` (scoped `#[expect(unsafe_code)]` FFI only) | `liveness.ts` |
| Layer 3 | `locking.py` | `locking.rs` (`#![forbid(unsafe_code)]`) | `locking.ts` |
| Public root | `__init__.py` | `lib.rs` | `index.ts` |

Three structural invariants keep the layers clean and preserve existing lazy-probing
guarantees:

- **Two-stage lazy pure Rule 6 evaluator in Layer 0:** Existing Python tests enforce
  that `_is_verified_local_filesystem()` runs *only* on differing `boot_id`, PID probing
  never runs when scope/`pidns`/`timens` fail, and Linux `/proc/stat` `btime` runs
  *only* when `start_ticks` is absent and `create_time` is present. Layer 0 therefore
  splits Rule 6 into two pure functions:
  1. `evaluate_scope(owner, local_scope, token_utc)` → `NeedPidProbe { need_create_time }`
     | `NeedEarlierBootFsCheck` | `Unknown`.
  2. `evaluate_earlier_boot(is_verified_local_fs, local_scope, boot_time_utc, token_utc)`
     and `evaluate_pid_probe(owner, local_os, probe_outcome)` → `Running | Dead | Unknown`.
  Layer 2 stays strictly lazy in production while Tier 1 JSON vectors exercise every
  branch in milliseconds with zero OS calls.
- **Strict RFC 8259 `bigint` JSON parser in TypeScript Layer 0:** `typescript/src/protocol.ts`
  implements a small, zero-dependency RFC 8259 tokenizer/parser (avoiding JS
  `JSON.parse()`) that decodes integer fields directly to `bigint`, rejects float
  literals (`1.0`, `1e2`) and booleans for integer fields, enforces `[1n, 2n**32n - 1n]`
  for `pid` and `[0n, 2n**64n - 1n]` for `start_ticks`, rejects `NaN`/`Infinity`
  anywhere including unknown keys, and enforces the 64 KiB UTF-8 byte cap.
- **Non-generic public handles over narrow internal `FsOps` / `ClockOps` seams:**
  In Rust, public `XfLock` is non-generic (backed by `RealFs`), delegating internally to
  `FsOps`-generic core functions so an internal test trait never leaks into the public
  API or complicates `Drop`. In TypeScript, Layer 3 accepts an internal `FsOps`/`ClockOps`
  object defaulting to real OS operations. In Python, `locking.py` keeps its existing
  `os.*` and module-qualified `_fs`/`_liveness` monkeypatch boundary (verified in PR #6).
- **Module traceability, workaround inventory, and translation-pitfall guards:**
  Every ported Rust and TypeScript module carries a top-of-file ordinary comment
  (`// Port of Python: python/src/xflock/_protocol.py`; reserving `//!` strictly for
  user-facing rustdoc checked under `RUSTDOCFLAGS="-D warnings"`), and major functions
  note their Python counterpart. After each port stabilizes, remove noisy per-line
  translation comments while keeping module headers and non-obvious parity comments, and
  run a visibility audit converting internal-only Rust `pub` items to `pub(crate)`. Mark
  any unavoidable platform or library workaround with searchable `HACK:` (intentional
  stable workaround with impact level) or `FIXME:` (pending resolution)—never `XXX:`.
  Every port explicitly guards against recurring translation traps: unanchored Rust/JS
  regexes versus Python `re.match`/`re.fullmatch`, `HashMap` iteration order versus
  Python insertion-ordered `dict` (use deterministic field order when serializing owner
  JSON), Unicode codepoint counting (`chars().count()` in Rust and `[...str].length` in
  JS, never UTF-8 byte length or UTF-16 `.length`) and char-boundary slicing, Rust
  Edition 2024 reserved keyword `gen`, `checked_*`/`saturating_*` arithmetic for
  untrusted integers, and never trimming or normalizing strings that Python preserves
  verbatim.

#### 2. Spec Traceability (`XF-*`) and Shared-First Residual Test Mapping

Because `xflock` owns Python, Rust, and TypeScript inside one repository, **shared tests
always take priority over duplicated per-language tests**: a behavior expressed once as
a Tier 1 JSON vector, Tier 2 black-box scenario, or Tier 3 cataloged fault exercises all
three languages with zero drift. At the same time, `python/tests/test_xflock.py` already
contains 194 battle-tested functions (303 collected items) capturing real kernel NFS and
SMB edge cases. To prevent any historical edge case or newly added Python test from
silently slipping through the cracks, CI enforces **two complementary completeness
gates**:

##### Top-Down Spec Coverage (`XF-*` IDs via `devtools/check_spec_coverage.py`)

Assign stable requirement IDs strictly to normative RFC 2119 clauses in
`docs/xflock-spec.md` (currently Part 2 of
[xflock-reference.md](../../../xflock-reference.md); non-normative implementation
details such as the 64-entry prune cap or fork-child notes remain in
`docs/xflock-notes.md` and are tracked separately in the fault catalog):

| Prefix | Normative Spec Section (`docs/xflock-spec.md`) | Representative Normative Clauses |
| --- | --- | --- |
| `XF-LAY-*` | Section 1: On-disk layout, permissions, foreign sidecars | `XF-LAY-01` (empty `<lock>/` is unlocked/in-transition), `XF-LAY-02` (tolerate vanishing `.locktmp/`), `XF-LAY-03` (never modify/delete foreign sidecars) |
| `XF-TOK-*` | Section 1: Token grammar, entropy, UTC extraction | `XF-TOK-01` (strict token regex and 48-byte max), `XF-TOK-02` (impossible UTC calendar fails closed to `unknown`) |
| `XF-NAM-*` | Section 1: Bounded text, path anchoring, name validation | `XF-NAM-01` (forbidden Unicode controls/bidi/surrogates and 255-codepoint cap), `XF-NAM-02` (Windows DOS reserved names, reserved characters such as `:`, and trailing `.`/space), `XF-NAM-03` (Kelvin-sign `.locktmp` fold and `NAME_MAX - 9`) |
| `XF-JSN-*` | Section 2: Owner JSON schema, versioning, `machine_id` HMAC | `XF-JSN-01` (strict RFC 8259 and 64 KiB cap), `XF-JSN-02` (`v1.x` additive minor accepted with unknown keys; `v2.*` fails closed), `XF-JSN-03` (booleans and floats rejected for `pid`/`start_ticks`; exact `[1, 2^32 - 1]` and `[0, 2^64 - 1]` bounds), `XF-JSN-04` (Linux writer rule: `create_time` emitted only with `start_ticks`), `XF-JSN-05` (`machine_id` HMAC-SHA256 derivation and vectors) |
| `XF-PUB-*` | Section 3.1: Publish (acquire) and reconciliation | `XF-PUB-01` (born non-empty stage rename via non-replacing rename), `XF-PUB-02` (lost `RENAME` reply reconciliation on `ENOENT` and contention), `XF-PUB-03` (refuse symlinks, NTFS junctions, reparse points, and FIFOs without blocking) |
| `XF-INS-*` | Section 3.2: Inspection | `XF-INS-01` (bounded non-blocking regular-file read), `XF-INS-02` (foreign sibling tolerance) |
| `XF-RET-*` | Section 3.3: Release and dead-owner reclaim | `XF-RET-01` (token-named retire receipt ABA safety), `XF-RET-02` (direct token-safe `unlink` fallback only when `.locktmp/` cannot be created/entered on `ENOSPC`/`EDQUOT`/`EACCES`/`EPERM`, and never on Linux SMB refused rename `EIO`) |
| `XF-PRN-*` | Section 3.4: Bounded sidecar pruning | `XF-PRN-01` (detach-first `stage -> clean` rename before unlinking owner file), `XF-PRN-02` (300 s minimum retention before pruning abandoned sidecars) |
| `XF-LIV-*` | Section 4: Conservative process liveness | `XF-LIV-01` (host, `machine_id`, and `pidns` local-scope gate), `XF-LIV-02` (verified local-FS earlier-boot 60 s skew guard and generic hostname exclusion), `XF-LIV-03` (authentic Linux `boot_id` and strict LF-only `NStgid` `/proc` check), `XF-LIV-04` (Linux reader rule: `start_ticks: null` with non-null `create_time` never returns `dead`; zombie thread-group leader with `num_threads > 1` is alive) |

Every vector, scenario, and cataloged fault declares `spec_ids: ["XF-..."]`.
`devtools/check_spec_coverage.py` parses all `XF-*` IDs from `docs/xflock-spec.md` and
fails CI for every requirement that no vector, scenario, or fault cites.
The test map is not evidence of coverage, so the tool does not read it.

##### Bottom-Up Residual Test Mapping (`conformance/test-mapping/` via `devtools/check_test_mapping.py`)

Adapted from `../rust-porting-playbook/references/cross-language-test-mapping.md`. Every
Python reference test has exactly one disposition:

- **Catalog fault** (**preferred** for fault injection): the test is the `python_test` of
  one entry in `conformance/faults/catalog.json`. Nothing about it is repeated elsewhere.
- **Row in `conformance/test-mapping/test-mapping.json`**: hand-written JSON that stores
  only judgements a tool cannot derive:
  - `covered_by`: Tier 2 scenarios (`scenario:<id>`) and Tier 1 vectors
    (`vector:<file stem>` or `vector:<file stem>:<case id>`).
  - `native`: for each port, the native tests (`<file>::<name>`) that cover the same
    behavior, or `{"excluded": "<reason>"}`.
  - `excluded`: the reason why the whole test is Python-only (for example, `pickle` or
    `ctypes` behavior).

`devtools/check_test_mapping.py` takes no arguments and writes no files.
It derives the rest from the sources on every run: the Python tests (by AST), the active
ports (those whose package manifest exists), and whether a test reaches above Layer 0. It
fails when:

- a Python test has no disposition or two, or a disposition names a test, fault, scenario,
  vector, spec ID, or native test that does not exist;
- a test of Layers 1 to 3 is covered by vectors alone, which exercise only Layer 0. It
  needs a scenario or a `native` entry;
- a `native` object does not cover exactly the active ports (`{}` during Phase 1);
- an active port has no handler for a catalog fault, or switches a test off (`#[ignore]`,
  `it.skip`, and similar).

A new test in `python/tests/test_xflock.py` therefore fails CI until it gets a catalog
fault or a row.
Native tests are found by text search, with comments and the contents of strings left out.
So the tool proves that a test with that name exists and is not switched off by one of the
usual means, not that it checks the same behavior.
It cannot see a test that returns early, for example on one platform; reviewers must.
Handler tables are recognized by their type, which both ports name `FaultHandler`.

##### Preemptive Surface Enumeration and Pre-Port Coverage Strengthening

Tests are executable evidence, not the whole specification. Before Phase 2 porting
starts, run `pytest --cov=xflock --cov-branch --cov-report=term-missing` across
`python/src/xflock/`. Because `_fs.py` and `_liveness.py` contain ~300 lines of
OS-conditional `win32`/`darwin`/`linux` branches that only execute on their target OS,
single-OS runs enforce `≥90%` line and `≥80%` branch coverage on the platform-neutral
core (`_protocol.py` and `locking.py`) while merged Linux/macOS/Windows CI coverage (or
explicit platform-branch exclusions in `[tool.coverage.report]`) enforces full-package
line and branch coverage and 100% public API coverage; error-path completeness is
enforced concretely by branch coverage plus 100% `conformance/faults/catalog.json`
coverage. Enumerate every finite input family across Layer 0 parsers (tokens, path/name
rules, RFC 8259 JSON fields and bounds, `/proc` and `mountinfo` formats, and Rule 6
scope/probe combinations), and close every discovered Python blind spot in the shared
conformance suite first.

#### 3. The Five-Tier Language-Neutral Verification Pyramid

```text
                       ┌───────────────────────────────────────┐
                       │ Tier 5: Extreme Outer-Tier Torture    │  Power-cut (dm-flakey/FUSE),
                       │ (release / nightly / OS-specific CI)  │  async/Drop/AbortSignal cancel,
                       ├───────────────────────────────────────┤  Win32 \\?\ & junctions, ._*
                       │ Tier 4: Live Kernel and Multi-Host QA │  loopback NFSv4.2/4.1/3, SMB 3.0
                       │ (verify-network-fs.yml + QEMU VM lab) │  (noserverino), btrfs/xfs/FAT,
                       ├───────────────────────────────────────┤  mixed-language cross-VM lab
                       │ Tier 3: Scripted Fault Catalog & Fuzz │  100% mapped Layer-1 FsOps/Clock
                       │ (per-language unit + diff/state fuzz) │  commit-boundary faults & 3-way
                       ├───────────────────────────────────────┤  differential Layer 0 fuzzing
                       │ Tier 2: Black-Box Scenarios & Interop │  Packaged-artifact drivers,
                       │ (conformance/scenarios/ + parity)     │  classified diff, live identity,
                       ├───────────────────────────────────────┤  6-pair cross-language interop
                       │ Tier 1: Declarative JSON Vectors      │  tokens, names, RFC 8259 JSON,
                       │ (conformance/vectors/*.json)          │  HMAC, /proc parsers, 2-stage
                       └───────────────────────────────────────┘  Rule 6 table (<50 ms per lang)
```

##### Tier 1: Declarative JSON Conformance Vectors (`conformance/vectors/*.json`)

One authoritative JSON file per Layer 0 domain, loaded directly by Python (`pytest`),
Rust (`#[cfg(test)]` unit module under `rust/src/protocol.rs` so private Layer 0 parsers
are exercised without exposing them as `pub`), and TypeScript (`vitest`). Expected
vector outputs are **generated mechanically by executing the pinned Python reference
implementation** via `devtools/generate_vectors.py` (recording the source commit and
generation command in file metadata, with a verify-only `--check` mode for CI)—never
hand-inferred from reading source code.
So that a Python defect does not become the expected answer, the generator must also
reproduce `conformance/vector-goldens.json`: a small set of expectations worked out by
hand from `docs/xflock-spec.md`, with at least one case per `XF-*` ID that a vector
cites. Each one pins the digest of its input as well, and the generator writes limits such
as 65,536 bytes as literals instead of reading them from the reference:

- `conformance/vectors/tokens.json`: valid/invalid token regexes, 48-byte limit,
  uppercase rejection, UTC calendar extraction including impossible dates (`month=13`,
  `day=32`, `sec=60`, leap-year boundaries).
- `conformance/vectors/names_and_paths.json`: forbidden Unicode controls/surrogates/bidi
  characters, 255-codepoint boundary, trailing `.` and space, Windows DOS device names
  (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with spaces/extensions),
  characters reserved in Windows file names (`:`, `<`, `>`, `"`, `|`, `?`, `*`),
  `.locktmp` case folding including U+212A KELVIN SIGN, raw trailing `.`/`..`, `/` and
  `\` rejection.
- `conformance/vectors/owner_records.json`: strict RFC 8259 (`NaN`/`Infinity` anywhere,
  including unknown keys), UTF-8 errors, 64 KiB byte cap, `xflock/v1.0` and additive
  `v1.1` unknown nested keys, `v2.0` and huge-digit major rejection, JSON boolean and
  float (`1.0`, `1e2`) rejection for `pid` and `start_ticks`, 64-bit integer boundary
  vectors above `2^53 - 1` (`9007199254740993`, `18446744073709551615`, and overflow
  `18446744073709551616`), `pid` in `[1, 2^32 - 1]`, valid macOS/Windows records with
  `start_ticks: null` and non-null `create_time`, `token` mismatch with filename, and
  optional/mismatched `lock_name`.
- `conformance/vectors/hmac_machine_id.json`: normative test vectors
  (`0123456789abcdef0123456789abcdef` → `37c7ebc6409b69a8a2a7a1d716905d57`;
  `B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B` → `187a414fec730e88463cc477533e4a54`),
  surrounding ASCII whitespace stripping, all-zero rejection, and case preservation.
- `conformance/vectors/proc_and_mountinfo.json`: `/proc/<pid>/stat` parsing (`comm` with
  spaces, nested parentheses, `\r`), `/proc/self/status` `NStgid` strict LF-only
  splitting (anti-spoofing `\rNStgid:` and `\u2028`), `/proc/self/mountinfo` octal
  unescaping, bind-mounted `boot_id` detection, and local vs. passthrough/network FS
  classification (`ext4`/`xfs`/`btrfs`/`tmpfs` vs. `9p`/`nfs4`/`cifs`/`fuse`).
- `conformance/vectors/liveness_rule6.json`: two-stage pure Rule 6 truth table covering
  every local-scope, remote-host, generic-hostname (`localhost`, `(none)`), cloned-VM
  (`boot_id` mismatch on shared vs. local FS), earlier-boot 60 s skew boundary,
  PID-reuse (`start_ticks`/`create_time`), Linux reader `start_ticks: null` with
  non-null `create_time` (must return `alive` or `unknown`, never `dead`), zombie
  `num_threads > 1` vs. `1`, `hidepid=2`, and Windows `boot:<sec>` non-UUID case.

**Packaged sdist and `.crate` boundary rule:** Out-of-tree `conformance/` is never
assumed present inside an unpacked Python sdist or extracted Rust `.crate`. In Python,
`tests/test_conformance_vectors.py` and `tests/conformance_driver.py` are excluded from
the sdist alongside repo-only verifier tests (`FORBIDDEN_SDIST_RELPATHS`), while
standalone `test_xflock.py` continues exercising full wire/liveness coverage inside
`verify_sdist_pytest`. In Rust, `#[cfg(test)]` conformance-vector unit tests read
`XFLOCK_CONFORMANCE_DIR` (mandatory in CI and `make check`; absent only during
standalone `.crate` unpack smoke verification, where `rust/tests/` runs black-box
public-API smoke tests).

##### Tier 2: Black-Box Protocol Scenarios, Exact Parity, and Cross-Language Interop

Each language provides a thin, test-only CLI adapter (`conformance-driver`) importing
**only that language’s built/packaged public distribution** (Python wheel in an isolated
venv, packaged Rust crate binary, packed npm tarball in an isolated directory—never raw
source shortcuts or `PATH` lookups):

- **Explicit artifact paths (no `PATH` fallback):** The runner requires explicit
  absolute paths (`XFLOCK_DRIVER_PYTHON`, `XFLOCK_DRIVER_RUST`, `XFLOCK_DRIVER_TS`),
  preflights existence and executability, and prints every exercised artifact path.
- **Uniform JSON-lines driver contract and fixed error-category enum:**
  - Every driver maps native exceptions/errors into one uniform `error_kind` enum:
    `timeout`, `lost`, `invalid_input`, `not_a_directory`, `parent_not_found`,
    `io_error`. This keeps parity diffs focused on exact contract semantics rather than
    host error-class formatting.
  - `meta`: prints a **surface provenance sentinel** (`surface`, `version`, `artifact`,
    `pid`, `capabilities`). The parity runner embeds each leg’s `meta` header in the
    compared stream (so provenance is a permanent classified diff hunk and an empty diff
    can never occur silently) and asserts distinct `meta.surface` plus
    `executed_scenarios > 0`.
    The runner names every scenario it skips and the capability the host lacks.
    CI passes `--require-capabilities` with the capabilities each runner must have, so a
    missing one fails the job instead of dropping scenarios.
    The capability `linux_hidepid_two_uid` needs a non-root user with passwordless `sudo`,
    so the runner probes and uses it only when `--require-capabilities` names it or
    `XFLOCK_CONFORMANCE_SUDO=1` is set. `make check` and `make conformance` never call
    `sudo` on their own.
    The runner mounts a second procfs in a private mount namespace and leaves the host's
    `/proc` alone.
  - `identity --path <dir>`: uses **only the public API**—acquires a lock in `<dir>` to
    capture the live on-disk `owner` JSON record, and determines `is_verified_local_fs`
    **behaviorally** by planting a synthetic earlier-boot lock on `<dir>` (matching
    host/`machine_id`/`pidns`, differing random UUID `boot_id`, token timestamp >60 s
    before current boot) and calling public `acquire(timeout=0, reclaim_dead=true)`
    (`acquired` implies `true`; timeout with `holder_state == "unknown"` implies
    `false`). Running `identity` across Python, Rust, and TypeScript on the same CI host
    proves byte-identical `host`, `machine_id`, `boot_id`, `pidns`, `timens`, and
    behavioral local-FS agreement on Linux, macOS, and Windows.
  - `acquire --lock <path> [opts]`, `hold --lock <path> [opts]` (writes acquired JSON
    line, flushes, waits on stdin for `"release"` or `SIGKILL`), `release --lock <path>
    --token <tok>`, `with-lock --lock <path> -- <cmd>`, and `broken-hold` (deliberate
    no-op lock for negative probes).
- **Isolated full-tree capture and error-behavior parity:** Each language executes each
  scenario on an **isolated copy of identical initial filesystem state** inside a
  private temporary directory (`mktemp -d` equivalent). After every step—including
  deliberately induced error paths—the runner records the complete normalized directory
  tree of `<parent>`, `<lock>/`, and `.<name>.locktmp/` (entries, file types, symlinks,
  bytes, modes where observable), normalized owner JSON, `error_kind`, diagnostics, and
  exit status, and verifies retry idempotency after failures. Unstable values (tokens,
  PIDs, timestamps, temp roots) are normalized deterministically at write time; stable
  fields (`format`, `holder_state`, `error_kind`, exit code, entry sets, surviving
  files) are asserted verbatim without loose patterns.
- **Mechanical deviation classifier (`conformance/parity_classes.py`, modeled on `fdu`):**
  - Any cross-language difference in normalized output lands in a committed diff file
    and must match a named deviation class (for example, the `meta` provenance block,
    host-language option syntax in diagnostics, or Rust `Drop` non-throwing release vs.
    explicit `release()`).
  - **Unclassified difference equals a hard CI failure.**
  - **Zero-orphan meta-test:** Every declared deviation class must explain `count > 0`
    recorded cases; unused classes fail unit tests until deleted so they cannot silently
    absorb regressions.
  - **Polluted-fixture negative test per class:** Every matcher is unit-tested against a
    matching hunk plus one genuinely altered field and must return `false`.
  - **Explicit `DECLINED` registry by exact scenario name:** Scenarios a runtime or OS
    cannot express (such as POSIX `fork()`-into-PID-1 in Node.js or Windows) are listed
    by exact name; the runner asserts every other scenario in `conformance/scenarios/`
    executed.
- **Live 3-language interoperability and forward-compatibility matrix (`conformance/interop.py`):**
  - Ordered pair tests across all 6 `(holder, contender)` pairs of `{Python, Rust, TS}`:
    live contention and clean handoff, `SIGKILL` local crash and cross-language
    dead-owner reclaim, cross-language operator `release(token=...)`, ABA late-releaser
    refusal across languages, mixed-case lock-name aliasing on case-insensitive volumes
    (`APFS`/`NTFS`/`vfat`, e.g., language A holds `Foo.lock` while language B contends on
    `foo.lock`), and additive `xflock/v1.1` forward compatibility (all three languages
    inspect, contend on, and reclaim a synthetic `xflock/v1.1` record carrying unknown
    nested top-level and `owner` keys).
  - Simultaneous 3-language `CLOCK_MONOTONIC` overlap oracle (2 Python, 2 Rust, and 2
    TypeScript workers contending under `SIGKILL` chaos with `overlaps == 0`), paired
    with a mandatory **broken-lock negative probe** verifying that substituting a
    `broken-hold` worker in *any* language causes `overlaps > 0` and nonzero exit.
    The oracle counts how often each language found the lock held by each other language,
    prints the counts, and fails if any pair hardly contended.
    The negative probe uses the same timing as the real run.
  - **Cross-version wire regression baseline:** Once `v0.1.0` ships, commit a frozen
    `v0.1.0` owner-record and layout fixture set under `conformance/compat/v0.1.0/` to
    guard against accidental wire breaks in future `v1.x` releases.

##### Tier 3: Scripted Commit-Boundary Fault Catalog, Differential Fuzzing, and Property Tests

The 116 fault-injection tests in `python/tests/test_xflock.py` prove the hardest
invariants (NFSv3 lost `RENAME`, `ESTALE`, Linux SMB `EIO`/`ENOTDIR`/`.__smb*`/cached
non-dir/`noserverino`, `fsync` ordering, close-time `ENOSPC`, `.locktmp` vanish races,
post-commit interrupts, Win32 sharing violations, sticky parent and `overflowuid`).

To guarantee all three languages test every single one of these faults without a brittle
cross-process syscall-interception daemon:

1. **Pre-Coding Layer 1 Filesystem Policy Matrix (`conformance/fs-policy-matrix.md`):**
   Before writing `rust/src/fs.rs` or `typescript/src/fs.ts`, inventory every OS and
   filesystem operation in `python/src/xflock/_fs.py` and `_liveness.py` into a single
   source-to-target matrix covering atomic non-replacing rename, unlink, symlink/junction
   and reparse-point refusal, `fsync` and checked `close(2)`, `O_NOFOLLOW | O_NONBLOCK`
   reads, `utimensat` touch, `statfs`/`mountinfo`, permissions, error codes, and retry
   safety.
2. **Shared Fault Catalog (`conformance/faults/catalog.json`):** A declarative catalog
   enumerating every fault ID (e.g., `lost-nfs3-commit-rename`,
   `lost-nfs3-retire-rename`, `estale-locktmp-dentry`, `smb-cached-non-dir-acquire`,
   `smb-leaked-handle-eio-release`, `nfs-close-enospc`, `post-commit-interrupt`,
   `aba-two-waiters-reclaim`, `win-movefileex-no-replace-junction`,
   `macos-fsync-not-fullfsync`, `sticky-parent-overflowuid`), its `spec_ids`, the exact
   Layer 1 syscall boundary and injected error/sequence, and the required observable
   outcome (`error_kind`, `holder_state`, on-disk cleanup, no double-close).
3. **Per-language native runners against Layer 1 seams:**
   - Python: `python/tests/test_xflock.py` via its `_fs`/`_liveness`/`os.*` seam.
   - Rust: `#[cfg(test)]` unit module under `rust/src/locking.rs` driving internal
     `FsOps`-generic core functions with `FaultFs` (so private traits stay private and
     public `XfLock` stays non-generic).
   - TypeScript: Vitest unit suite under `typescript/tests/fault_catalog.test.ts`
     driving Layer 3 with a test `FsOps`/`ClockOps` object.
4. **100% fault-ID enforcement:** Each language emits its executed fault-ID list (or
   uses a standardized test-name convention verified by `devtools/check_spec_coverage.py`)
   so CI fails if any fault in `catalog.json` is unimplemented or silently skipped.
5. **Commit-boundary atomicity proof (`filesystem-rules`):** Inject failure **before,
   during, and after** each of the four atomic transitions (`stage -> lock`,
   `owner -> retire`, `stage -> clean`, `rmdir(<lock>)`) and assert observers never see
   a partial owner record and delayed actors never touch a successor’s lock.
6. **Seeded 3-way differential Layer 0 fuzzer and property-based state-machine tests:**
   - Feed 1,000+ deterministic mutated inputs from one pinned seed (Unicode/bidi/control
     edge names, malformed and boundary-`u64` JSON records, `/proc/stat` and `mountinfo`
     lines, randomized Rule 6 inputs) to Python, Rust, and TypeScript and assert
     byte-identical decisions across all three.
   - Run property-based tests in every language (`hypothesis` in a repo-only
     `python/tests/test_properties.py` excluded from the PyPI sdist, `proptest` in Rust,
     and seeded property generators in TypeScript) for Layer 0 parsers and randomized
     protocol state-machine interleavings (`{acquire, crash_mid_stage,
     crash_post_commit, crash_mid_retire, foreign_sibling, stale_cache_view, prune,
     release}`) with pinned CI seeds and printed reproducers on failure.

##### Tier 4: Language-Agnostic Live Kernel and Multi-Host QA (`devtools/netfs/`)

Extend `devtools/verify_network_fs.py` and `devtools/netfs/` to accept
`--impl python|rust|ts|mixed` without duplicating mount or VM orchestration, while
accounting explicitly for two concrete constraints in the existing scripts:

- **`verify_network_fs.py` and `lock_witness.py`:** Add driver delegation so `work`,
  `hold`, `try`, and `release` invoke the requested language’s Tier 2 conformance driver
  (and `info` determines `is_verified_local_fs` via the behavioral `identity` probe),
  preserving the existing TCP witness protocol (`--witness`, `--die-holding`).
- **`stale_cache_fuzz.py` and `smb_client_bugs.py` (Python-specific):** `stale_cache_fuzz.py`'s
  `die-acquiring` and `die-releasing` steps monkeypatch `os.rename = die` and
  `os.unlink = die` inside `os.fork()` children (`stale_cache_fuzz.py:59–70`), which a
  black-box packaged driver cannot inject, and `smb_client_bugs.py` probes Linux kernel
  SMB anomalies directly against Python `xflock`. Both remain Python-specific probes in
  `loopback.sh` while overlap, `SIGKILL`, and mount invariant checks run across
  `XFLOCK_IMPL=python|rust|ts|mixed`.
- **`multihost_lab.py` (Python and independent TCP witness; cross-language VM images
  deferred):** `multihost_lab.py` boots separate QEMU VMs deploying the Python
  implementation and independent witness (`lock_witness.py`, including its negative
  control) across NFSv4.2, NFSv4.1, NFSv3, and 9p. Live simultaneous 3-language kernel
  testing runs in the dual-mount loopback NFS, SMB 3.0, and disk-format suites
  (`XFLOCK_IMPL=mixed`); bundling Rust and Node 20+/24 runtimes into the QEMU VM rootfs
  is deferred outside the initial v0.1.0 release contract unless a concrete multi-host
  target requires it.
- **`loopback.sh` (`nfs`, `smb`, `disks`):** Run dual-mount NFSv4.2/4.1/3, dual-mount
  SMB 3.0 (`nosharesock` and `noserverino` plus `smb_client_bugs.py`), and local disk
  formats (`btrfs`, `xfs`, `vfat`, `exfat`, `tmpfs`, `overlayfs`) across each active
  language and `mixed`.

##### Tier 5: Extreme Hardening Outer Tiers

Targeted tests closing every remaining gap outside single-host local tests:

- **Windows native CI proofs:** Real NTFS directory junctions (`mklink /J`), `\\?\`
  verbatim paths exceeding `MAX_PATH` (260 chars), Win32 `MoveFileExW(..., 0)` refusal
  to clobber junctions or files, `STILL_ACTIVE` (`259`) process-exit handling, and
  `FILE_SHARE_DELETE` contention.
- **Rust `Drop`/panic-unwinding and async cancellation torture:** Verify that panicking
  inside a lock scope releases cleanly without panicking inside `Drop`, that
  `tokio::task::spawn_blocking` and dropped futures never leave a held lock orphaned,
  and that `fsync` on macOS calls `libc::fsync` rather than `F_FULLFSYNC`.
- **TypeScript async, `AbortSignal`, event-loop, and libuv threadpool torture:**
  - Verify aborting during wait cleans up any staged directory, never releases another
    holder’s lock, and rejects cleanly without dangling timers or unhandled rejections.
  - Verify multiple concurrent async callers on one Node event loop and multiple
    `worker_threads` sharing `process.pid` serialize in-process per-path retirement
    without deadlocking the single-threaded event loop (and define `acquireXflockSync`
    vs. `acquireXflock` interaction explicitly).
  - Verify async `acquireXflock` executes short single-attempt filesystem steps and
    sleeps on async timers (`setTimeout` with `AbortSignal`), never starving libuv’s
    default 4-thread pool (`UV_THREADPOOL_SIZE=4`).
- **Foreign-sibling and non-UTF-8 edge matrix:** AppleDouble (`._*`), `.DS_Store`,
  `Thumbs.db`, `.nfs*`, and non-UTF-8 POSIX paths (valid on Unix parent paths in Rust
  `OsStr`, while strict UTF-8 lock-name validation enforced per `XF-NAM-*`).
- **Optional Linux power-cut durability probe (`dm-flakey` or FUSE fault injector):**
  Manual/nightly root QA script in `docs/network-fs-qa.md` proving `fsync=True` leaves a
  valid reboot-recoverable owner record across simulated crash power-cuts on
  delayed-allocation filesystems.

#### 4. Porting Governance and Ongoing Cross-Language Sync Discipline

Five non-negotiable governance rules (distilled from
`../rust-porting-playbook/guidelines/porting-principles-and-antipatterns.md` and
`../rust-porting-playbook/playbooks/python-to-rust-sync-release-workflow.md`) prevent
parity erosion across initial ports and future updates:

1. **Crisp, immutable parity contract:** Parity means identical wire records,
   `error_kind`, `holder_state`, liveness decisions, and post-step filesystem trees
   (including failure states), with a closed list of tolerated host-language differences
   in `conformance/parity_classes.py`. Implementers and agents must never silently
   narrow parity or “improve” upon a suspected Python defect in one port alone; instead,
   classify the bug, confirm it against `docs/xflock-spec.md`, and fix Python, the
   shared conformance suite, and every active port together.
2. **Active parity pursuit with zero passive gap notes:** Every discovered discrepancy
   is a blocking defect backed by a failing test—never hidden behind truncated diff
   output, loosened assertions, or passive prose notes in a PR description.
3. **No graceful skip degradation and tracked ignores:** Missing drivers, unprivileged
   namespaces, or missing conformance files fail setup loudly rather than skipping.
   Permanent platform-applicability guards (`@pytest.mark.skipif(sys.platform != ...)`,
   `#[cfg(target_os = ...)]`) are permitted where OS-intrinsic; every temporary defect
   ignore (`#[ignore]`, unconditional `pytest.mark.skip`, or `test.skip`) requires a
   concrete reason and tracking `tbd` bead, is surfaced in CI, and is removed as soon as
   the underlying issue is fixed.
4. **Test-before-fix and class-level generalization:** When a disparity appears, add a
   discriminating failing test first, verify it against the Python reference
   implementation (adding a shared vector or scenario if missing), and audit the entire
   *class* of related inputs rather than patching the single instance.
5. **Two-mode monorepo maintenance workflow:**
   - **Mode A (Single-language stabilization or internal refactor, unchanged spec):**
     Modifies one language’s internals, performance, or toolchain without changing
     `xflock/v1.0` behavior. Still gated by full Tier 1–3 differential parity
     (`make conformance`) and `devtools/check_test_mapping.py`.
   - **Mode B (Spec or behavioral update across all languages):** Updates
     `docs/xflock-spec.md` (when normative), updates Python and regenerates shared
     `conformance/` fixtures via `devtools/generate_vectors.py` (audited against
     `docs/xflock-spec.md`), runs **empirical pre-port verification** (executing the new
     tests against the existing Rust and TypeScript ports *before* modifying port code,
     so already-compliant ports absorb only the new tests), applies required Rust and
     TypeScript fixes, updates `conformance/test-mapping/test-mapping.json`, and
     verifies full 3-way parity and network-FS QA before synchronized release.

---

### Components

```text
xflock/
├── conformance/                          # Single authoritative language-neutral suite
│   ├── vectors/                          # Tier 1: pure declarative JSON vectors
│   │   ├── tokens.json
│   │   ├── names_and_paths.json
│   │   ├── owner_records.json
│   │   ├── hmac_machine_id.json
│   │   ├── proc_and_mountinfo.json
│   │   └── liveness_rule6.json
│   ├── vector-goldens.json               # Hand-worked expectations vectors must match
│   ├── scenarios/                        # Tier 2: black-box protocol scenario specs
│   ├── compat/                           # Frozen v0.1.0+ wire regression fixtures
│   ├── faults/
│   │   └── catalog.json                  # Tier 3: normative fault-ID catalog
│   ├── test-mapping/
│   │   └── test-mapping.json             # Hand-written dispositions of non-fault tests
│   ├── fs-policy-matrix.md               # Pre-coding Layer 1 OS syscall policy matrix
│   ├── deviations/                       # Committed, classified cross-language diffs
│   ├── run_conformance.py                # Tier 2 scenario and parity runner (stdlib)
│   ├── parity_classes.py                 # Mechanical deviation classifier (fdu pattern)
│   ├── interop.py                        # Live 3-language interop and broken-lock oracle
│   ├── diff_fuzz.py                      # Seeded 3-way Layer 0 differential fuzzer
│   └── tests/                            # Meta-tests: zero-orphan, polluted fixtures
├── python/                               # simple-modern-uv Python package
│   ├── pyproject.toml, uv.toml, uv.lock
│   ├── src/xflock/{__init__,_protocol,_fs,_liveness,locking}.py
│   └── tests/{test_xflock,test_properties,conformance_driver,test_conformance_vectors,...}.py
├── rust/                                 # Rust crate (fdu / tbd Rust floor)
│   ├── Cargo.toml, Cargo.lock, rust-toolchain.toml, rustfmt.toml, deny.toml, clippy.toml
│   ├── src/{lib,protocol,fs,liveness,locking}.rs  # #[cfg(test)] vector & FaultFs runners
│   └── tests/                            # Black-box public-API integration tests only
├── typescript/                           # TypeScript package (tbd pnpm/TS floor)
│   ├── package.json, pnpm-workspace.yaml, pnpm-lock.yaml, tsconfig.json, eslint.config.mjs
│   ├── src/{index,protocol,fs,liveness,locking}.ts
│   └── tests/{conformance_vectors,fault_catalog,conformance_driver,...}.test.ts
├── devtools/
│   ├── lint.py                           # Unified verify/fix lint orchestrator
│   ├── generate_vectors.py               # Generates Tier 1 expected outputs from Python
│   ├── check_spec_coverage.py            # Verifies 100% XF-* spec and fault-ID coverage
│   ├── check_test_mapping.py             # Checks that every Python test has a disposition
│   ├── check_rust_cross_lint.py          # Two-mode local/strict cross-target clippy
│   ├── verify_package.py                 # Python wheel/sdist offline verification
│   ├── verify_release_plan.py            # Single-version, tag, and changelog verifier
│   ├── verify_network_fs.py              # Extended with --impl python|rust|ts|mixed
│   └── netfs/                            # Extended with --impl python|rust|ts|mixed
├── docs/
│   ├── xflock-spec.md                    # Normative xflock/v1.0 spec with XF-* IDs
│   ├── xflock-reference.md               # Background, rationale, boundaries, recovery
│   ├── xflock-notes.md                   # CPython, Rust, and TypeScript notes
│   ├── development.md                    # Repository layout, roadmap, and dev workflows
│   ├── network-fs-qa.md
│   └── publishing.md
├── CHANGELOG.md                          # Added in Phase 4 for release-notes extraction
├── VERSION                               # Version authority (Open Question 3)
└── Makefile                              # Unified root entry point: make check, ...
```

### API Changes

#### Public API Mapping and Option Units Across All Three Languages

All three packages expose identical semantics, defaults (`timeout = 30 s`,
`poll_interval = 50 ms`, `reclaim_dead = true`, `make_parents = false`, `fsync = true`),
and `LockHolderState` values (`running`, `contended`, `unknown`, `dead`, `invalid`),
using idiomatic option types and units in each language:

| Concept | Python (`xflock`) | Rust (`xflock`) | TypeScript (`xflock`) |
| --- | --- | --- | --- |
| Scoped lock | `with xflock(path, **opts) as lock:` | `with_xflock(path, opts, \|lock\| ...)` (closure returning `Result<T, E>`; result `Result<T, WithLockError<E>>` with `Acquire`, `Body { error, release }`, and `Release`, matching Python `__exit__` `LockLostError` and body-error preservation) plus RAII with `acquire_xflock` | `await withXflock(path, opts, fn)` and `withXflockSync(path, opts, fn)` (plus `Symbol.dispose` and `Symbol.asyncDispose` with explicit `lock.release()`) |
| Split acquire and option units | `acquire_xflock(path, *, timeout: float = 30.0, poll_interval: float = 0.05, reclaim_dead: bool = True, make_parents: bool = False, fsync: bool = True) -> XfLock` (seconds) | `acquire_xflock(path: impl AsRef<Path>, opts: LockOptions) -> Result<XfLock, LockError>` (`timeout: Duration` default `Duration::from_secs(30)`, `poll_interval: Duration` default `Duration::from_millis(50)`) | `acquireXflock(path, opts?: LockOptions): Promise<XfLock>` and `acquireXflockSync(path, opts?): XfLock` (`timeoutMs = 30_000`, `pollIntervalMs = 50`, `reclaimDead = true`, `makeParents = false`, `fsync = true`, optional `signal?: AbortSignal`) |
| Operator release | `release_xflock(path, *, token: str) -> bool` | `release_xflock(path: impl AsRef<Path>, token: &str) -> Result<bool, LockError>` | `releaseXflock(path, { token }): Promise<boolean>` and `releaseXflockSync(path, { token }): boolean` |
| Handle | `XfLock` (`lock_path`, `token`, `released`, `release()`) | `XfLock` (non-generic; `lock_path()`, `token()`, `is_released()`, `release(&self) -> Result<bool, LockError>`, panic-safe `Drop`) | `XfLock` (`lockPath`, `token`, `released`, `release()`, `releaseSync()`) |
| Error taxonomy | `LockTimeoutError` (`lock_path`, `holder_token`, `holder_state`), `LockLostError` (`lock_path`, `token`), `ForeignEntriesLeftoverError` (`lock_path`, `entries`), stdlib `ValueError` / `FileNotFoundError` / `NotADirectoryError` / `OSError` | Typed `LockError` enum (`Timeout { lock_path, holder_token, holder_state }`, `Lost { lock_path, token }`, `InvalidInput`, `NotADirectory`, `ParentNotFound`, `WrongProcess`, `ForeignEntriesLeftover`, `Io`) | `LockTimeoutError` (`lockPath`, `holderToken`, `holderState`), `LockLostError` (`lockPath`, `token`), `ForeignEntriesLeftoverError` (`lockPath`, `entries`), `RangeError` / `TypeError` / Node `ErrnoException` |
| Runtime dependencies | 0 (stdlib only) | `libc` (Unix) and narrow `windows-sys` features (Windows) only; 0 other runtime crates | 0 (Node.js built-ins only; see [Open Question 1](#open-questions)) |

*Note on Rust `Drop` vs. `with_xflock` and `release(&self)`:* Rust `Drop::drop` cannot
return a `Result` and must never panic (panicking during unwind aborts the process).
Rust therefore provides `with_xflock(...)` and explicit
`lock.release() -> Result<bool, LockError>` for exact parity with Python’s normal
context-manager exit (`LockLostError` and release `Io` errors), while `Drop` performs
best-effort cleanup on early return or unwind—classified explicitly in
`conformance/parity_classes.py`.

#### Unified Quality and Supply-Chain Floor Across All Ecosystems

| Gate | Python (`python/`) | Rust (`rust/`) | TypeScript (`typescript/`) |
| --- | --- | --- | --- |
| Cool-off and lockfile | `python/uv.toml` (`exclude-newer = "14 days"`), `python/uv.lock`, `uv lock --check`, `--locked` | `rust/Cargo.lock`, `--locked`, pinned `rust/rust-toolchain.toml`, `deny.toml` (`cargo-deny`), manual ≥14-day crate audit | `pnpm-workspace.yaml` (`minimumReleaseAge: 20160`, `ignoreScripts: true`, `allowBuilds` allowlist, `blockExoticSubdeps: true`), `pnpm-lock.yaml`, `--frozen-lockfile`, `pnpm audit` |
| Verify-only lint and types | `codespell`, `ruff check`, `ruff format --check`, `basedpyright --stats` (0 errors/warnings) | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`, crate-level `[lints.rust]` (`warnings`, `missing_docs`, `unsafe_code = "deny"`), `#![forbid(unsafe_code)]` on `protocol.rs` and `locking.rs`, scoped `#[expect(unsafe_code)]` and `// SAFETY:` comments on FFI in `fs.rs` and `liveness.rs`, `[lints.clippy]` (`pedantic`, `unwrap_used = "deny"`), strict cross-target clippy (`check_rust_cross_lint.py`) | `tsc --noEmit` (strict floor: `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`), `eslint . --max-warnings 0`, `prettier --check`, and `check-eslint-contract.mjs` (proving `curly` and `no-floating-promises` active across all JS/TS extensions) |
| Runtime floor and matrix | Python 3.11–3.15 on Linux, macOS, Windows (`XFLOCK_REQUIRE_NAMESPACE_TESTS=1` on Linux) | MSRV `rust-version = "1.85"` (`cargo +1.85.0 test --locked`) and pinned dev toolchain on Linux, macOS, Windows; pinned CI binaries (`cargo-deny`, `cargo-semver-checks`) via exact version and SHA-pinned install actions; `cargo-semver-checks` gated on an existing crates.io baseline | Node 20 LTS floor and Node 24 current on Linux, macOS, Windows; Vitest |
| Coverage and property floor | `pytest --cov=xflock --cov-branch` (≥90% line and ≥80% branch on platform-neutral `_protocol.py`/`locking.py` per OS, merged multi-OS full-package coverage, 100% public API, 100% fault catalog) and repo-only `hypothesis` (`test_properties.py`) | `cargo llvm-cov --locked --fail-under-lines 90` (100% public API, 100% fault catalog) and `proptest` property tests | Vitest v8 coverage (≥90% line and ≥80% branch on platform-neutral `protocol.ts`/`locking.ts` per OS, merged multi-OS full-package coverage, 100% public API, 100% fault catalog) and seeded property tests |
| Packaged artifact proof | Offline `--no-build-isolation` wheel/sdist build, sdist hygiene, isolated sdist pytest, offline empty-venv wheel smoke test | `cargo package --locked`, hygiene check, unpack `.crate` outside checkout, offline build and public-API smoke test plus conformance driver | `tsdown` ESM and `.d.mts`, `publint`, `pnpm pack`, offline `--ignore-scripts` install outside checkout, smoke test and conformance driver |
| Dependency floor proof | AST scan of all `python/src/xflock/*.py` (stdlib-only, strict DAG, one guarded top-level `ctypes` import) | `cargo tree -p xflock --prefix none` captured-status check (only `libc`/`windows-sys`); `cargo metadata` `[lints]` verifier | `package.json` `dependencies` check and `publint` |

## Implementation Plan

Each phase maps to one cohesive PR or formal GitHub stack (`gh stack`) and leaves `main`
green end to end. Prerequisites before Phase 1: merge PR #5 (`xf-0izx`) and PR #6
(`xf-xd06`).

### Phase 1: Normative Spec IDs and Language-Neutral Conformance Suite (Python First, `xf-2h2e`)

Establish the single authoritative conformance corpus and prove 100% pass against the
packaged Python wheel before writing any Rust or TypeScript code.

- [x] Merge PR #5 (`xf-0izx`) and PR #6 (`xf-xd06`) to `main`, then assign stable
  `XF-*` requirement IDs strictly to RFC 2119 clauses in `docs/xflock-spec.md`.
- [x] Add `pytest-cov` and `hypothesis` to `python/pyproject.toml` `[dependency-groups].dev`
  and `python/uv.lock` under `SUPPLY-CHAIN-SECURITY.md` (`python/uv.toml` 14-day
  cool-off), run pre-port Python line and branch coverage (`pytest --cov=xflock
  --cov-branch --cov-report=term-missing`), perform syntactic/input surface enumeration
  across Layer 0 parsers and Rule 6, add repo-only `python/tests/test_properties.py`
  (excluded from the PyPI sdist via `FORBIDDEN_SDIST_RELPATHS`), and close any
  discovered branch gaps (≥90% line and ≥80% branch on platform-neutral core per OS,
  merged multi-OS full-package coverage, 100% public API) before freezing Python as the
  baseline oracle.
- [x] Extract the two-stage lazy pure Rule 6 liveness evaluator into Layer 0
  (`python/src/xflock/_protocol.py`), preserving all lazy OS-probing invariants in
  `python/src/xflock/_liveness.py`.
- [x] Create `devtools/generate_vectors.py` (with verify-only `--check` mode) and
  generate `conformance/vectors/*.json` (Tier 1: `tokens`, `names_and_paths`,
  `owner_records` including `>2^53 - 1` `u64` and `1.0`-as-int vectors,
  `hmac_machine_id`, `proc_and_mountinfo`, `liveness_rule6`) directly from the pinned
  Python reference implementation with recorded provenance (audited against
  `docs/xflock-spec.md`), wire `python/tests/test_conformance_vectors.py`, and exclude
  repo-only conformance and property test files from the Python sdist while keeping
  standalone `test_xflock.py` intact.
- [x] Create `conformance/scenarios/`, `conformance/run_conformance.py` (with isolated
  private `mktemp -d` full-tree diffs and failure-path parity checks),
  `conformance/parity_classes.py` (with zero-orphan and polluted-fixture meta-tests in
  `conformance/tests/`), `conformance/interop.py` (with `--self-test-broken-lock`), and
  `python/tests/conformance_driver.py` (exercising the built wheel in an isolated venv
  using public API only, including behavioral `is_verified_local_fs` in `identity`).
- [x] Create `conformance/fs-policy-matrix.md` (complete Layer 1 source-to-target OS
  operation matrix), `conformance/faults/catalog.json` (Tier 3 fault catalog mapped to
  `XF-*` IDs), `devtools/check_spec_coverage.py`, and `devtools/check_test_mapping.py`
  with an initial `conformance/test-mapping/test-mapping.json` that gives every
  `test_xflock.py` function a disposition (a catalog fault, a scenario, a vector, a
  `native` entry that each port fills in when it becomes active, or an exclusion).
- [x] Extend `devtools/verify_network_fs.py`, `devtools/netfs/lock_witness.py`, and
  `devtools/netfs/loopback.sh` to accept `--impl python|rust|ts|mixed` via the Tier 2
  driver interface, verifying full loopback NFS/SMB/disk-format pass on `--impl python`.
- [x] Extend `devtools/lint.py` and `python/pyproject.toml` (`basedpyright`) to cover
  `conformance/`, and wire `make conformance`, `make check-spec-coverage`,
  `make check-test-mapping`, and `generate_vectors.py --check` into root `Makefile` and
  `.github/workflows/ci.yml`.

### Phase 2: Exact Wire-Compatible Rust Implementation (`rust/`) and Python↔Rust Parity (`xf-t1q8`)

Build the native Rust crate mirroring the 4-layer DAG and verify every module directly
against Tiers 1–4.

- [x] Scaffold `rust/` (`Cargo.toml` with `edition = "2024"` and `rust-version = "1.85"`,
  committed `Cargo.lock`, pinned `rust-toolchain.toml`, `rustfmt.toml`, `deny.toml`,
  `clippy.toml`, `[lints]` floor, `devtools/check_rust_cross_lint.py`, and
  `devtools/verify_rust_package.py`).
- [x] Implement `rust/src/protocol.rs` (Layer 0, `#![forbid(unsafe_code)]`) with
  `#[cfg(test)]` Tier 1 JSON vector runner (reading `XFLOCK_CONFORMANCE_DIR`) and
  `proptest` property tests (token round-trip, RFC 8259 JSON, two-stage Rule 6).
- [x] Implement `rust/src/fs.rs` (Layer 1, scoped `#[expect(unsafe_code)]` FFI wrappers
  with `// SAFETY:` comments) bypassing all `std::fs` traps: Win32
  `MoveFileExW(src, dst, 0)` for directory publish and cleanup, `CreateFileW` without
  `FILE_SHARE_DELETE` and `SetFileInformationByHandle(FileRenameInfo)` for single-winner
  Rule 4 retirement, Unix `libc::fsync(fd)` and checked single `libc::close(fd)`,
  `O_NOFOLLOW | O_NONBLOCK` regular-file reads, `utimensat` no-follow touch, Linux
  `statfs`, `O_PATH`/`fdinfo` `mnt_id`, and `mountinfo`, macOS `statfs64` `MNT_LOCAL`,
  Windows `\\?\` verbatim long-path handling and
  `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)`, behind an internal `FsOps` trait.
- [x] Implement `rust/src/liveness.rs` (Layer 2) with live host/machine-ID/boot-ID
  reads, Linux `/proc` `NStgid`/`pidns`/`timens`/`stat`, macOS `gethostuuid` and
  `proc_pidinfo`, Windows `OpenProcess`/`GetProcessTimes`/`WaitForSingleObject`, and
  `pthread_atfork` atomic `FORK_GEN` with `ForkSafe<T>`.
- [x] Implement `rust/src/locking.rs` (`#![forbid(unsafe_code)]`) and `rust/src/lib.rs`
  (Layer 3) with non-generic public `XfLock`, `with_xflock(...)`,
  `release(&self) -> Result<bool, LockError>`, and panic-safe `Drop`.
- [x] Implement Rust’s `#[cfg(test)]` fault-catalog runner (`rust/src/locking.rs` /
  `rust/src/locking/fault_tests.rs` covering 100% of `conformance/faults/catalog.json`
  via `FaultFs`), `proptest` randomized state-machine fuzzer, black-box integration
  tests in `rust/tests/`, and packaged-crate conformance driver
  (`xflock-conformance-driver`). Add module provenance headers (`// Port of Python: ...`),
  run the `pub(crate)` visibility and `HACK:`/`FIXME:` audit, fill in the `rust` entries
  of `conformance/test-mapping/test-mapping.json`. CI measures Rust line coverage with a 90%
  floor.
- [x] Wire Rust into root `Makefile`, `ci.yml` (Linux/macOS/Windows native tests, MSRV
  `1.85` test job, strict cross-target clippy, pinned `cargo-deny`, `rustdoc`,
  `check_test_mapping.py`, packaged-crate smoke test, Python↔Rust live
  identity parity, scenario parity, mixed-case and `v1.1` forward-compat interop, and
  overlap oracle), and `verify-network-fs.yml` (`--impl rust` and `--impl mixed`).

### Phase 3: Exact Wire-Compatible TypeScript Implementation (`typescript/`) and 3-Way Parity (`xf-qtim`, `xf-obj2`)

Resolve [Open Question 1](#open-questions) on Windows and macOS low-level syscalls, then
implement the TypeScript package and complete the full 3-way interop capstone (`xf-obj2`).

- [x] Scaffold `typescript/` (`package.json`, `engines.node >= 20`,
  `pnpm-workspace.yaml` with `minimumReleaseAge: 20160`, `ignoreScripts: true`,
  `allowBuilds`, and `blockExoticSubdeps: true`, committed `pnpm-lock.yaml`, strict
  `tsconfig.json`, ESLint, Prettier, `check-eslint-contract.mjs`, `tsdown`, `publint`,
  Vitest with v8 coverage, and `devtools/verify_ts_package.py`).
- [x] Implement `typescript/src/protocol.ts` (Layer 0, including the zero-dependency
  strict RFC 8259 `bigint` JSON parser and two-stage Rule 6 evaluator), `fs.ts` (Layer 1
  with internal `FsOps`/`ClockOps` injection seam), `liveness.ts` (Layer 2), and
  `locking.ts`/`index.ts` (Layer 3 with `withXflock`, `acquireXflock`,
  `acquireXflockSync`, `releaseXflock`, `releaseXflockSync`, `AbortSignal` cancellation
  via `GeneratorAbort`, and `setTimeout` waits between polls).
- [x] Pass 100% of Tier 1 JSON vectors and Tier 3 `conformance/faults/catalog.json`, add
  async/`AbortSignal`/event-loop/`worker_threads` torture tests and seeded property and
  state-machine fuzzing, verify Vitest v8 coverage (≥90% line and ≥80% branch on
  platform-neutral `protocol.ts`/`locking.ts` per OS and merged multi-OS full-package
  coverage), add module provenance headers and `HACK:`/`FIXME:` audit, fill in the
  `typescript` entries of `conformance/test-mapping/test-mapping.json`, and wire the
  packed-tarball conformance driver (`conformance_driver.mjs`).
- [x] Complete `xf-obj2` capstone: enable full **3-way Python↔Rust↔TypeScript parity**,
  seeded 3-way differential Layer 0 fuzzing (`conformance/diff_fuzz.py`), 6-pair live
  interop (contention, `SIGKILL` reclaim, operator release, ABA refusal, mixed-case
  aliasing, `v1.1` forward compatibility), and 3-way `--impl mixed` runs in
  `verify-network-fs.yml`. The runs on Windows include TypeScript, which declines the
  scenarios that pure Node cannot pass there (`DECLINED_SCENARIOS` in
  `conformance/parity_classes.py`).

### Phase 4: Synchronized Multi-Channel Releases and Tier 5 Hardening (`xf-5z8h`, `xf-gk07`)

Unify release orchestration across PyPI, crates.io, and npm following
`release-engineering-rules`, `rust-release-rules`, `../fdu`, and `../tbd`, and add the
remaining Tier 5 outer-tier proofs.

- [x] Add root `VERSION`, root `CHANGELOG.md`, and single-version release verifier
  (`devtools/verify_release_plan.py`; `devtools/set_version.py` writes the copies)
  enforcing exact version agreement across root `VERSION`, Git tag `vX.Y.Z`,
  `rust/Cargo.toml`, `rust/Cargo.lock`, `typescript/package.json`, Python
  `uv-dynamic-versioning`, and `CHANGELOG.md`, separating immutable SHA-256 artifact
  manifests from per-channel publication evidence (`release-engineering-rules`).
- [x] Evolve `.github/workflows/publish.yml` into a unified rehearse-and-publish
  workflow (`release.yml`), updating `python/tests/test_docs_and_workflows.py` to match
  its exact trigger and guard contract:
  - **Rehearsal mode (`workflow_dispatch`, default `publish=false`):** Read-only,
    `cache-mode: none` full rehearsal building Python wheel/sdist, Rust `.crate`, and
    npm `.tgz`, running `verify_package.py`, `cargo package --locked`,
    `cargo-semver-checks` (gated on an existing published crates.io baseline),
    `pnpm pack`, `publint`, full 3-way conformance and interop, and
    `verify-network-fs.yml`.
  - **Publish mode (`push` tag `v*` on `main`, or `workflow_dispatch` with
    `publish=true` on a verified `v*` tag on `main`):** Promotes exact verified artifact
    bytes for PyPI (OIDC), npm (OIDC provenance), and GitHub Releases; executes
    checkout-pinned `cargo publish --locked --no-verify` for crates.io, after the crate
    packaged from the verified commit has the same SHA-256 as the verified one; recovers
    transient single-channel failures via GitHub Actions’ **Re-run failed jobs** against
    the original 7-day retained `release-dist` artifact and manifest digest (never
    rebuilding a fresh artifact identity).
- [x] Add Tier 5 outer-tier tests: Windows native NTFS junction (`mklink /J`) and `\\?\`
  >260-char CI tests, AppleDouble `._*` foreign-sibling matrix, and optional Linux
  `dm-flakey` simulated power-cut durability probe in `docs/network-fs-qa.md`.
- [x] Update `docs/development.md` (repository layout, multi-language commands, and
  Mode A stabilization versus Mode B cross-language sync checklists), `docs/publishing.md`,
  `docs/network-fs-qa.md`, `conformance/fs-policy-matrix.md`, `README.md`, and
  `docs/xflock-notes.md` to document the completed multi-language workflows and release
  checklist.
- [ ] Complete pre-`v0.1.0` live Trusted Publisher bootstrap across PyPI (`xf-gk07`),
  crates.io (initial `publish-new` token, bind Trusted Publisher, then revoke), and npm
  (initial granular token, bind OIDC Trusted Publishing, then revoke), then cut
  `v0.1.0`.
- [ ] Commit frozen `conformance/compat/v0.1.0/` wire-regression baseline once `v0.1.0`
  ships.

## Testing Strategy

Every test tier enforces five non-negotiable rules from `tbd guidelines
general-testing-rules` and `ci-and-gates-rules`:

1. **Every required gate has a proven negative probe:**
   - Broken-lock worker (`broken-hold`) fails every concurrency and cross-language
     interop oracle with `overlaps > 0`.
   - Polluted-fixture meta-tests prove every parity deviation matcher rejects unrelated
     drift; zero-orphan meta-tests reject unused deviation classes.
   - Config-contract and violation probes prove Rust `[lints]` (`cargo metadata` and a
     deliberate violation under exact CI flags), TypeScript ESLint (`curly` and
     `no-floating-promises` across all JS/TS extensions), and Python `basedpyright` and
     `ruff` are live.
2. **Never let an empty selection or silent skip look green:**
   - Linux CI sets `XFLOCK_REQUIRE_NAMESPACE_TESTS=1` and enables unprivileged user
     namespaces across all three languages.
   - `devtools/check_spec_coverage.py` asserts that a vector, scenario, or fault cites
     every `XF-*` requirement. `devtools/check_test_mapping.py` asserts that every active
     port handles every `catalog.json` fault, that every Python reference test in
     `test_xflock.py` and `test_tier5_hardening.py` has a disposition, and that no port
     test is switched off.
   - `conformance/run_conformance.py` fails on empty scenario lists, missing drivers,
     identical surface provenance sentinels, or an empty provenance-seeded diff.
3. **Deterministic inner loop, bounded outer loops:**
   - All property tests, differential Layer 0 fuzzers, and state-machine fuzzers use
     pinned seeds in CI and print the reproducer seed on failure. Pushes to `main` also
     run the differential fuzzer with a new seed.
   - No `sleep()`-based synchronization between test actors (use pipes, ready lines,
     barriers, or injected clocks); every concurrent test and workflow job carries an
     explicit, measurement-backed timeout.
   - Ambient environment variables (`GIT_DIR`, `HOME`, `PYTHONPATH`, `UV_EXCLUDE_NEWER`,
     `NODE_OPTIONS`, `CARGO_TARGET_DIR`) are scrubbed at test and hook boundaries.
4. **Packaged artifacts are the test subject for parity:**
   - Tier 2 parity and interop always exercise the built Python wheel, packaged Rust
     `.crate` binary, and packed npm `.tgz` tarball outside the source tree.
5. **Fast inner loop vs. explicit outer tiers:**
   - `make check` runs lockfile checks, verify-only lint/format/typecheck, unit and
     property tests, Tier 1 JSON vectors (`generate_vectors.py --check`), Tier 3 fault
     catalogs, pinned `diff_fuzz.py`, `verify_release_plan.py`,
     `check_spec_coverage.py`, `check_test_mapping.py`, and conformance meta-tests in
     one local command matching `ci.yml` (`make conformance` runs the packaged Tier 2
     3-way scenarios and live interop, while merged multi-OS coverage runs across the CI
     OS matrix).
   - Heavyweight kernel NFS/SMB/disk-format tests and multi-host QEMU VMs stay isolated
     in `verify-network-fs.yml` (triggered on lock/driver PR changes, weekly, on demand,
     and as a mandatory pre-release gate).

## Rollout Plan

All three ecosystems ship together as a **synchronized multi-language `v0.1.0`** via
[`.github/workflows/release.yml`](../../../../.github/workflows/release.yml) once
one-time registry Trusted Publisher setup (`xf-gk07`) is complete:

1. **GitHub `release` Environment and Rehearsal (`xf-gk07`):** Configure the protected
   `release` GitHub Environment on `jlevy/xflock`, in which the four privileged jobs of
   `.github/workflows/release.yml` run, and run a `release.yml` rehearsal
   (`workflow_dispatch`, `publish=false`) on `main` (exercising 3-way conformance and
   the live multi-host QEMU VM suite).
2. **Registry Bootstrap for `v0.1.0`:**
   - **PyPI:** Register `jlevy/xflock` as a PyPI Pending Trusted Publisher bound to
     workflow `release.yml` and environment `release` (zero bootstrap token needed).
   - **crates.io:** Supply a short-lived crate-scoped `publish-new` bootstrap token via
     the `CARGO_REGISTRY_TOKEN` environment secret for `v0.1.0`; immediately bind the
     crates.io Trusted Publisher (`release.yml`, environment `release`) and revoke the
     token. Subsequent releases automatically activate `cargo-semver-checks` against the
     published crates.io baseline.
   - **npm:** Supply a short-lived granular automation token via the `NPM_TOKEN`
     environment secret for `v0.1.0`; immediately bind npm Trusted Publishing with OIDC
     provenance (`release.yml`, environment `release`) and revoke the token.
3. **Cut `v0.1.0`:** Push annotated tag `v0.1.0` on `main` to publish synchronized
   Python, Rust, and TypeScript packages plus the GitHub Release and freeze
   `conformance/compat/v0.1.0/`.

## Open Questions

1. **TypeScript Windows and macOS low-level syscall strategy (`xf-zdkt` — tentative
   resolution: Option B, pure zero-dependency Node.js `>= 20`):**
   - *Resolution (tentative under `decisions: tentative`; awaits final user sign-off):*
     Ship **Option B**—pure zero-dependency TypeScript (`engines.node >= 20`). Linux
     uses pure `node:fs` (`/proc`, `statfs`, `O_NOFOLLOW | O_NONBLOCK`, cached
     `getconf CLK_TCK`); macOS uses live `/usr/sbin/ioreg`, `/usr/sbin/sysctl`,
     `/bin/df -P -l --` cross-checked with `/sbin/mount`, and `/bin/ps` for live
     identity, local-FS verification, and zombie detection; Windows reads `MachineGuid`
     with `reg.exe` once per acquire and documents its limits in
     `conformance/fs-policy-matrix.md` and `conformance/parity_classes.py`
     (`fs.renameSync` delegates to libuv `MoveFileExW`, liveness returns `"unknown"`
     without calling `process.kill(pid, 0)`). These limits are properties of the
     pure-Node package. If Windows users come to need reclaim or single-winner release,
     that will be a separate native package.
2. **Package names on crates.io and npm (resolved):** All three ecosystems use the
   unscoped package name `xflock`.
3. **Version authority file (`xf-x4ze` — tentative resolution: root `VERSION`):**
   - *Resolution (tentative under `decisions: tentative`; awaits final user sign-off):*
     Use a language-neutral root [`VERSION`](../../../../VERSION) file as the single
     source of truth enforced by `devtools/verify_release_plan.py` against Git tag
     `vX.Y.Z`, `rust/Cargo.toml`, `rust/Cargo.lock`, `typescript/package.json`, Python
     `uv-dynamic-versioning`, and `CHANGELOG.md`.
4. **Python `v0.1.0` timing (resolved):** Cut a **synchronized multi-language `v0.1.0`**
   release across PyPI, crates.io, and npm once the full three-language conformance
   suite, differential fuzzing, Tier 5 hardening, and unified `release.yml` workflow
   land (pending live registry Trusted Publisher bootstrap `xf-gk07`).

## References

- [docs/xflock-reference.md](../../../xflock-reference.md): Current design rationale,
  `xflock/v1.0` normative wire contract, CPython reference notes, and Rust syscall
  appendix (split into `xflock-reference.md`, `xflock-spec.md`, and `xflock-notes.md`
  in PR #5)
- [docs/development.md](../../../development.md): Multi-language repository layout,
  epic `xf-gwxu` roadmap, and local workflows
- [docs/network-fs-qa.md](../../../network-fs-qa.md): Loopback NFS/SMB, disk-format,
  and QEMU multi-host VM QA runbook
- [SUPPLY-CHAIN-SECURITY.md](../../../../SUPPLY-CHAIN-SECURITY.md): Repository-wide
  14-day dependency cool-off and lockfile policy
- `tbd` engineering guidelines: `general-testing-rules`, `golden-testing-guidelines`,
  `filesystem-rules`, `rust-project-setup`, `rust-lint-format-rules`,
  `rust-testing-rules`, `rust-filesystem-rules`, `rust-release-rules`,
  `typescript-lint-format-rules`, `typescript-rules`, `ci-and-gates-rules`,
  `release-engineering-rules`, `supply-chain-hardening`, and
  `general-eng-agent-principles`
- Precedent repositories and templates: `simple-modern-uv`, `../fdu` (cross-target
  Rust lint, `cargo-semver-checks`, rehearse-and-publish workflow, parity deviation
  classes), `../tbd` (`pnpm` supply-chain hardening and TypeScript gates), and
  `../rust-porting-playbook` (`porting-principles-and-antipatterns.md`,
  `test-coverage-for-porting.md`, `python-to-rust-test-coverage-playbook.md`,
  `filesystem-heavy-cli-porting.md`, `cross-language-test-mapping.md`,
  `python-to-rust-porting-rules.md`, and `python-to-rust-sync-release-workflow.md`)
- Tracked `tbd` beads under epic `xf-gwxu`: `xf-0izx` (PR #5 doc split) and `xf-xd06`
  (PR #6 Python 4-layer DAG) as Phase 1 prerequisites; `xf-2h2e` (Phase 1 conformance
  suite), `xf-t1q8` (Phase 2 Rust port), `xf-qtim` (Phase 3 TypeScript port), `xf-obj2`
  (3-way cross-language interop capstone), `xf-5z8h` (Phase 4 unified release workflow
  and Tier 5 hardening), and `xf-gk07` (PyPI environment setup)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
