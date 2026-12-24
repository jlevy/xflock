---
title: Cross-Language Conformance Testing and Synchronized Rust and TypeScript Ports
description: Architectural plan for a language-neutral five-tier conformance and parity verification suite applied to Python first, then used to drive exact wire-compatible Rust and TypeScript implementations and synchronized multi-channel releases.
author: Joshua Levy (github.com/jlevy) with LLM assistance
date: 2026-12-24
status: draft
---
# Feature: Cross-Language Conformance Testing and Synchronized Rust and TypeScript Ports

**Date:** 2026-12-24 (last updated 2026-12-24)

**Author:** Joshua Levy (with LLM assistance)

**Status:** Draft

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

- **Spec-to-test traceability:** Assign stable requirement identifiers (`XF-*`) to every
  RFC 2119 clause in the `xflock/v1.0` wire specification and enforce 100% mapped
  conformance coverage across every active implementation.
- **Language-neutral verification first:** Build a five-tier verification pyramid
  (`conformance/` plus `devtools/netfs/`) that runs directly against Python today and
  replays unchanged against Rust and TypeScript as each port lands.
- **Exact parity with zero silent drift:** Enforce cross-language wire, liveness,
  error-category, and on-disk state parity using `fdu`-style explicit artifact paths,
  surface provenance sentinels, and mechanically checked deviation classes with
  zero-orphan and polluted-fixture meta-tests.
- **Live cross-language interoperability:** Verify Python, Rust, and TypeScript
  processes contending simultaneously on the same lock directories—including `SIGKILL`
  crash recovery, operator release by token, and live host identity agreement—across
  Linux, macOS, Windows, loopback NFSv4.2/4.1/3, loopback SMB 3.0 (`serverino` and
  `noserverino`), local disk formats, and multi-host QEMU VMs.
- **Symmetric four-module architecture:** Mirror Python’s strictly acyclic four-layer
  module DAG (`protocol` → `fs` → `liveness` → `locking`) identically in Rust and
  TypeScript so every implementation shares one mental model and one internal
  fault-injection boundary.
- **Highest quality and supply-chain floor across all ecosystems:** Combine the
  hardened defaults of `simple-modern-uv` (`../strif`), `../fdu`, `../tbd`, and `tbd`
  guidelines—14-day dependency cool-offs, committed lockfiles, disabled install scripts,
  SHA-pinned workflows, offline packaged-artifact smoke tests, strict verify-only CI
  gates, and one rehearse-and-publish multi-channel release workflow.

## Non-Goals

- **Changing `xflock/v1.0` wire semantics:** The protocol in `xflock/v1.0` is already
  hardened and verified against live NFS and SMB kernels; this plan ports and verifies
  it faithfully rather than redesigning it.
- **PyO3 or single-engine language bindings for Python:** Python stays a zero-dependency
  pure-stdlib package (`python/`); Rust (`rust/`) is an independent native crate.
  (Whether TypeScript uses pure Node.js or an optional N-API helper for Windows/macOS
  syscalls is called out explicitly under [Open Questions](#open-questions).)
- **Supporting object-store or SFTP FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`,
  `sshfs`):** These remain unsupported across all three languages.
- **Rewriting `python/tests/test_xflock.py` from scratch:** Existing Python tests remain
  active while portable vectors and black-box scenarios are lifted into `conformance/`
  as the single authoritative source.

## Background

### Current Baseline (`python/` and `devtools/netfs/`)

On `main` (`f89f91d`, with PR #5 splitting documentation into `xflock-reference.md` /
`xflock-spec.md` / `xflock-notes.md` and PR #6 splitting `locking.py` into the
four-layer DAG `_protocol.py` → `_fs.py` → `_liveness.py` → `locking.py`), the
repository already provides a substantial single-language test foundation:

| Surface | Volume | Measured Breakdown |
| --- | ---: | --- |
| `python/tests/test_xflock.py` | 11,083 LOC (194 test functions, 300+ parametrized cases) | 4 meta/surface/AST tests; 4 pure wire/schema/parser tests; 11 pure Rule 6 liveness and `/proc` decision tests; 59 real-FS black-box and real-process tests (including Linux `unshare` PID namespaces and fork-into-PID-1); 116 fault-injection and OS-boundary tests (lost NFSv3 `RENAME`, `ESTALE`, SMB `EIO`/`ENOTDIR`/`.__smb*`/`noserverino`, `fsync` ordering, close-time flush errors, Win32 handle/reparse retries, sticky parent + `overflowuid`) |
| `python/tests/test_{docs_and_workflows,verify_network_fs,verify_package}.py` | 373 LOC (12 test functions) | Workflow security invariants, README execution, package hygiene, overlap-oracle negative probe |
| `devtools/verify_network_fs.py` and `devtools/netfs/*` | 2,307 LOC (7 files) | `CLOCK_MONOTONIC` overlap oracle (with `--self-test-broken-lock` negative probe), `SIGKILL` stress, loopback NFSv4.2/4.1/3 + SMB 3.0 + btrfs/xfs/vfat/exfat/tmpfs/overlayfs (`loopback.sh`), stale-cache fuzzer (`stale_cache_fuzz.py`), Linux SMB client bug reproducers (`smb_client_bugs.py`), cross-host witness (`lock_witness.py`), and QEMU multi-host VM lab (`multihost_lab.py`) |

### Why Naive Porting Fails

Porting a 4.6k-LOC systems library by hand-translating tests into each language creates
four predictable failure modes:

1. **Coverage mistaken for parity:** Independent test suites can each pass while two
   implementations silently disagree on `machine_id` normalization, `start_ticks`
   validation, Windows hostname casing, or SMB `ENOTDIR` handling.
2. **Fixture divergence:** Copying JSON records or edge-case inputs into `python/`,
   `rust/`, and `typescript/` causes edge cases fixed in one language to go untested in
   the others.
3. **Host-runtime syscall traps:** Higher-level standard libraries silently violate
   `xflock/v1.0` invariants—most critically Rust’s `std::fs::rename` and Node.js/libuv’s
   `uv_fs_rename` on Windows (both pass `MOVEFILE_REPLACE_EXISTING`, which can overwrite
   a directory symlink, NTFS junction, or existing retire receipt), Rust’s
   `File::sync_all()` on macOS (`F_FULLFSYNC` instead of `fsync(2)`), and Rust’s
   `File::drop` discarding Unix NFS `close(2)` errors.
4. **Silent test weakening and empty gates:** Skipping OS-specific tests when a runner
   lacks privileges, falling back to `PATH` binaries during parity runs, or letting a
   broad deviation matcher absorb unrelated regressions turns red failures into silent
   greens.

### Precedents in Sibling Repositories and `tbd` Guidelines

This plan adopts the highest verified floor across four sources:

- **`tbd` guidelines** (`general-testing-rules`, `golden-testing-guidelines`,
  `filesystem-rules`, `rust-project-setup`, `rust-lint-format-rules`,
  `rust-testing-rules`, `rust-filesystem-rules`, `rust-release-rules`,
  `typescript-lint-format-rules`, `typescript-rules`, `ci-and-gates-rules`,
  `release-engineering-rules`, `supply-chain-hardening`, `general-eng-agent-principles`).
- **`simple-modern-uv` / `../strif`:** `uv.toml` single-source 14-day cool-off,
  `--locked` offline `--no-build-isolation` builds, isolated wheel/sdist verification,
  and live kernel NFS/SMB CI gates.
- **`../fdu`:** Single authoritative product version, rehearse-and-publish release
  workflow with protected `release` environment, `cargo-deny` + `cargo-semver-checks`,
  two-mode cross-target Rust linting (`make cross-lint`), and mechanical parity
  deviation classes with zero-orphan and polluted-fixture meta-tests.
- **`../tbd`:** `pnpm` workspace supply-chain policy (`minimumReleaseAge`,
  `ignoreScripts`, `--frozen-lockfile`), ESM `tsdown` + `.d.mts`, `publint`, ESLint
  config-contract checks, and OIDC provenance npm publishing.

## Design

### Approach

#### 1. Symmetric Four-Layer Acyclic Architecture Across All Languages

Every implementation obeys the same strict, acyclic four-layer dependency DAG enforced
by automated structural checks:

```text
Layer 0: protocol   Pure wire contract, constants, error taxonomy, token/name/path/JSON
                    validation, HMAC-SHA256 machine_id derivation, pure Rule 6 liveness
                    decision function (plain data in -> verdict out; zero OS syscalls)
            ▲
Layer 1: fs         Narrow platform OS and filesystem boundary: non-replacing rename
                    (MoveFileExW(..., 0) on Windows), direct fsync + checked close(2),
                    O_NOFOLLOW|O_NONBLOCK regular-file reads, statfs + mountinfo local-FS
                    gate, Linux SMB detection, utimensat no-follow touch, Win32 retries,
                    \\?\ verbatim long-path normalization
            ▲   ▲
Layer 2: liveness   Platform process identity and probing: live host, raw machine ID,
                    authentic boot_id, Linux /proc NStgid/pidns/timens/stat, macOS
                    proc_pidinfo/gethostuuid, Windows OpenProcess/GetProcessTimes,
                    fork-generation counter, immutable identity cache -> delegates final
                    verdict to Layer 0's pure Rule 6 evaluator
            ▲   ▲   ▲
Layer 3: locking    100% platform-neutral core state machine and public API: staging,
                    commit, inspection, Rule 5 bounded sidecar pruning, Rule 4 unified
                    retirement and dead-owner reclaim, contention/reconcile/rollback,
                    timeout diagnostics, handle lifecycle
```

| Layer | Python (`python/src/xflock/`) | Rust (`rust/src/`) | TypeScript (`typescript/src/`) |
| --- | --- | --- | --- |
| Layer 0 | `_protocol.py` | `protocol.rs` | `protocol.ts` |
| Layer 1 | `_fs.py` | `fs.rs` | `fs.ts` |
| Layer 2 | `_liveness.py` | `liveness.rs` | `liveness.ts` |
| Layer 3 | `locking.py` | `locking.rs` | `locking.ts` |
| Public root | `__init__.py` | `lib.rs` | `index.ts` |

Two design consequences make this decomposition pay dividends immediately:

- **Extracting pure Rule 6 liveness into Layer 0** decouples the trickiest policy logic
  in the entire specification (host/machine/boot/namespace/PID-reuse/earlier-boot rules)
  from OS syscalls. All three languages can execute one shared truth-table vector file
  with 100+ edge cases in milliseconds with zero mocks.
- **Isolating every OS syscall behind Layer 1 (`fs`)** lets Layer 3 (`locking`) remain
  structurally identical across Python, Rust, and TypeScript—and provides one narrow,
  zero-production-cost seam (`FsOps` trait/protocol/interface + `ClockOps`) for
  deterministic commit-boundary fault injection.

#### 2. Normative Requirement Traceability (`XF-*` IDs)

Assign stable, human-readable requirement IDs to every RFC 2119 clause in the wire
specification (`docs/xflock-spec.md` once PR #5 lands; currently Part 2 of
[xflock-reference.md](../../../xflock-reference.md)):

| Prefix | Spec Section | Examples |
| --- | --- | --- |
| `XF-LAY-*` | Section 1: On-disk layout, permissions, foreign sidecars | `XF-LAY-01` (empty `<lock>/` unlocked), `XF-LAY-02` (tolerate vanishing `.locktmp/`), `XF-LAY-03` (ignore foreign sidecars) |
| `XF-TOK-*` | Section 1: Token grammar, entropy, UTC extraction | `XF-TOK-01` (strict token regex & 48-byte max), `XF-TOK-02` (impossible UTC calendar fails closed) |
| `XF-NAM-*` | Section 1: Bounded text, path anchoring, name validation | `XF-NAM-01` (forbidden Unicode controls/bidi/surrogates), `XF-NAM-02` (Windows DOS reserved names), `XF-NAM-03` (Kelvin-sign `.locktmp` fold) |
| `XF-JSN-*` | Section 2: Owner JSON schema, versioning, `machine_id` HMAC | `XF-JSN-01` (strict RFC 8259 & 64 KiB cap), `XF-JSN-02` (`v1.x` additive minor / `v2.*` fail closed), `XF-JSN-03` (bool-as-int rejected), `XF-JSN-04` (Linux `start_ticks` required for `create_time`), `XF-JSN-05` (`machine_id` HMAC vectors) |
| `XF-PUB-*` | Section 3.1: Publish (acquire) and reconciliation | `XF-PUB-01` (born non-empty stage rename), `XF-PUB-02` (lost `RENAME` reply reconciliation), `XF-PUB-03` (refuse symlinks/junctions/FIFOs) |
| `XF-INS-*` | Section 3.2: Inspection | `XF-INS-01` (bounded regular-file read), `XF-INS-02` (foreign sibling handling) |
| `XF-RET-*` | Section 3.3: Release and dead-owner reclaim | `XF-RET-01` (token-named retire receipt ABA safety), `XF-RET-02` (direct token-safe `unlink` fallback on `ENOSPC`/`EIO`), `XF-RET-03` (non-reentrant & fork child never releases) |
| `XF-PRN-*` | Section 3.4: Bounded sidecar pruning | `XF-PRN-01` (detach-first `stage -> clean` rename), `XF-PRN-02` (300s retention & 64-entry cap) |
| `XF-LIV-*` | Section 4: Conservative process liveness | `XF-LIV-01` (host + `machine_id` + `pidns` scope), `XF-LIV-02` (verified local-FS earlier-boot 60s skew guard), `XF-LIV-03` (authentic Linux `boot_id` & strict LF `NStgid`), `XF-LIV-04` (zombie thread-group leader with `num_threads > 1`) |

Every vector, scenario, and cataloged fault declares `spec_ids: ["XF-..."]`. A small,
unit-tested gate script (`devtools/check_spec_coverage.py`) parses all `XF-*` IDs from
the spec and fails CI if any requirement has zero mapped tests or any active language
skips a required test without an explicit `DECLINED` entry.

#### 3. The Five-Tier Language-Neutral Verification Pyramid

```text
                       ┌───────────────────────────────────────┐
                       │ Tier 5: Extreme Outer-Tier Torture    │  Power-cut (dm-flakey/FUSE),
                       │ (release / nightly / OS-specific CI)  │  async/Drop/AbortSignal cancel,
                       ├───────────────────────────────────────┤  Win32 \\?\ & junctions, ._*
                       │ Tier 4: Live Kernel & Multi-Host QA   │  loopback NFSv4.2/4.1/3, SMB 3.0
                       │ (verify-network-fs.yml + QEMU VM lab) │  (+noserverino), btrfs/xfs/FAT,
                       ├───────────────────────────────────────┤  mixed-language cross-VM lab
                       │ Tier 3: Scripted Fault Catalog + Fuzz │  100% mapped Layer-1 FsOps/Clock
                       │ (per-language native + proptest/fuzz) │  commit-boundary faults & state-
                       ├───────────────────────────────────────┤  machine fuzzing (pinned seeds)
                       │ Tier 2: Black-Box Scenarios + Interop │  Packaged-artifact drivers, exact
                       │ (conformance/scenarios/ + parity)     │  diff & deviation classifier,
                       ├───────────────────────────────────────┤  6-pair cross-language interop
                       │ Tier 1: Declarative JSON Vectors      │  tokens, names, JSON schema,
                       │ (conformance/vectors/*.json)          │  HMAC, /proc parsers, Rule 6
                       └───────────────────────────────────────┘  truth table (<50ms per lang)
```

##### Tier 1 — Declarative JSON Conformance Vectors (`conformance/vectors/*.json`)

One authoritative JSON file per Layer 0 domain, loaded directly by `pytest`, `cargo
test`, and `vitest` (zero subprocess overhead):

- `conformance/vectors/tokens.json`: valid/invalid token regexes, 48-byte limit,
  uppercase rejection, UTC calendar extraction including impossible dates (`month=13`,
  `day=32`, `sec=60`, leap-year boundaries).
- `conformance/vectors/names_and_paths.json`: forbidden Unicode controls/surrogates/bidi
  characters, 255-codepoint boundary, trailing `.` and space, Windows DOS device names
  (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with spaces/extensions),
  `.locktmp` case folding including U+212A KELVIN SIGN, raw trailing `.`/`..`, `/` and
  `\` rejection.
- `conformance/vectors/owner_records.json`: strict RFC 8259 (`NaN`/`Infinity` anywhere,
  including unknown keys), UTF-8 errors, 64 KiB byte cap, `xflock/v1.0` and additive
  `v1.1` unknown keys, `v2.0` and huge-digit major rejection, JSON boolean-as-integer
  rejection, integer range boundaries (`pid` in `[1, 2^32-1]`, `start_ticks` in
  `[0, 2^64-1]`), Linux `start_ticks: null` with non-null `create_time` rejection,
  `token` mismatch with filename, optional/mismatched `lock_name`.
- `conformance/vectors/hmac_machine_id.json`: normative test vectors
  (`0123456789abcdef0123456789abcdef` → `37c7ebc6409b69a8a2a7a1d716905d57`;
  `B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B` → `187a414fec730e88463cc477533e4a54`),
  surrounding ASCII whitespace stripping, all-zero rejection, case preservation.
- `conformance/vectors/proc_and_mountinfo.json`: `/proc/<pid>/stat` parsing (`comm` with
  spaces, nested parentheses, `\r`), `/proc/self/status` `NStgid` strict LF-only
  splitting (anti-spoofing `\rNStgid:` / `\u2028`), `/proc/self/mountinfo` octal
  unescaping, bind-mounted `boot_id` detection, and local vs. passthrough/network FS
  classification (`ext4`/`xfs`/`btrfs`/`tmpfs` vs. `9p`/`nfs4`/`cifs`/`fuse`).
- `conformance/vectors/liveness_rule6.json`: pure Rule 6 truth table covering every
  local-scope, remote-host, generic-hostname (`localhost`, `(none)`), cloned-VM
  (`boot_id` mismatch on shared vs. local FS), earlier-boot 60 s skew boundary,
  PID-reuse (`start_ticks`/`create_time`), zombie `num_threads`, `hidepid=2`, and
  Windows `boot:<sec>` non-UUID case.

##### Tier 2 — Black-Box Protocol Scenarios, Exact Parity, and Cross-Language Interop

Each language provides a thin, test-only CLI adapter (`conformance-driver`) that imports
**only that language’s built/packaged public distribution** (Python wheel in an isolated
venv, packaged Rust crate binary, packed npm tarball in a clean directory—never raw
source shortcuts or `PATH` lookups):

- **Explicit artifact paths (no `PATH` fallback):** The runner requires explicit
  absolute paths (`XFLOCK_DRIVER_PYTHON`, `XFLOCK_DRIVER_RUST`, `XFLOCK_DRIVER_TS`),
  preflights existence and executability, and prints every exercised artifact path.
- **Uniform JSON-lines driver contract:**
  - `meta`: prints a **surface provenance sentinel** (`surface`, `version`, `artifact`,
    `pid`, `capabilities`). The parity runner fails loudly if two legs report the same
    surface or produce an unverified empty diff.
  - `identity --path <dir>`: emits the process’s live on-disk `owner` JSON object plus
    `is_verified_local_fs` and `os`. Running `identity` across Python, Rust, and
    TypeScript on the same CI host proves **byte-identical `host`, `machine_id`,
    `boot_id`, `pidns`, `timens`, and `is_verified_local_fs`** on Linux, macOS, and
    Windows!
  - `acquire --lock <path> [opts]` / `hold --lock <path> [opts]` (writes acquired JSON
    line and flushes, then waits on stdin for `"release"` or `SIGKILL`) /
    `release --lock <path> --token <tok>` / `with-lock --lock <path> -- <cmd>` /
    `broken-hold` (deliberate no-op lock for negative probes).
- **Transparent-box state capture:** After every scenario step, the runner captures the
  complete normalized directory tree of `<parent>`, `<lock>/`, and `.<name>.locktmp/`,
  plus normalized owner JSON (unstable fields—tokens, PIDs, timestamps, temp roots—are
  normalized deterministically at write time; stable fields—`format`, `holder_state`,
  error kind, exit code, entry sets—are asserted verbatim without loose regexes).
- **Mechanical deviation classifier (`conformance/parity_classes.py`, modeled on `fdu`):**
  - Any cross-language difference in normalized output lands in a committed diff file
    and must match a named deviation class (for example, host-language error class names
    or Rust `Drop` non-throwing semantics vs. explicit `release()`).
  - **Unclassified difference = hard CI failure.**
  - **Zero-orphan meta-test:** Every declared deviation class must explain `count > 0`
    recorded cases; unused classes fail unit tests until deleted so they cannot silently
    absorb regressions.
  - **Polluted-fixture negative test per class:** Every matcher is unit-tested against a
    matching hunk plus one genuinely altered field and must return `false`.
  - **Explicit `DECLINED` registry by exact scenario name:** Scenarios a runtime or OS
    cannot express (such as POSIX `fork()`-into-PID-1 in Node.js or Windows) are listed
    by exact name; the runner asserts every other scenario in `conformance/scenarios/`
    executed.
- **Live 3-language interoperability matrix (`conformance/interop.py`):**
  - Ordered pair tests across all 6 `(holder, contender)` pairs of `{Python, Rust, TS}`:
    live contention + clean handoff, `SIGKILL` local crash + cross-language dead-owner
    reclaim, cross-language operator `release(token=...)`, and ABA late-releaser refusal
    across languages.
  - Simultaneous 3-language `CLOCK_MONOTONIC` overlap oracle (2 Python + 2 Rust + 2
    TypeScript workers contending under `SIGKILL` chaos with `overlaps == 0`), paired
    with a mandatory **broken-lock negative probe** verifying that substituting a
    `broken-hold` worker in *any* language causes `overlaps > 0` and nonzero exit.

##### Tier 3 — Scripted Commit-Boundary Fault Catalog and Property Fuzzing

The 116 fault-injection tests in `python/tests/test_xflock.py` prove the hardest
invariants (NFSv3 lost `RENAME`, `ESTALE`, Linux SMB `EIO`/`ENOTDIR`/`.__smb*`/cached
non-dir/`noserverino`, `fsync` ordering, close-time `ENOSPC`, `.locktmp` vanish races,
post-commit interrupts, Win32 sharing violations, sticky parent + `overflowuid`).

To guarantee all three languages test every single one of these faults without building
a brittle cross-process syscall-interception daemon:

1. **Shared Fault Catalog (`conformance/faults/catalog.json`):** A declarative catalog
   enumerating every fault ID (e.g., `lost-nfs3-commit-rename`,
   `lost-nfs3-retire-rename`, `estale-locktmp-dentry`, `smb-cached-non-dir-acquire`,
   `smb-leaked-handle-eio-release`, `nfs-close-enospc`, `post-commit-interrupt`,
   `aba-two-waiters-reclaim`, `win-movefileex-no-replace-junction`,
   `macos-fsync-not-fullfsync`, `sticky-parent-overflowuid`), its `spec_ids`, the exact
   Layer 1 syscall boundary and injected error/sequence, and the required observable
   outcome (error kind, `holder_state`, on-disk cleanup, no double-close).
2. **Narrow Layer 1 `FsOps` / `ClockOps` injection seam per language:**
   - Python: existing module-attribute seam on `_fs` / `_liveness` (verified in PR #6).
   - Rust: zero-cost internal trait `FsOps` (monomorphized to `RealFs` in production,
     `FaultFs` in `#[cfg(test)]`) plus injectable clock.
   - TypeScript: narrow internal `FsOps` / `ClockOps` object passed to Layer 3 core
     (defaulting to real `node:fs` ops in production).
3. **100% fault-ID enforcement:** Each language emits its executed fault-ID list (or
   uses a standardized test-name convention checked by `devtools/check_spec_coverage.py`)
   so CI fails if any fault in `catalog.json` is unimplemented or silently skipped.
4. **Commit-boundary atomicity proof (`filesystem-rules`):** Inject failure **before,
   during, and after** each of the four atomic transitions (`stage -> lock`,
   `owner -> retire`, `stage -> clean`, `rmdir(<lock>)`) and assert observers never see
   a partial owner record and delayed actors never touch a successor’s lock.
5. **Deterministic property-based state-machine fuzzing:** Add fixed-seed randomized
   state-machine tests (`proptest` in Rust, fixed-seed generator in Python and
   TypeScript) exploring arbitrary interleavings of `{acquire, crash_mid_stage,
   crash_post_commit, crash_mid_retire, foreign_sibling, stale_cache_view, prune,
   release}` with pinned CI seeds and printed minimal reproducers on failure.

##### Tier 4 — Language-Agnostic Live Kernel and Multi-Host QA (`devtools/netfs/`)

Every tool in `devtools/verify_network_fs.py` and `devtools/netfs/` (`loopback.sh`,
`stale_cache_fuzz.py`, `smb_client_bugs.py`, `lock_witness.py`, `multihost_lab.py`)
currently calls Python `xflock` directly. Extending them with `--impl python|rust|ts|mixed`
using the Tier 2 conformance drivers turns the entire live kernel suite into a
cross-language proving ground with zero duplicated mount/VM orchestration:

- **Loopback NFSv4.2, NFSv4.1, NFSv3 (`loopback.sh nfs`):** Run overlap oracle,
  `SIGKILL` rounds, and `stale_cache_fuzz.py` for each language and for `mixed`
  (Python + Rust + TypeScript contending across two `nosharecache` mounts).
- **Loopback SMB 3.0 (`loopback.sh smb`):** Run dual-mount `nosharesock` + `noserverino`
  and `smb_client_bugs.py` (leaked-handle and phantom-directory client bugs) against
  each language and `mixed`.
- **Local disk formats (`loopback.sh disks`):** Verify btrfs, xfs, vfat, exfat, tmpfs,
  and overlayfs across all active languages.
- **Multi-host QEMU VM lab (`multihost_lab.py`):** Ship the Python source, statically
  linked Linux Rust test driver, and Node.js TypeScript test driver into the VM control
  share so VM `c1` and VM `c2` run **cross-language, cross-host** contention, dead
  remote holder fail-closed, power loss, server restart, network partition, and cloned-VM
  scenarios (e.g., Rust on `c1` vs. Python on `c2`, TypeScript on `c1` vs. Rust on `c2`).

##### Tier 5 — Extreme Hardening Outer Tiers

Targeted tests closing every remaining gap outside single-host local tests:

- **Windows native CI proofs:** Real NTFS directory junctions (`mklink /J`), `\\?\`
  verbatim paths exceeding `MAX_PATH` (260 chars), Win32 `MoveFileExW(..., 0)` refusal
  to clobber junctions/files, `STILL_ACTIVE` (`259`) process-exit handling, and
  `FILE_SHARE_DELETE` contention.
- **Rust `Drop`/panic-unwinding and async cancellation torture:** Verify that panicking
  inside a lock scope releases cleanly without panicking inside `Drop`, that
  `tokio::task::spawn_blocking` / dropped futures never leave a held lock orphaned, and
  that `fsync` on macOS calls `libc::fsync` rather than `F_FULLFSYNC`.
- **TypeScript async and `AbortSignal` cancellation torture:** Verify aborting during
  wait cleans up any staged directory, never releases another holder’s lock, and rejects
  cleanly with an abort error without dangling timers or unhandled rejections.
- **Foreign-sibling and non-UTF-8 edge matrix:** AppleDouble (`._*`), `.DS_Store`,
  `Thumbs.db`, `.nfs*`, and non-UTF-8 POSIX paths (where valid on Unix in Rust `OsStr`
  vs. strict UTF-8 lock-name validation required by `XF-NAM-*`).
- **Optional Linux power-cut durability probe (`dm-flakey` / FUSE fault injector):**
  Manual/nightly root QA script proving `fsync=True` leaves a valid reboot-recoverable
  owner record across simulated crash power-cuts on delayed-allocation filesystems.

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
│   ├── scenarios/                        # Tier 2: black-box protocol scenario specs
│   ├── faults/
│   │   └── catalog.json                  # Tier 3: normative fault-ID catalog
│   ├── deviations/                       # Committed, classified cross-language diffs
│   ├── run_conformance.py                # Tier 2 scenario + parity runner (stdlib only)
│   ├── parity_classes.py                 # Mechanical deviation classifier (fdu pattern)
│   ├── interop.py                        # Live 3-language interop + broken-lock oracle
│   └── tests/                            # Meta-tests: zero-orphan, polluted fixtures, runner
├── python/                               # simple-modern-uv Python package
│   ├── pyproject.toml, uv.toml, uv.lock
│   ├── src/xflock/{__init__,_protocol,_fs,_liveness,locking}.py
│   └── tests/{test_xflock,conformance_driver,test_conformance_vectors,...}.py
├── rust/                                 # Rust crate (fdu / tbd Rust floor)
│   ├── Cargo.toml, Cargo.lock, rust-toolchain.toml, rustfmt.toml, deny.toml, clippy.toml
│   ├── src/{lib,protocol,fs,liveness,locking}.rs
│   └── tests/{conformance_vectors,fault_catalog,proptest_state_machine,...}.rs
├── typescript/                           # TypeScript package (tbd pnpm/TS floor)
│   ├── package.json, pnpm-workspace.yaml, pnpm-lock.yaml, tsconfig.json, eslint.config.mjs
│   ├── src/{index,protocol,fs,liveness,locking}.ts
│   └── tests/{conformance_vectors,fault_catalog,conformance_driver,...}.test.ts
├── devtools/
│   ├── lint.py                           # Unified verify/fix lint orchestrator
│   ├── check_spec_coverage.py            # Verifies 100% XF-* spec & fault-ID coverage
│   ├── check_rust_cross_lint.py          # Two-mode local/strict cross-target clippy
│   ├── verify_package.py                 # Python wheel/sdist offline verification
│   ├── verify_release_plan.py            # Single-version + tag + changelog authority check
│   ├── verify_network_fs.py              # Extended with --impl python|rust|ts|mixed
│   └── netfs/                            # Extended with --impl python|rust|ts|mixed
├── docs/
│   ├── xflock-spec.md                    # Normative xflock/v1.0 spec with XF-* IDs
│   ├── xflock-reference.md               # Background, rationale, boundaries, recovery
│   ├── xflock-notes.md                   # CPython, Rust, and TypeScript notes
│   ├── architecture.md
│   ├── development.md
│   ├── network-fs-qa.md
│   └── publishing.md
├── VERSION                               # Single authoritative SemVer version (or Cargo/tag verified)
└── Makefile                              # Unified root entry point: make check, make test, ...
```

### API Changes

#### Public API Mapping Across All Three Languages

All three packages expose identical semantics, defaults (`timeout = 30s`,
`poll_interval = 50ms`, `reclaim_dead = true`, `make_parents = false`, `fsync = true`),
and `LockHolderState` enum values (`running`, `contended`, `unknown`, `dead`, `invalid`),
using idiomatic surface types in each language:

| Concept | Python (`xflock`) | Rust (`xflock`) | TypeScript (`xflock`) |
| --- | --- | --- | --- |
| Scoped lock | `with xflock(path, **opts) as lock:` | `let lock = XfLock::acquire(path, opts)?;` (RAII `Drop` + explicit `lock.release()?` so release errors are never silently dropped) | `await withXflock(path, opts, fn)` and `acquireXflockSync` / `acquireXflock` (plus `Symbol.dispose` / `Symbol.asyncDispose` with explicit `lock.release()`) |
| Split acquire | `acquire_xflock(path, *, timeout=30.0, poll_interval=0.05, reclaim_dead=True, make_parents=False, fsync=True) -> XfLock` | `acquire_xflock(path: impl AsRef<Path>, opts: LockOptions) -> Result<XfLock, LockError>` | `acquireXflock(path, opts?: LockOptions): Promise<XfLock>` and `acquireXflockSync(path, opts?): XfLock` |
| Operator release | `release_xflock(path, *, token: str) -> bool` | `release_xflock(path: impl AsRef<Path>, token: &str) -> Result<bool, LockError>` | `releaseXflock(path, { token }): Promise<boolean>` and `releaseXflockSync(path, { token }): boolean` |
| Handle | `XfLock` (`lock_path`, `token`, `released`, `release()`) | `XfLock` (`lock_path()`, `token()`, `is_released()`, `release(self) -> Result<bool, LockError>`, panic-safe `Drop`) | `XfLock` (`lockPath`, `token`, `released`, `release()`, `releaseSync()`) |
| Error taxonomy | `LockTimeoutError` (`lock_path`, `holder_token`, `holder_state`), `LockLostError` (`lock_path`, `token`), stdlib `ValueError` / `FileNotFoundError` / `NotADirectoryError` / `OSError` | Typed `LockError` enum (`Timeout { lock_path, holder_token, holder_state }`, `Lost { lock_path, token }`, `InvalidInput`, `NotADirectory`, `ParentNotFound`, `Io`) | `LockTimeoutError` (`lockPath`, `holderToken`, `holderState`), `LockLostError` (`lockPath`, `token`), `RangeError` / `TypeError` / Node `ErrnoException` |
| Runtime dependencies | 0 (stdlib only) | `libc` (Unix) and narrow `windows-sys` features (Windows) only; 0 other runtime crates | 0 (Node.js built-ins only; see [Open Question 1](#open-questions) on Windows `MoveFileExW`) |

*Note on Rust `Drop` vs. Python `__exit__`:* Rust `Drop::drop` cannot return a `Result`
and must never panic (panicking during unwind aborts the process). Therefore Rust `XfLock`
exposes an explicit consuming `lock.release() -> Result<bool, LockError>` (which maps
1:1 to Python’s normal context-manager exit, surfacing `LockError::Lost` and release
`Io` errors) while `Drop` performs best-effort release on early return/unwind and logs
any error via a lightweight hook or stderr—classified explicitly as a named parity
deviation class in `conformance/parity_classes.py`.

#### Ecosystem Quality Floors (Highest Bar Across `strif`, `fdu`, `tbd`, and `tbd` Guidelines)

| Gate | Python (`python/`) | Rust (`rust/`) | TypeScript (`typescript/`) |
| --- | --- | --- | --- |
| Cool-off & lockfile | `python/uv.toml` (`exclude-newer = "14 days"`), `python/uv.lock`, `uv lock --check`, `--locked` | `rust/Cargo.lock`, `--locked`, pinned `rust/rust-toolchain.toml`, `deny.toml` (`cargo-deny`), manual ≥14-day crate audit | `pnpm-workspace.yaml` (`minimumReleaseAge: 20160`, `ignoreScripts: true`, `blockExoticSubdeps: true`), `pnpm-lock.yaml`, `--frozen-lockfile`, `pnpm audit` |
| Verify-only lint & types | `codespell`, `ruff check`, `ruff format --check`, `basedpyright --stats` (0 errors/warnings) | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`, `[lints.rust]` (`warnings`, `missing_docs`, `unsafe_code = "deny"`), `[lints.clippy]` (`pedantic`, `unwrap_used = "deny"`), strict cross-target clippy (`check_rust_cross_lint.py`) | `tsc --noEmit` (strict floor: `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`), `eslint . --max-warnings 0` + `prettier --check` + `check-eslint-contract.mjs` (proving `curly` & `no-floating-promises` active across all extensions) |
| Runtime floor & matrix | Python 3.11–3.15 on Linux, macOS, Windows (`XFLOCK_REQUIRE_NAMESPACE_TESTS=1` on Linux) | MSRV `rust-version = "1.85"` (`cargo +1.85.0 test --locked`) + pinned dev toolchain on Linux, macOS, Windows; `cargo-semver-checks` on public API | Node 20 LTS floor + Node 24 current on Linux, macOS, Windows; Vitest + v8 coverage |
| Packaged artifact proof | Offline `--no-build-isolation` wheel/sdist build, sdist hygiene, isolated sdist pytest, offline empty-venv wheel smoke test | `cargo package --locked`, hygiene check, unpack `.crate` outside checkout, offline build + smoke test + conformance driver | `tsdown` ESM + `.d.mts`, `publint`, `pnpm pack`, offline `--ignore-scripts` install outside checkout + smoke test + conformance driver |
| Dependency floor proof | AST scan of all `python/src/xflock/*.py` (stdlib-only + strict DAG + zero top-level `ctypes`) | `cargo tree -p xflock --prefix none` captured-status check (only `libc`/`windows-sys`); `cargo metadata` `[lints]` verifier | `package.json` `dependencies` empty check + `publint` |

## Implementation Plan

Each phase is sized as one cohesive PR or one formal GitHub stack (`gh stack`), with
every phase leaving `main` green and verified end to end.

### Phase 1: Normative Spec IDs and Language-Neutral Conformance Suite (Python First)

Establish the single authoritative conformance corpus and prove 100% pass against the
packaged Python wheel before writing a line of Rust or TypeScript.

- [ ] Merge PR #5 (`docs/xflock-spec.md`) and PR #6 (Python 4-layer DAG) to `main`, then
  assign stable `XF-*` requirement IDs to every RFC 2119 clause in `docs/xflock-spec.md`.
- [ ] Extract the pure Rule 6 liveness decision function into Layer 0
  (`python/src/xflock/_protocol.py`) so it takes plain data inputs and zero OS calls.
- [ ] Create `conformance/vectors/*.json` (Tier 1: `tokens`, `names_and_paths`,
  `owner_records`, `hmac_machine_id`, `proc_and_mountinfo`, `liveness_rule6`), lifting
  the declarative cases from `python/tests/test_xflock.py` into one authoritative source
  and wiring `python/tests/test_conformance_vectors.py`.
- [ ] Create `conformance/scenarios/`, `conformance/run_conformance.py`,
  `conformance/parity_classes.py` (with zero-orphan and polluted-fixture meta-tests in
  `conformance/tests/`), `conformance/interop.py` (with `--self-test-broken-lock`), and
  `python/tests/conformance_driver.py` (exercising the built wheel in an isolated venv).
- [ ] Create `conformance/faults/catalog.json` (Tier 3 fault catalog mapped to `XF-*`
  IDs) and `devtools/check_spec_coverage.py` proving 100% spec and fault-ID coverage on
  Python.
- [ ] Extend `devtools/verify_network_fs.py` and `devtools/netfs/*` to accept
  `--impl python|rust|ts|mixed` via the Tier 2 conformance driver interface, verifying
  full loopback NFS/SMB/disk-format pass on `--impl python`.
- [ ] Wire `make conformance` and `make check-spec-coverage` into root `Makefile` and
  `.github/workflows/ci.yml`.

### Phase 2: Exact Wire-Compatible Rust Implementation (`rust/`) and Python↔Rust Parity

Build the native Rust crate mirroring the 4-layer DAG and drive every module directly
against Tiers 1–4.

- [ ] Scaffold `rust/` (`Cargo.toml` with `edition = "2024"` and `rust-version = "1.85"`,
  committed `Cargo.lock`, pinned `rust-toolchain.toml`, `rustfmt.toml`, `deny.toml`,
  `clippy.toml`, `[lints]` floor, `devtools/check_rust_cross_lint.py`, and
  `devtools/verify_rust_package.py`).
- [ ] Implement `rust/src/protocol.rs` (Layer 0) and pass 100% of `conformance/vectors/`
  plus `proptest` property tests (token round-trip, RFC 8259 JSON, Rule 6 invariants).
- [ ] Implement `rust/src/fs.rs` (Layer 1) with direct OS syscalls bypassing all three
  `std::fs` traps: Win32 `MoveFileExW(src, dst, 0)`, Unix `libc::fsync(fd)` + checked
  single `libc::close(fd)`, `O_NOFOLLOW | O_NONBLOCK` regular-file reads, `utimensat`
  no-follow touch, Linux `statfs` + `O_PATH`/`fdinfo` `mnt_id` + `mountinfo`, macOS
  `statfs64` `MNT_LOCAL`, Windows `\\?\` verbatim long-path handling and
  `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)`, behind an internal `FsOps` trait for test
  fault injection.
- [ ] Implement `rust/src/liveness.rs` (Layer 2) with live host/machine-ID/boot-ID
  reads, Linux `/proc` `NStgid`/`pidns`/`timens`/`stat`, macOS `gethostuuid` +
  `proc_pidinfo`, Windows `OpenProcess`/`GetProcessTimes`/`WaitForSingleObject`, and
  `pthread_atfork` atomic `FORK_GEN`.
- [ ] Implement `rust/src/locking.rs` and `rust/src/lib.rs` (Layer 3) with explicit
  `release(self) -> Result<bool, LockError>` and panic-safe `Drop`.
- [ ] Implement Rust’s fault-catalog runner (`rust/tests/fault_catalog.rs` covering 100%
  of `conformance/faults/catalog.json`), `proptest` randomized state-machine fuzzer, and
  packaged-crate conformance driver (`xflock-conformance-driver`).
- [ ] Wire Rust into root `Makefile`, `ci.yml` (Linux/macOS/Windows native tests, MSRV
  `1.85` test job, strict cross-target clippy, `cargo-deny`, `rustdoc`, packaged-crate
  smoke test, **Python↔Rust live identity parity, scenario parity, and interop oracle**),
  and `verify-network-fs.yml` (`--impl rust` and `--impl mixed`).

### Phase 3: Exact Wire-Compatible TypeScript Implementation (`typescript/`) and 3-Way Parity

Resolve [Open Question 1](#open-questions) on Windows/macOS low-level syscalls, then
implement the TypeScript package and enforce full 3-way parity across Python, Rust, and
TypeScript.

- [ ] Scaffold `typescript/` (`package.json` with `dependencies: {}`, `engines.node >= 20`,
  `pnpm-workspace.yaml` with `minimumReleaseAge: 20160`, `ignoreScripts: true`,
  `blockExoticSubdeps: true`, committed `pnpm-lock.yaml`, strict `tsconfig.json`,
  ESLint + Prettier + `check-eslint-contract.mjs`, `tsdown`, `publint`, Vitest + v8
  coverage, and `devtools/verify_ts_package.py`).
- [ ] Implement the 4-layer DAG (`protocol.ts`, `fs.ts`, `liveness.ts`, `locking.ts`,
  `index.ts`) providing both synchronous and async/`AbortSignal`-safe APIs, passing 100%
  of Tier 1 JSON vectors and Tier 3 `conformance/faults/catalog.json` via the Layer 1
  `FsOps` injection seam.
- [ ] Wire TypeScript’s packed-tarball conformance driver (`conformance-driver.mjs`),
  async/`AbortSignal` cancellation torture tests, and fixed-seed state-machine fuzzer.
- [ ] Enable full **3-way Python↔Rust↔TypeScript parity and 6-pair live interop** across
  Linux, macOS, and Windows in `ci.yml` (Node 20 LTS floor + Node 24 current) and
  `verify-network-fs.yml` (`--impl ts` and 3-way `--impl mixed` on loopback NFS/SMB,
  disk formats, and multi-host QEMU VMs).

### Phase 4: Synchronized Multi-Channel Releases and Extreme Hardening

Unify release orchestration across PyPI, crates.io, and npm following `../fdu` and
`../tbd`, and add the remaining Tier 5 extreme outer-tier proofs.

- [ ] Introduce single authoritative version verification (`devtools/verify_release_plan.py`)
  enforcing exact version agreement across Git tag `vX.Y.Z`, `rust/Cargo.toml`,
  `typescript/package.json`, Python `uv-dynamic-versioning`, and `CHANGELOG.md`.
- [ ] Evolve `.github/workflows/publish.yml` into a unified rehearse-and-publish
  workflow (`release.yml`, modeled on `../fdu` and `../tbd`):
  - Default `workflow_dispatch` (`publish=false`): read-only, cache-free full rehearsal
    building all three distributions, running `verify_package.py`, `cargo package` +
    `cargo-semver-checks`, `pnpm pack` + `publint`, full 3-way conformance & interop,
    and `verify-network-fs.yml` (including multi-host QEMU VMs).
  - Tag release (`publish=true` on a verified annotated tag on `main`): promotes those
    exact verified bytes after protected `release` environment approval to PyPI (OIDC),
    crates.io (OIDC), npm (OIDC provenance), and GitHub Releases, with independent
    per-channel retry/recovery.
- [ ] Add Tier 5 outer-tier tests: Windows native NTFS junction (`mklink /J`) and `\\?\`
  >260-char CI tests, AppleDouble `._*` foreign-sibling matrix, and optional Linux
  `dm-flakey` / FUSE simulated power-cut durability probe in `docs/network-fs-qa.md`.
- [ ] Update `docs/architecture.md`, `docs/development.md`, `docs/publishing.md`, and
  `docs/xflock-notes.md` to document the completed multi-language commands and release
  checklist.

## Testing Strategy

Every test tier enforces five non-negotiable rules from `tbd guidelines
general-testing-rules` and `ci-and-gates-rules`:

1. **Every required gate has a proven negative probe:**
   - Broken-lock worker (`broken-hold`) fails every concurrency and cross-language
     interop oracle with `overlaps > 0`.
   - Polluted-fixture meta-tests prove every parity deviation matcher rejects unrelated
     drift; zero-orphan meta-tests reject unused deviation classes.
   - Config-contract and violation probes prove Rust `[lints]` (`cargo metadata` +
     deliberate violation under exact CI flags), TypeScript ESLint (`curly` and
     `no-floating-promises` across all JS/TS extensions), and Python `basedpyright` /
     `ruff` are live.
2. **Never let an empty selection or silent skip look green:**
   - Linux CI sets `XFLOCK_REQUIRE_NAMESPACE_TESTS=1` and enables unprivileged user
     namespaces across all three languages.
   - `devtools/check_spec_coverage.py` asserts every `XF-*` requirement and every
     `catalog.json` fault ID executed across every active language (unless named in
     `DECLINED`).
   - `conformance/run_conformance.py` fails on empty scenario lists, missing drivers, or
     identical surface provenance sentinels.
3. **Deterministic inner loop, bounded outer loops:**
   - All property tests and state-machine fuzzers use pinned seeds in CI and print the
     reproducer seed on failure.
   - No `sleep()`-based synchronization between test actors (use pipes, ready lines,
     barriers, or injected clocks); every concurrent test and workflow job carries an
     explicit, measurement-backed timeout.
   - Ambient environment variables (`GIT_DIR`, `HOME`, `PYTHONPATH`, `UV_EXCLUDE_NEWER`,
     `NODE_OPTIONS`, `CARGO_TARGET_DIR`) are scrubbed at test and hook boundaries.
4. **Packaged artifacts are the test subject for parity:**
   - Tier 2 parity and interop always exercise the built Python wheel, packaged Rust
     `.crate` binary, and packed npm `.tgz` tarball outside the source tree.
5. **Fast inner loop vs. explicit outer tiers:**
   - `make check` runs lockfile checks, verify-only lint/format/typecheck, unit tests,
     Tier 1 JSON vectors, Tier 2 local scenarios + interop, and Tier 3 fault catalogs in
     one local command matching `ci.yml`.
   - Heavyweight kernel NFS/SMB/disk-format tests and multi-host QEMU VMs stay isolated
     in `verify-network-fs.yml` (triggered on lock/driver PR changes, weekly, on demand,
     and as a mandatory pre-release gate).

## Rollout Plan

1. **Python `v0.1.0` (can ship after PR #5/#6 + `xf-gk07`):** Configure PyPI Trusted
   Publisher and the `pypi` GitHub Environment, run `publish.yml` rehearsal via
   `workflow_dispatch` on `main` (exercising the multi-host VM suite on GitHub runners),
   and tag `v0.1.0` for Python independently if desired—or wait for Phase 1 conformance
   proof first.
2. **Rust (`xflock` on crates.io) at Phase 2 completion:** Register crates.io Trusted
   Publisher, verify `cargo package` + `cargo-semver-checks` + Python↔Rust live NFS/SMB
   mixed-language pass, and release synchronized version (e.g., `v0.2.0` across PyPI and
   crates.io).
3. **TypeScript (`xflock` on npm) at Phase 3 completion:** Confirm npm package name
   availability (`xflock` vs. scoped package—see [Open Question 2](#open-questions)),
   configure npm OIDC provenance publishing, verify 3-way parity and mixed-language VM
   pass, and release synchronized version across PyPI, crates.io, and npm via
   `release.yml`.

## Open Questions

1. **TypeScript Windows and macOS low-level syscall strategy (critical before Phase 3):**
   Node.js’s `fs.renameSync` calls libuv’s `uv_fs_rename`, which on Windows passes
   `MOVEFILE_REPLACE_EXISTING` (violating `XF-PUB-03` and `XF-RET-01`, because it can
   overwrite a directory symlink/NTFS junction or an existing retire receipt). Pure
   Node.js also lacks `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)`, `GetProcessTimes`,
   `gethostuuid`, `proc_pidinfo`, and `libc::fsync` (macOS `fs.fsyncSync` calls
   `F_FULLFSYNC`). Which architecture should `typescript/` adopt?
   - **Option A (Thin `napi-rs` binding over Rust `xflock` on Windows/macOS, or all
     platforms):** Gives Node.js exact `MoveFileExW(..., 0)`, `libc::fsync`,
     `utimensat`, `gethostuuid`, `proc_pidinfo`, and `GetProcessTimes` with zero
     subprocess spawning and automatic parity with Rust—at the cost of prebuilt native
     addons per platform (optionally paired with a pure-TS POSIX fallback).
   - **Option B (Pure zero-dependency TypeScript on POSIX + explicit fail-closed
     degradation where Node lacks identity syscalls + narrow Win32-only helper or
     documented Windows boundary):** Zero native builds on Linux/macOS (where Node has
     `rename(2)`, `O_NOFOLLOW | O_NONBLOCK`, `fs.statfsSync`, `/proc/*`, and
     `kill(pid, 0)`), but requires solving Windows `MoveFileExW(..., 0)` safely before
     claiming Windows parity.
2. **Package names on crates.io and npm:** Verify whether the unscoped names `xflock` on
   crates.io and `xflock` on npm are available and unclaimed, or whether a scoped npm
   name (e.g., `@jlevy/xflock` or `xflock-ts`) is needed before Phase 2/3 scaffolding.
3. **Version authority file:** Should `VERSION` at repo root or `rust/Cargo.toml`
   (matching `../fdu` and `rust-release-rules`) be the single committed version file
   that `devtools/verify_release_plan.py` enforces against `typescript/package.json`,
   git tags (`uv-dynamic-versioning`), and `CHANGELOG.md`? (Using a root `VERSION` file
   keeps Python, Rust, and TypeScript symmetric; using `rust/Cargo.toml` avoids an extra
   file once Rust lands.)
4. **Python `v0.1.0` timing:** Cut Python `v0.1.0` immediately after PR #5/#6 and
   `xf-gk07`, or wait until Phase 1’s language-neutral conformance suite lands so
   `v0.1.0` ships with the full `XF-*` coverage matrix?

## References

- [docs/xflock-reference.md](../../../xflock-reference.md) — Current design
  rationale, `xflock/v1.0` normative wire contract, CPython reference notes, and Rust
  syscall appendix (being split into `xflock-reference.md`, `xflock-spec.md`, and
  `xflock-notes.md` in PR #5)
- [docs/architecture.md](../../../architecture.md) — Multi-language repository
  layout and epic `xf-gwxu` roadmap
- [docs/network-fs-qa.md](../../../network-fs-qa.md) — Loopback NFS/SMB,
  disk-format, and QEMU multi-host VM QA runbook
- [SUPPLY-CHAIN-SECURITY.md](../../../../SUPPLY-CHAIN-SECURITY.md) — Repository-wide
  14-day dependency cool-off and lockfile policy
- `tbd` engineering guidelines: `general-testing-rules`, `golden-testing-guidelines`,
  `filesystem-rules`, `rust-project-setup`, `rust-lint-format-rules`,
  `rust-testing-rules`, `rust-filesystem-rules`, `rust-release-rules`,
  `typescript-lint-format-rules`, `typescript-rules`, `ci-and-gates-rules`,
  `release-engineering-rules`, `supply-chain-hardening`, `general-eng-agent-principles`
- Tracked `tbd` beads under epic `xf-gwxu`: `xf-2h2e` (Phase 1 conformance suite),
  `xf-t1q8` (Phase 2 Rust port), `xf-qtim` (Phase 3 TypeScript port), `xf-obj2`
  (cross-language interop suite), `xf-5z8h` (Phase 4 unified release workflow and Tier 5
  hardening), `xf-gk07` (PyPI environment setup)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
