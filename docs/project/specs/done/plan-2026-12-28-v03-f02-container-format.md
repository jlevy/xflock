---
title: v0.3.0 f02 Container Format, Safe Cleanup, and Cross-OS SMB Verification
description: Implementation plan for the v0.3.0 breaking cutover to the self-contained f02 (.xflock-f02) directory lock layout across Python, Rust, TypeScript, CLI, conformance, and Windows/macOS SMB QA.
author: Joshua Levy (github.com/jlevy) with LLM assistance
date: 2026-12-28
status: done
---
# Feature: v0.3.0 `f02` Container Format, Safe Cleanup, and Cross-OS SMB Verification

**Date:** 2026-12-28 (last updated 2026-12-30)

**Author:** Joshua Levy (with LLM assistance)

**Status:** Done (Phases 1–3 implemented, independently reviewed, CI-verified across Linux,
macOS, Windows, NFS, SMB, and separate-VM multi-host runs, merged via Stack #42 PRs #37,
#39, #40, #41, and #43, and released in `v0.3.0` via PR #44 / commit `05b7240` on
2026-12-30; macOS `smbfs` was live-tested and explicitly marked unsupported)

## Overview

Releases `v0.1` and `v0.2` ship wire format `f01`, which uses two sibling directories in
`<parent>`: `<parent>/<name>/` (present while held) and `<parent>/.<name>.locktmp/`
(permanent staging and receipt sidecar).
First-principles analysis and empirical testing across Linux, macOS, Windows, NFSv3/v4,
SMB 3.0, and local disk formats (documented in [`docs/xflock-design.md`](../../../xflock-design.md))
established that a single flat container directory (`f02`, marked by an immutable 0-byte
`<lock>/.xflock-f02` file) makes publish and `stage`→`clean` renames same-directory
(2.1× faster under Windows NTFS contention), keeps `<parent>` quiet after first use
(~50× fewer NFS `<parent>` scan RPCs; 4.6×–28× faster on crowded FAT/exFAT), removes
`.locktmp` clutter and dotfile aliasing, enables administrator-precreated containers
under read-only `<parent>`, protects macOS and Windows SMB clients from Samba `g_lock.c`
directory-listing stalls, and closes the multi-user sticky-`/tmp` directory-hijack hole.

Because `xflock` is a brand-new pre-1.0 package, the owner approved a clean breaking
cutover to **`f02`** for `v0.3.0` with **no legacy `f01` record-reading support**: `f02`
writes and reads `"xflock": "f02"` records only, rejects `"f01"` records as an
unsupported legacy format, fails fast with a clear typed error when pointed at a legacy
`f01` `<lock>/owner-<token>.json` directory (off Linux SMB), and skips `listdir(<lock>/)`
unconditionally on Linux SMB during initialization (`XF-INS-05` Option 3B).

This plan covers two standalone, CI-green stacked PR layers above PR #37
(`docs/xflock-design-first-principles`):

- **Phase 1 (`feat/v03-f02-container-format`):** Full `f02` wire-format cutover across
  `docs/xflock-spec.md`, Python, Rust, TypeScript, CLI (`xflock clean`), conformance
  vectors/goldens/scenarios/faults/CLI/interop, `devtools/` network harnesses, Issue #36
  ergonomics (`on_foreign_entries` / `onForeignEntries`, Python `cancel_event` and
  `LockCancelledError`, Python `format_release_command` / `release_command()`), cached
  Python `statfs`, `xf-72ji` (per-handle `retire_attempt_id`), `xf-tsl3` (TypeScript
  prune clock anchor), `xf-t0vl` (Linux NFSv4 `EREMOTEIO` retry), `xf-25yl`, `xf-1u52`
  (TS HFS+ timestamp precision test), `xf-ov3i` (Linux SMB SIGKILL kill-interval tuning),
  and companion docs.
- **Phase 2 (`ci/macos-windows-smb-qa`):** Loopback SMB QA harnesses on Windows
  (`New-SmbShare` + UNC loopback) and macOS (`smbd`/Samba + `mount_smbfs`) wired into
  `.github/workflows/verify-network-fs.yml` (`xf-xdi3`), replacing `"Win/macOS SMB
  unverified"` with live evidence on `f02`.

## Goals

- **Ship one clean, self-contained `f02` container layout across all three languages:**
  `<lock>/.xflock-f02`, `<lock>/held/owner-<token>.json`, `<lock>/stage-<token>/`,
  `<lock>/retire-<attempt_id>.json`, `<lock>/clean-<id>/`, and transient
  `<lock>/.init-<token>`.
- **Preserve zero `listdir` on the acquire hot path everywhere and zero `listdir(<lock>/)`
  ever on Linux SMB:** Every acquire checks `lstat(<lock>)`, `XF-NAM-05` on `<lock>`
  (Linux), POSIX `stat(<parent>)` sticky world-writable ownership, and
  `lstat(<lock>/.xflock-f02)`. On Linux SMB, one-time initialization creates
  `.xflock-f02` directly (`O_CREAT | O_EXCL | O_NOFOLLOW`) without listing `<lock>/`
  (Option 3B).
- **Refuse accidental non-empty directories (`app_data/`), non-empty containers on `clean`,
  and legacy `f01` locks with a typed error (off Linux SMB):** Introduce
  `InvalidLockContainerError` (Rust `LockError::InvalidContainer`, TypeScript
  `InvalidLockContainerError`) carrying structured `reason` (`"legacy_f01_lock"`,
  `"not_a_lock"`, or `"not_empty"`) and optional `record_token`, with zero bytes written
  into non-empty foreign directories.
- **Drop legacy `f01` reader complexity cleanly:** Start one-way forward wire
  compatibility fresh at `f02` → `f03` → …, with `.xflock-f02` versioning the container
  layout so future record-only `f03+` upgrades remain rolling-compatible.
- **Provide safe offline container cleanup:** Ship `clean_xflock` / `cleanXflock` /
  `cleanXflockSync` and `xflock clean <LOCK_PATH>`, verifying `.xflock-f02` is the sole
  entry in `<lock>/` before unlinking and calling non-recursive `rmdir(<lock>)`.
- **Bundle Issue #36 ergonomics and small high-ROI reliability fixes:** Ship
  `on_foreign_entries` (Python) and `onForeignEntries` (TypeScript), Python cooperative
  cancellation (`cancel_event: threading.Event | None` + `LockCancelledError`), Python
  shell-safe `format_release_command` / `XfLock.release_command()` /
  `LockInfo.release_command()`, cached Python Linux `libc`/`statfs`, per-handle
  `retire_attempt_id` (`xf-72ji`), TypeScript filesystem-clock prune anchoring (`xf-tsl3`),
  Linux NFSv4 `EREMOTEIO` retry (`xf-t0vl`), SMB `SIGKILL` interval tuning (`xf-ov3i`),
  and deflaking (`xf-25yl`, `xf-1u52`).
- **Verify `f02` live on Windows and macOS SMB:** Add Windows and macOS loopback SMB QA
  jobs alongside Linux NFSv3/v4.1/v4.2, Linux SMB 3.0, and local disk formats.

## Non-Goals

- **No legacy `f01` coexistence or dual-version record parsing:** `f01` (`v0.1`–`v0.2`)
  and `f02` (`v0.3+`) do not share locks; `conformance/compat/v0.1.0/` is replaced by
  explicit `f01` refusal tests.
- **No Linux SMB automatic dead-owner reclaim (`xf-vhii`):** Still requires discovering
  an unknown token filename inside `held/`, blocked by `cifs.ko` and Samba sharing modes.
- **No marker-`mtime` cross-process prune throttling:** `.xflock-f02` stays strictly
  immutable (avoiding pure-Node client-clock `utimes` poisoning and shared-group `EPERM`).
- **No `VERSION` bump to `0.3.0` in this feature stack:** Root `VERSION` stays at `0.2.0`
  until the dedicated release PR runs `devtools/set_version.py 0.3.0` and updates
  `CHANGELOG.md`, matching the `v0.2.0` release pattern (PR #29).
- **Deferred to `v0.3.1+`:** Adaptive poll backoff, Python `asyncio` and Rust
  cancellation, `xflock inspect --token` (`xf-rswv`), `virtiofs` multi-guest QA, Rust/TS
  CLI ports (`xf-vmvo`), and optional TypeScript Windows native addon (`xf-qfl4`).
  Declined from Issue #36: `sanitize_lock_name` (lossy name normalization risks silent
  collisions; use explicit hashing) and `parent_mode` (conflicts with POSIX umask
  semantics).

## Background

See [`docs/xflock-design.md`](../../../xflock-design.md) for the six physical filesystem
constraints (`PC1`–`PC6`), all seven protocol design forks, empirical CI benchmark
numbers, and the complete adversarial review of `f02`.
Exploratory PRs #30, #33, and #34 tested an earlier container prototype using per-acquire
`listdir(<lock>/)` with a Linux-SMB-only `.xflock` marker and unchanged `"f01"` records;
hands-on testing uncovered six bugs (H1 symlink-swap before sticky ownership check, H2
accidental `app_data/` pollution and `app_data/held/` deletion, H3 uncached Python
`ctypes.CDLL(None)` `statfs` slowdown, M1–M6 parity and macOS/Windows SMB `listdir`
gaps). This plan supersedes PRs #30, #33, and #34 cleanly.

## Design

### Approach

```text
<parent>/<name>/
├── .xflock-f02                       # Immutable 0-byte layout marker (0o664 umask-masked)
├── held/
│   └── owner-<token>.json            # Present iff held ("xflock": "f02")
├── stage-<token>/
│   └── owner-<token>.json            # Staged record (same-dir publish rename to held/)
├── retire-<attempt_id>.json          # Temporary single-winner release receipt
├── clean-<id>/                       # Detach-first expired stage cleanup (same-dir rename)
└── .init-<token>                     # Transient 0-byte sentinel during non-Linux-SMB init only
```

#### Normative `XF-*` Specification Updates (`docs/xflock-spec.md`)

| Spec ID | Change in `f02` |
| --- | --- |
| `XF-LAY-01` | Active lock lives at `<lock>/held/owner-<token>.json`; empty `<lock>/held/` is unlocked or in-transition. |
| `XF-LAY-02` | `<lock>/` is the persistent container directory holding `.xflock-f02`, `held/`, `stage-<token>/`, `retire-<attempt_id>.json`, `clean-<id>/`, and transient `.init-<token>`. No sibling `.locktmp` directory exists. |
| `XF-LAY-03` | Foreign entries inside an initialized `<lock>/` (including NFS `.nfs*`, `.DS_Store`) are ignored by acquire, release, inspect, and prune; foreign entries inside `<lock>/held/` still block acquisition and trigger `ForeignEntriesLeftoverError` on release (`XF-INS-02`, `XF-RET-04`). |
| `XF-LAY-04` | Permissions unchanged (`0o775` dirs, `0o664` files including `.xflock-f02` and `.init-<token>`, umask-masked). |
| `XF-LAY-05` | **Container marker and initialization:** Every acquire verifies `lstat(<lock>)` (real non-symlink dir, bounded Linux SMB `ENOTDIR` recheck), Linux `XF-NAM-05` on `<lock>`, POSIX `XF-PUB-08` sticky ownership, and `lstat(<lock>/.xflock-f02)` (0-byte regular non-symlink; non-regular or non-empty fails fast with `not_a_lock`). When `<lock>` is absent or `.xflock-f02` is `ENOENT`: (a) if absent, check `XF-NAM-05` on `<parent>`/ancestor, `make_parents`, `mkdir(<lock>)`, then check `lstat(<lock>)`, `XF-NAM-05` on `<lock>`, and `XF-PUB-08`; (b) **Linux SMB (Option 3B):** skip `listdir(<lock>/)`, check for legacy `f01` sibling `.<name>.locktmp` (and `<name>.locktmp` for dotfile names) via `lstat` only (skipping any `.locktmp` dir carrying a valid 0-byte `.xflock-f02` marker), then create `.xflock-f02` directly via `O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW` (0 bytes), reconciling `EEXIST` with `lstat` 0-byte regular non-symlink; (c) **All other filesystems:** run the race-free 5-step `.init-<token>` sequence (list `<lock>/` → refuse `owner-<token>.json` as `legacy_f01_lock` and any non-empty non-`.init-<TOKEN>` entry as `not_a_lock` with zero writes → create 0-byte `.init-<token>` with `O_EXCL \| O_NOFOLLOW` → re-list checking `.xflock-f02` first for racing `f02` peers, re-checking on vanishing `.init-<TOKEN>` `ENOENT`/`ESTALE`, suppressing `ENOENT` on own `.init-<token>` unlink → rename `.init-<token>` to `.xflock-f02` with bounded Windows retry and `EEXIST`/`ENOENT` reconciliation). |
| `XF-LAY-06` | **Fail-fast invalid container refusal:** Off Linux SMB, `<lock>/owner-<token>.json` without `.xflock-f02` fails fast as `legacy_f01_lock` (carrying `record_token` from the filename); any other unexpected entry without `.xflock-f02` (or non-regular/non-empty `.xflock-f02`) fails fast as `not_a_lock`. |
| `XF-PUB-08` | **POSIX sticky world-writable `<parent>` ownership check:** On POSIX, when `stat(<parent>)` (following symlinks on `<parent>`, resolving macOS `/tmp` → `/private/tmp`) has `S_ISVTX \| S_IWOTH`, every acquire verifies `lstat(<lock>).st_uid in {geteuid(), stat(<parent>).st_uid}` *before* creating any entry inside `<lock>/`, failing immediately with `PermissionError` (`PermissionDenied` / `EACCES`) on mismatch. |
| `XF-NAM-02` | Drop the `.locktmp` reserved suffix restriction (strictly more permissive; all other ASCII/length/trailing-dot/Windows-device rules stay unchanged). |
| `XF-NAM-05` | Check `FUSE_SUPER_MAGIC` on `<parent>` (or deepest existing ancestor when `make_parents=True`) before creating `<lock>`, and on verified non-symlink `<lock>` itself on every acquire (catching FUSE mounts mounted directly at `<lock>`). |
| `XF-TOK-01` | Recognized protocol entries inside `<lock>/`: `^\.xflock-f02$`, `^\.init-(<TOKEN>)$`, `^held$`, `^stage-(<TOKEN>)$`, `^retire-(<TOKEN>)\.json$`, `^clean-(<TOKEN>)$`. Inside `<lock>/held/` and `stage-<token>/`: `^owner-(<TOKEN>)\.json$`. |
| `XF-JSN-01` | Clean `f02` baseline: writers emit `"xflock": "f02"`. Readers parse `f02` (and future `f02`–`f(n)` within the `f02+` lineage); records with `"xflock": "f01"` are rejected as unreadable (`"unsupported lock format: f01"`), and `"f03+"` as `"unsupported lock format: f03"`. `.xflock-f02` names the container layout introduced in `f02` and stays unchanged for future record-only `f03+` rolling upgrades. |
| `XF-INS-01` / `XF-INS-05` | Strictly read-only `inspect_xflock`: absent `<lock>` → `unlocked`; symlink/reparse/non-dir `<lock>` → raises `NotADirectoryError` (`XF-INS-01`); non-regular or non-empty `.xflock-f02` → `invalid` (`not_a_lock`); valid 0-byte regular `.xflock-f02` inspects `<lock>/held/` only (`ENOENT` → `unlocked`, empty → `empty`, held → `locked`/`invalid`, or `unlisted` on Linux SMB). When `.xflock-f02` is absent: Linux SMB returns `unlisted` without `listdir(<lock>/)`; other filesystems list `<lock>/` once (`owner-<token>.json` → `invalid` with `invalid_reason="legacy_f01_lock"` and `record_token`; empty or only valid 0-byte regular `.init-<TOKEN>` → `unlocked`; anything else → `invalid` with `invalid_reason="not_a_lock"`). |
| `XF-RET-01` | Release targets `<lock>/held/owner-<token>.json` → `<lock>/retire-<attempt_id>.json` without requiring `.xflock-f02`. Bound lock handles persist one `retire_attempt_id` per handle so retrying `release()` after a lost-reply + unreadable-receipt outage reconciles its own receipt (`xf-72ji`). |
| `XF-PRN-04` | Holder-only pruning (`XF-PRN-05`) skips Linux SMB completely (`not may_look_into(<lock>)`, keeping `XF-INS-05` unconditional) and on all other filesystems scans `<lock>/` and prunes expired (>1 h) `stage-*`, `retire-*`, `clean-*`, and 0-byte `.init-<TOKEN>` files (anchored to filesystem time across all 3 languages, closing `xf-tsl3`). Never touches `.xflock-f02`, `held/`, or foreign entries. |

#### Read-Only `<parent>` Target Alignment

In `f02`, after `<lock>/` exists, all acquire-loop `PermissionError` writability checks
(`access(W_OK | X_OK)`), `ENOENT` existence checks, and NFS stale-cache refreshes
(`_drop_stale_dir_cache`) target `<lock>` and `<lock>/held`, never `<parent>`, and
Step 2.1 skips `mkdir(<lock>)` whenever Step 1.1 already saw `<lock>`.

#### Offline Operator Cleanup (`clean_xflock` / `xflock clean`)

`clean_xflock(lock_path)` removes an idle `f02` container only when no contenders use it:
1. Anchor and validate `lock_path` (`XF-NAM-02`, `XF-NAM-04`).
2. `lstat(<lock>)`: `ENOENT` → return `False` (already absent); symlink/reparse/non-dir
   → raise `NotADirectoryError` / `InvalidLockContainerError`.
3. `lstat(<lock>/.xflock-f02)`: `ENOENT` or non-regular/symlink → raise
   `InvalidLockContainerError(reason="not_a_lock")`.
4. List `<lock>/` (even on Linux SMB, since `clean` is strictly an offline operator
   action — documented clearly): if `<lock>/` contains *any* entry other than
   `.xflock-f02` (`held/`, `stage-*`, `retire-*`, `clean-*`, `.init-*`, or any foreign
   file such as `.DS_Store`), refuse without modifying disk and raise
   `InvalidLockContainerError(reason="not_empty", ...)` naming the remaining entries.
5. Unlink `<lock>/.xflock-f02` (suppressing `ENOENT` only if `<lock>` vanished) and call
   non-recursive `rmdir(<lock>)`. Return `True` on success.

### Components

- **Specification and docs:** `docs/xflock-spec.md`, `docs/xflock-reference.md`,
  `docs/xflock-design.md`, `docs/xflock-cli.md`, `docs/xflock-notes.md`,
  `docs/network-fs-qa.md`, `conformance/fs-policy-matrix.md`, `README.md`,
  `{python,rust,typescript}/README.md`.
- **Python (`python/src/xflock/`):** `_protocol.py`, `_fs.py` (cached Linux `statfs` +
  POSIX `stat(<parent>)` / `geteuid()`), `locking.py`, `_cli.py` (`xflock clean` +
  `InvalidLockContainerError` exit handling), `__init__.py` (export
  `InvalidLockContainerError`, `clean_xflock`, `LockContainerInvalidReason`).
- **Rust (`rust/src/`):** `protocol.rs`, `fs.rs` (`stat_parent` / `geteuid` / `statfs`),
  `locking.rs`, `lib.rs` (export `LockError::InvalidContainer`, `ContainerInvalidReason`,
  `clean_xflock`), `examples/xflock-conformance-driver.rs`, `tests/`.
- **TypeScript (`typescript/src/`):** `protocol.ts`, `fs.ts` (`stat` on parent + `geteuid`
  + server-clock prune anchor `xf-tsl3`), `locking.ts`, `index.ts` (export
  `InvalidLockContainerError`, `cleanXflock`, `cleanXflockSync`), `tests/`.
- **Conformance (`conformance/`):** `devtools/generate_vectors.py`, `conformance/vectors/`,
  `conformance/vector-goldens.json`, `conformance/scenarios/core_scenarios.json`,
  `conformance/faults/catalog.json`, `conformance/test-mapping/`, `conformance/diff_fuzz.py`,
  `conformance/interop.py`, `conformance/cli/run_cli_conformance.py`,
  `conformance/tests/test_f01_refusal.py` (replacing `conformance/compat/v0.1.0/` and
  `conformance/tests/test_compat_v010.py`).
- **Network-FS QA (`devtools/` and `.github/workflows/`):** `devtools/verify_network_fs.py`,
  `devtools/netfs/{smb_client_bugs.py,stale_cache_fuzz.py,multihost_lab.py}`, plus the
  Windows loopback SMB 3.1.1 harness (`devtools/netfs/smb_windows.ps1`) wired into
  `.github/workflows/verify-network-fs.yml` (macOS `smbfs` is documented as unsupported
  after empirical verification).

### API Changes

- **Python (`xflock`):**
  - New exceptions: `InvalidLockContainerError(XfLockError)` with `lock_path: Path`,
    `reason: Literal["legacy_f01_lock", "not_a_lock", "not_empty"]`, `record_token: str | None`,
    `entries: tuple[str, ...]`; and `LockCancelledError(XfLockError)`.
  - New functions and helpers: `clean_xflock(lock_path) -> bool`,
    `format_release_command(lock_path, token) -> str`, `XfLock.release_command()`,
    `LockInfo.release_command()`.
  - New options: `on_foreign_entries: Literal["raise", "warn"] = "raise"` on
    `XfLock.release()` and `xflock()`; `cancel_event: threading.Event | None = None` on
    `acquire_xflock()` and `xflock()`.
  - Extended `LockInvalidReason`: add `"legacy_f01_lock"`.
  - `is_valid_lock_name("foo.locktmp")` now returns `True`.
- **Rust (`xflock`):**
  - New `LockError` variant: `LockError::InvalidContainer { lock_path: PathBuf, reason: ContainerInvalidReason, record_token: Option<String>, entries: Vec<String>, message: String }`.
  - New enum: `ContainerInvalidReason { LegacyF01Lock, NotALock, NotEmpty }`.
  - New function: `clean_xflock(lock_path: impl AsRef<Path>) -> Result<bool, LockError>`.
  - Extended `LockInvalidReason`: add `LegacyF01Lock`.
- **TypeScript (`xflock`):**
  - New error class: `InvalidLockContainerError extends XfLockError` with `lockPath`,
    `reason: "legacy_f01_lock" | "not_a_lock" | "not_empty"`, `recordToken: string | null`,
    `entries: readonly string[]`.
  - New functions: `cleanXflock(lockPath)` and `cleanXflockSync(lockPath)`.
  - New options: `onForeignEntries?: (err: ForeignEntriesLeftoverError) => void` on
    `XfLock.release()`, `XfLock.releaseSync()`, `withXflock()`, and `withXflockSync()`.
  - Extended `LockInvalidReason`: add `"legacy_f01_lock"`.
- **CLI (`xflock`):**
  - New subcommand: `xflock clean [--json] [--] <LOCK_PATH>` (`exit 0` cleaned, `exit 1`
    absent, `exit 74` invalid/non-empty container with clear stderr message naming
    remaining entries or `legacy_f01_lock`).
  - `xflock run`: exits `74` on `InvalidLockContainerError` (structured, no prose
    substring matching), printing a clear migration hint for `legacy_f01_lock`.
  - `xflock inspect --json`: `xflock-cli/v1` schema reports `"invalid_reason": "legacy_f01_lock"`
    with `"record_token"` when pointing at an `f01` lock (off Linux SMB).

## Implementation Plan

### Phase 1: `f02` Container Format, CLI, Hardening, and Conformance (`feat/v03-f02-container-format`, PR #40)

- [x] Update `docs/xflock-spec.md` with normative `f02` `XF-*` clauses (`XF-LAY-01..06`,
  `XF-PUB-08`, `XF-NAM-02`, `XF-NAM-05`, `XF-TOK-01`, `XF-JSN-01`, `XF-INS-01/05`,
  `XF-RET-01`, `XF-PRN-04`).
- [x] Implement `f02` in Python (`_protocol.py`, `_fs.py` with cached Linux `statfs` and
  `stat(<parent>)`, `locking.py` with `InvalidLockContainerError`, `clean_xflock`, and
  per-handle `retire_attempt_id` for `xf-72ji`, `_cli.py` with `xflock clean`,
  `__init__.py`, and full unit/fault/CLI tests).
- [x] Regenerate Layer 0 conformance vectors (`devtools/generate_vectors.py`), update
  hand-worked `conformance/vector-goldens.json`, replace `conformance/compat/v0.1.0/`
  with `conformance/tests/test_f01_refusal.py`, and update `conformance/scenarios/`,
  `conformance/faults/catalog.json`, `conformance/test-mapping/`, `conformance/diff_fuzz.py`,
  `conformance/interop.py`, and `conformance/cli/run_cli_conformance.py`.
- [x] Port `f02`, `InvalidLockContainerError`, `clean_xflock`, and `xf-72ji` cleanly to
  Rust (`protocol.rs`, `fs.rs`, `locking.rs`, `lib.rs`, conformance driver, tests).
- [x] Port `f02`, `InvalidLockContainerError`, `cleanXflock`/`cleanXflockSync`, `xf-72ji`,
  and `xf-tsl3` (server-clock prune anchor) cleanly to TypeScript (`protocol.ts`, `fs.ts`,
  `locking.ts`, `index.ts`, conformance driver, tests).
- [x] Update `devtools/` network-FS harnesses (`verify_network_fs.py`, `smb_client_bugs.py`,
  `stale_cache_fuzz.py`, `multihost_lab.py`) and all companion docs (`xflock-reference.md`,
  `xflock-design.md`, `xflock-cli.md`, `xflock-notes.md`, `conformance/fs-policy-matrix.md`,
  `README.md`, `{python,rust,typescript}/README.md`) to reflect shipped `f02`.
- [x] Run independent strong-tier code review, `make check`, and `make conformance`.

### Phase 2: Windows SMB 3.1.1 Loopback QA and macOS `smbfs` Non-Support (`ci/macos-windows-smb-qa`, PR #41)

- [x] Add Windows loopback SMB 3.1.1 harness (`devtools/netfs/smb_windows.ps1` using
  `New-SmbShare` + `\\127.0.0.1\<share>` and `\\localhost\<share>` UNC paths running
  `verify_network_fs.py` overlap oracle, `f02` invariants, and a `TerminateProcess`
  crash-recovery probe across Python, Rust, and TypeScript on `windows-latest` /
  Windows Server 2025).
- [x] Empirically evaluate macOS `smbfs` and explicitly mark macOS `smbfs` unsupported in
  `docs/xflock-reference.md`, `docs/xflock-notes.md`, `docs/network-fs-qa.md`, and
  `README.md` (no macOS `smbfs` CI job).
- [x] Wire the Windows loopback SMB 3.1.1 job into `.github/workflows/verify-network-fs.yml`
  and verify all 5 jobs including the QEMU separate-VM multi-host NFS/9p lab.

### Phase 3: Post-v0.2 Issue #38 API Ergonomics (`feat/v03-ergonomics-issue-38`, PR #43)

- [x] Add server-checked `XfLock.assert_owned()` / `assertOwned()` and public
  `is_acquiring_process()`, atomic `0o700`/`0o600` POSIX `private` modes (and
  `xflock run --private`), context-managed Python `XfLock` (`with lease:`),
  `LockTimeoutError.holder_owner` + one-shot `on_contention` callbacks, Python
  `LockNameError(XfLockError, ValueError)`, indefinite waits (`timeout=None` /
  `no_timeout()` / `timeoutMs: null`), NFS `poll_interval` guidance, and the offline
  legacy `fcntl.flock` cutover recipe.

## Testing Strategy

- **Tier 1 (Layer 0 vectors, goldens, 3-way diff-fuzz):** Verify `f02`-only record parsing,
  `"f01"` and `"f03"` rejection, `.xflock-f02`/`.init-*`/`held` name classification, and
  `.locktmp` lock-name acceptance across Python, Rust, and TypeScript (`make diff-fuzz`,
  `make generate-vectors-check`).
- **Tier 2 (Packaged cross-language scenarios, fault catalog, CLI conformance):** Run
  `make conformance` (3-way scenario parity, 6 pairwise interop suites, 3-way overlap
  oracle, broken-lock negative probes, and CLI conformance including `xflock clean` and
  `legacy_f01_lock` refusal) plus `test_f01_refusal.py`.
- **Adversarial `f02` unit and fault tests:** Explicitly test every case caught in design
  review:
  - Symlink at `<lock>` pointing to an initialized `f02` container (`XF-PUB-03`).
  - Pre-created attacker `/tmp/victim.lock/.xflock-f02` in sticky `/tmp` (including via
    symlinked `/tmp` → `/private/tmp` on macOS).
  - Pre-existing `<lock>/.xflock-f02` on Linux `FUSE_SUPER_MAGIC` (`XF-NAM-05`).
  - Non-empty `app_data/` with pre-existing `app_data/held/` (0 bytes written, `held/`
    untouched).
  - Concurrent `f02` peer initialization races (vanishing `.init-<TOKEN>`, racing peer
    finishing Step 2.5 and creating `stage-*`/`held/` before Step 2.4, pruned own
    `.init-<token>`).
  - Linux SMB Option 3B fast-init (0 `listdir(<lock>/)` calls on acquire and inspect).
  - Pre-created `<lock>/` inside a read-only `<parent>`.
  - `xflock clean` refusing `held/`, `stage-*`, and benign `.DS_Store` without deleting
    `.xflock-f02`; `release_xflock` succeeding even if `.xflock-f02` was removed externally.
  - Per-handle `retire_attempt_id` retry after lost-reply + unreadable receipt (`xf-72ji`).
- **Live kernel QA (CI):** `verify-network-fs.yml` across Linux NFSv3/v4.1/v4.2, Linux
  SMB 3.0 (with and without `noserverino`, plus `smb_client_bugs.py`), local disk formats
  (btrfs, xfs, vfat, exfat, tmpfs, overlayfs), Windows Server 2025 loopback SMB 3.1.1,
  and the QEMU separate-VM multi-host NFS/9p lab.

## Rollout Plan

### Non-Rolling `f01` → `f02` Cutover Procedure

`f01` (`v0.1`–`v0.2`) and `f02` (`v0.3+`) cannot share a lock path concurrently, and
`f02` carries no legacy `f01` record-reading support. Both directions fail closed: off
Linux SMB, `f02` fails fast with `InvalidLockContainerError(reason="legacy_f01_lock")`,
while `f01` blocks until its full timeout and fails with `"invalid"`. Mixing them live
still carries narrow cutover hazards:

- On Linux SMB, `f02` skips `listdir(<lock>/)` (`XF-INS-05`), and instead guards against
  unmigrated `f01` deployments by `lstat`ing the sibling `f01` `.locktmp` sidecar before
  creating `.xflock-f02` (ignoring any sidecar that is itself an initialized `f02` lock);
  removing obsolete `f01` `.locktmp` sidecars is therefore required on Linux SMB before
  starting `v0.3`.
- On other filesystems, if an `f01` peer wins an empty `<lock>/` between `f02` init
  steps 2 and 3, `f02` writes `.init-<token>` inside `f01`’s live `<lock>/`, causing
  `f01` release to report `ForeignEntriesLeftoverError` (or stranding `f01` if `f02` is
  killed before step 4).

Upgrading a shared lock path from `v0.1`/`v0.2` (`f01`) to `v0.3` (`f02`) therefore
requires a clean stop-the-world cutover:

1. Stop all `f01` callers sharing `<lock>`.
2. Confirm `<lock>` is released (or retire any stuck `f01` lock with `v0.2` `xflock release`).
3. Remove the obsolete empty `.<name>.locktmp/` (or `<name>.locktmp/` / `..<name>.locktmp/`)
   sibling directory left by `f01` (required on Linux SMB; recommended elsewhere).
4. Start `v0.3` (`f02`) callers, which initialize `<lock>/.xflock-f02` automatically.

### Release Choreography

1. Submit the formal GitHub stack (`#37` → `#39` → `#40` → `#41` → `#43`) via
   `gh stack submit`, publishing and verifying Metabrowser guided reviews on each layer
   and on the stack.
2. Once the new stack is created and CI passes, close the superseded exploratory stack
   (PRs #30, #33, and #34) and supersede epic `xf-mjt5` with links to the new stack.
3. After owner review and stack merge to `main`, cut `v0.3.0` via a separate version-bump
   PR (`devtools/set_version.py 0.3.0` + `CHANGELOG.md`) following
   [`docs/publishing.md`](../../../publishing.md).

## Open Questions

None — all four design decisions (`"xflock": "f02"` clean baseline with no `f01` reader
support, `InvalidLockContainerError`, Linux SMB Option 3B fast-init, and `v0.3.0` scope
including `xflock clean`, cached Python `statfs`, `xf-72ji`, `xf-tsl3`, and Windows/macOS
SMB QA) were confirmed by the owner on 2026-12-28.

## References

- [`docs/xflock-design.md`](../../../xflock-design.md): First-principles derivation and
  `f02` trade-off analysis (PR #37)
- [`docs/xflock-spec.md`](../../../xflock-spec.md): Normative wire specification
- [`docs/xflock-reference.md`](../../../xflock-reference.md): Lock selection, filesystem
  boundaries, and operator recovery
- Superseded exploratory container stack: PRs #30, #33, and #34 (epic `xf-mjt5`)
- Tracked backlog items included in this plan: `xf-72ji`, `xf-tsl3`, `xf-t0vl`,
  `xf-25yl`, `xf-1u52`, `xf-ov3i`, `xf-xdi3`, GitHub Issue #36 ergonomics (`xf-ig40`),
  and GitHub Issue #38 ergonomics (`xf-3w5h`)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
