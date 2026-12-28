---
title: Post-v0.1.0 Ergonomics, Sidecar Cleanup, Read-Only Inspection, and Standalone CLI
description: Architectural plan for v0.2.0 library ergonomics (inspect_xflock, is_valid_lock_name, XfLockError, single-dot sidecar naming for dotfile locks), Python standalone CLI and conformance suite, and v0.3.0 Rust and TypeScript CLI ports.
author: Joshua Levy (github.com/jlevy) with LLM assistance
date: 2026-12-27
status: done
---
# Feature: Post-v0.1.0 Ergonomics, Sidecar Cleanup, Read-Only Inspection, and Standalone CLI

**Date:** 2026-12-27 (last updated 2026-12-28)

**Author:** Joshua Levy (with LLM assistance)

**Status:** Done (Phases 1 and 2 implemented, independently reviewed, and CI-verified across
stacked PRs #25, #26, and #28; optional Rust and TypeScript CLI ports remain unscheduled in
backlog bead `xf-vmvo`)

## Overview

Early adoption of `xflock` `v0.1.0` across context-manager blocks and split-lifecycle
daemons validated the core locking semantics and public API, while surfacing practical
ergonomics gaps documented in [Issue #24](https://github.com/jlevy/xflock/issues/24).
Downstream callers and operator runbooks currently have to read `<lock>/owner-*.json` by
hand, re-implement `XF-NAM-02` filename checks, catch unrelated exception base classes for
protocol errors, work around double-dot sidecar directories (`..settings.lock.locktmp/`)
for dotfile lock names, and wrap Python one-liners to inspect or release stuck locks.
At the same time, shell scripts and AI coding agents lack a standalone `xflock` CLI for
debugging locks or running critical-section shell commands without kernel `flock(1)`.

Because `xflock` is a brand-new pre-1.0 library (`0.1.x` to `0.2.0`), the owner explicitly
directed on 2026-12-28 that `0.2.0` should prioritize **clean, focused designs over
backward compatibility** and **avoid overengineering**, while keeping the on-disk `f01`
owner record format completely unchanged.

Following independent design and correctness reviews (PR #25 Reviews A–D), this plan keeps
`v0.2.0` tightly scoped to:

- **Phase 1 (Python, Rust, and TypeScript libraries and docs):** Single-dot dotfile
  sidecars (`<name>.locktmp/` without prepending a second `.`), strictly read-only
  `inspect_xflock`, public `is_valid_lock_name`, clean single-inheritance `XfLockError`,
  frozen `v0.1.0` compat baseline (`xf-5dn3`), and unified error/recovery docs.
- **Phase 2 (Python reference CLI and CI-gated CLI conformance suite):** Zero-dependency
  `xflock run`, `xflock inspect`, and `xflock release` (`uvx xflock`, `xflock`,
  `python -P -m xflock`), black-box `conformance/cli/` wired into `make conformance` and
  CI, and CLI-first Operator Recovery docs.
- **Phase 3 (`v0.3.0`, tracked separately in `xf-vmvo`):** Porting the settled CLI
  contract symmetrically to Rust and TypeScript once real-world usage validates the CLI.

## Goals

- **Encapsulate strictly read-only lock inspection:** Export `inspect_xflock` /
  `inspectXflock` / `inspectXflockSync` across Python, Rust, and TypeScript so operators,
  tools, and the CLI never read `<lock>/owner-*.json` directly and always inherit
  `O_NOFOLLOW` safety (`XF-PUB-03`), foreign-entry and damaged-record recovery metadata
  (`XF-INS-02`), Rule 6 liveness without false `dead` races, and the Linux SMB
  directory-listing ban (`XF-INS-05`).
- **Fix double-dot sidecar naming for dotfile locks:** Avoid prepending a second `.` when
  `<name>` already starts with `.` (`.foo.lock` → `.foo.lock.locktmp/`, `.xflock` →
  `.xflock.locktmp/`), document the recommendation not to place confusingly similar lock
  names (such as `foo` and `.foo`) in the same directory, and keep every previously valid
  `XF-NAM-02` lock name accepted for exact-token recovery.
- **Ship a lean, protocol-safe standalone `xflock` CLI:** Provide `xflock run`,
  `xflock inspect`, and `xflock release` with zero extra runtime dependencies, structured
  JSON output, transparent stdio and inherited file descriptors for shell pipelines,
  correct signal and exit-status handling, and a CI-gated conformance suite.
- **Eliminate `XF-NAM-02` validation drift:** Export `is_valid_lock_name` /
  `isValidLockName` across all three languages directly from Layer 0.
- **Unify protocol exception handling:** Replace ad-hoc exception bases in Python and
  TypeScript with clean single-inheritance subclasses of `XfLockError`, matching Rust’s
  unified `LockError` enum.
- **Close documentation gaps:** Document single-dot dotfile sidecars, `XF-NAM-02` naming
  constraints, `0.1` to `0.2` Python exception catch migration, unified error handling,
  and CLI-first Operator Recovery (while retaining manual SMB and foreign-entry fallback
  steps where `inspect` cannot supply a token).
- **Preserve core architectural invariants:** Keep zero runtime dependencies (`libc` and
  `windows-sys` only in Rust), universal `py3-none-any` wheels, the 4-artifact
  `release.yml` model, and an unchanged `f01` owner record format.

## Non-Goals

- **Delegated-PID `xflock acquire --pid <PID>` in `v0.2.0` (deferred to `xf-b053`):**
  Both independent reviews confirmed that adding delegated-PID acquisition would require a
  new cross-language library publication API, spec changes for owner-versus-writer rules,
  Rust `Drop` disarming, stdout `EPIPE`/closed-fd rollback, and shell-specific recipes
  (`$BASHPID`, `dash` traps, Git Bash `winpid`), whereas multi-step bash scripts can
  already re-exec cleanly under `xflock run` in one line. Deferred unless genuine demand
  justifies that surface area.
- **Implicit or PID-less `xflock acquire` and `xflock hold` coprocesses:** PID-less
  acquire-and-exit is broken by construction under PID-bound owner records; coprocesses
  break POSIX portability (`bash 3.2`, `ash`, PowerShell) and invite inherited-fd leaks.
- **Recording the child as owner via an `sh -c 'read && exec'` trampoline:** Requires
  deferred delegated-PID library support, does not work portably on Windows, and breaks
  exit `76` (`LockLostError`) detection.
- **Time-based expiry, token-less force release, or `.locktmp` deletion in CLI:** Flags
  such as `--stale-after`, `--ttl`, `--force`, or `xflock clean` violate `XF-LIV-05`,
  ABA-safe recovery (`XF-RET-03`), and persistent sidecar invariants (`XF-LAY-02`,
  `XF-PRN-05`).
- **Ambient `XFLOCK_LOCK_PATH`/`XFLOCK_TOKEN` env vars or multi-path batch `inspect`:**
  Declined for `v0.2.0` to avoid stale ambient state and mixed-batch exit-code ambiguity;
  single-path `inspect --json` composes cleanly in shell loops.
- **`xflock inspect --token <TOKEN>` for Linux SMB (deferred to `xf-rswv`):** Useful
  optional enhancement deferred past `v0.2.0` to keep the first CLI minimal.
- **`display_path` or `dir_fd` (`*at` syscalls) in the core path API (Issue #24 Item 4):**
  Excluded because `dir_fd` has no Node `node:fs` or Win32 equivalent and `display_path`
  creates split-brain error invariants and masks caller-managed fd-lifetime hazards on
  `/proc/self/fd/<fd>/...`.
- **Opinionated `safe_lock_name` sanitizer in core `v0.2.0` (Issue #24 Item 2b):**
  Deferred in favor of `is_valid_lock_name` plus a documented bounded-key
  collision-resistant hash-suffix recipe.
- **Public scoped process-liveness and `machine_id` library API (Issue #24 Item 6):**
  Out of scope for `xflock` core; keep the public surface focused on locking, inspection,
  and recovery.
- **Rust binary wrapped in a Python wheel (`maturin`) or prebuilt GitHub Release binaries
  in `v0.2.0`:** Python stays pure stdlib (`py3-none-any`), keeping `release.yml`’s
  4-artifact pipeline intact.

## Background

### Issue #24 Disposition Matrix

Every item surfaced in [Issue #24](https://github.com/jlevy/xflock/issues/24) plus the
standalone scripting CLI maps to one explicit engineering decision:

| Item | Surface | Decision | First-Principles Rationale |
| --- | --- | --- | --- |
| **1a. `inspect_xflock(lock_path)`** | Python, Rust, TypeScript | **Ship (Phase 1)** | Closes the encapsulation hole forcing manual `<lock>/owner-*.json` reads; inherits `O_NOFOLLOW`, `XF-INS-02`, structured `invalid_reason`, `record_token` for damaged records, false-`dead` recheck, and `XF-INS-05` Linux SMB hang protection without mutating disk. |
| **1b. Standalone `xflock` CLI (`run`, `inspect`, `release`)** | Python (Phase 2, `v0.2.0`); Rust and TypeScript (Phase 3, `v0.3.0`, `xf-vmvo`) | **Ship Python first (Option A)** | Replaces multi-line `python -c` and `ls` operator runbooks with `uvx xflock` / `xflock` and gives shell scripts and AI agents a cross-platform `flock(1)` alternative while letting the CLI contract settle before porting to Rust and TypeScript. |
| **2a. `is_valid_lock_name(name)`** | Python, Rust, TypeScript | **Ship (Phase 1)** | Pure Layer 0 helper already implemented and fuzzed in all three languages; eliminates regex drift on `XF-NAM-02`. |
| **2b. `safe_lock_name(key)`** | Library | **Defer** | Naive sanitization causes lossy lock collisions; a shared hash-suffix format freezes wire filenames forever and encourages unbounded dynamic lock names that leak persistent sidecars. Document a bounded-key collision-resistant `slug` and `sha256` recipe instead. |
| **3. Shared `XfLockError` base class** | Python, TypeScript (Rust already unified) | **Ship (Phase 1)** | Clean single-inheritance hierarchy (`XfLockError` base for `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError`, and `LockWrongProcessError`) with zero C-level `OSError` MRO traps and 1:1 parity with Rust `LockError`. |
| **4. `display_path` and `dir_fd`** | Library | **Out of Scope** | `/proc/self/fd/<fd>/<lock>` without `dup()` has caller-managed fd-close/reuse ABA hazards; `*at(dir_fd)` has no Node `node:fs` or Win32 equivalent; rewriting `exc.lock_path` breaks `release_xflock(exc.lock_path, token=...)`. |
| **5. Double-dot sidecar naming (`..name.locktmp/`)** | Spec, all 3 implementations, docs | **Fix cleanly (Phase 1)** | Do not prepend a second `.` when `<name>` already starts with `.` (`.foo.lock` → `.foo.lock.locktmp/`, `.xflock` → `.xflock.locktmp/`), document not mixing confusingly similar names like `foo` and `.foo` in one directory, and keep `f01` wire compatibility. |
| **6. Scoped process liveness and `machine_id` export** | Library | **Out of Scope** | Internally decoupled (Layer 0 and Layer 2), so extraction into a separate package remains straightforward later without widening `xflock`’s public surface. |

### Backward Compatibility Requirements

Per `tbd guidelines backward-compatibility-rules` and the owner’s explicit decision
(2026-12-28) for pre-1.0 minor release `0.2.0`:

- **Internal code:** **DO NOT MAINTAIN.** Refactor internal inspection, liveness, and
  sidecar helpers cleanly across Python, Rust, and TypeScript without legacy shims.
- **Library APIs (`0.1.x` to `0.2.0`):** **DO NOT MAINTAIN for Python/TypeScript
  exception bases; ADDITIVE for Rust and all accepted `XF-NAM-02` lock names.** Pre-1.0
  minor bump `0.2.0` adopts clean single inheritance on `XfLockError` (no
  multiple-inheritance `RuntimeError`/`OSError` shims). All previously accepted
  `XF-NAM-02` lock names (including `..`-prefixed names) remain valid so `v0.2.0` can
  always inspect and release locks created by `v0.1.x`. Document the Python catch
  migration explicitly in `CHANGELOG.md`:
  - `except RuntimeError:` catching timeouts/loss → `except LockTimeoutError:` / `except LockLostError:` / `except XfLockError:`
  - `except OSError:` catching leftover foreign entries → `except ForeignEntriesLeftoverError:` / `except (XfLockError, OSError):`
  - `except RuntimeError:` catching forked-child release → `except LockWrongProcessError:` / `except XfLockError:`
- **Server APIs:** **N/A.** `xflock` has no server API.
- **Plugin and extension APIs:** **N/A.** `xflock` has no plugin API.
- **File formats (`owner-<token>.json` `f01`):** **SUPPORT BOTH (unchanged `f01`).**
  Nothing in this plan changes `owner-<token>.json`; `f01` stays identical.
- **Persisted client state:** **UNCHANGED for non-dotfile sidecars; UPDATED for dotfile
  sidecars (`<name>.locktmp/` instead of `..<name>.locktmp/`).** Even while `0.1.x` and
  `0.2.0` peers share a dotfile lock during an upgrade, atomic `rename` onto `<lock>`
  inside the same `<parent>` keeps mutual exclusion intact (independently verified in
  PR #25 Review D over 25,911 mixed holds with zero overlaps). Old `..<name>.locktmp/`
  directories left by `0.1.x` peers may remain until quiescent manual removal; document
  this alongside `XF-LAY-02` and the cross-format layout guarantee
  (`docs/xflock-spec.md:177–187`).
- **Database schemas:** **N/A.**

## Design

### Approach

The design preserves `xflock`’s four-layer acyclic DAG (`protocol` → `fs` → `liveness` →
`locking`) and adds Layer 4 (`cli`) strictly above `locking`, keeping Layers 0–3 free of
CLI concerns:

```text
Layer 0: protocol   (is_valid_lock_name, sidecar naming, LockOwner, LockInfo, XfLockError)
Layer 1: fs         (O_NOFOLLOW/reparse read, XF-INS-05 _may_look_into, read-only recheck)
Layer 2: liveness   (Rule 6 holder liveness; single-probe 4-state verdict)
Layer 3: locking    (acquire, release, with, strictly read-only inspect_xflock)
Layer 4: cli        (run, inspect, release; zero-dependency stdlib arg parsing and JSON)
```

### 1. Fixing Double-Dot Sidecar Naming (`XF-LAY-02`)

In `v0.1`, `<parent>/.<name>.locktmp/` turns dotfile locks such as `.app.lock` into
`..app.lock.locktmp/` (`docs/xflock-spec.md:100`). Names starting with `..` look like
bugs, confuse naive path-traversal checks and file watchers, and clutter hidden state
directories such as `.state/`.

#### Simple Single-Dot Sidecar Rule

Keep `XF-NAM-02` **completely unchanged** (including `..`-prefixed names so existing locks
remain recoverable). Rather than inventing an extra escaping prefix, simply avoid adding
a second leading `.` when `<name>` already begins with `.`:

- If `<name>` does **not** start with `.`: sidecar is `<parent>/.<name>.locktmp/`.
- If `<name>` **does** start with `.`: sidecar is `<parent>/<name>.locktmp/`.

Examples:

```text
.state/settings.lock   -> .state/.settings.lock.locktmp/
.state/.settings.lock  -> .state/.settings.lock.locktmp/
.xflock                -> .xflock.locktmp/
_job.lock              -> ._job.lock.locktmp/   (non-dotfile unchanged)
..job.lock             -> ..job.lock.locktmp/   (already starts with '..')
```

Invariants and documented guidance:

1. **Simple, intuitive layout without double dots for normal dotfiles:** `.xflock` uses
   `.xflock.locktmp/` and `.settings.lock` uses `.settings.lock.locktmp/`.
2. **Safe even if `<name>` and `.<name>` share a sidecar:** If both `settings.lock` and
   `.settings.lock` coexist in the exact same directory, they share
   `.settings.lock.locktmp/`. Mutual exclusion, staging, retirement, and pruning remain
   safe because every `stage-<token>/`, `retire-<attempt_id>.json`, and `clean-<id>/`
   carries a unique 96-bit random token and atomic publication targets each lock’s own
   directory.
3. **Explicit naming recommendation:** Spec (`XF-LAY-02`, `XF-NAM-02`) and all READMEs
   recommend against creating confusingly similar lock names in the same directory—in
   particular, do not use both `foo` and `.foo` at once (which share `.foo.locktmp/`,
   affecting manual sidecar cleanup and cross-user ownership) or names differing only in
   ASCII case (which alias on case-insensitive volumes).
4. **Never collides with any valid lock name:** Every sidecar ends in `.locktmp`, which
   `XF-NAM-02` forbids case-insensitively.
5. **Tighter bounds and `.gitignore` compatibility:** Maximum length is 137 bytes for
   non-dotfiles (`1 + 128 + 8`) and 136 bytes for dotfiles (`128 + 8`), and `.gitignore`
   pattern `.*.locktmp/` continues to match every sidecar.
6. **Spec updates:** Update both `XF-LAY-02` and the cross-format layout guarantee
   (`docs/xflock-spec.md:177–187`) to describe both forms, state the similar-name
   recommendation, and document quiescent manual removal of old `..<name>.locktmp/`
   directories after upgrades.

### 2. Read-Only Lock Inspection (`inspect_xflock`)

#### Strict Non-Mutating Invariant

Internal `_inspect_lock_path` across Python (`locking.py:857`, `_try_rmdir_empty_lock` at
`:950`), Rust (`locking.rs:990`, `try_rmdir_empty_lock` at `:1095`), and TypeScript
(`locking.ts:1192`, `tryRmdirEmptyLock` at `:1294`), plus `_lstat_dir_or_recheck_smb`
(`_fs.py:804–833`, `fs.rs:785–816`, `locking.ts:468–498`), performs **three** writes that
are safe for acquirers but **must never occur** in read-only inspection:

1. Calling `_try_rmdir_empty_lock(lock_path)` on the final `ENOENT`/`ESTALE` retry.
2. Calling `touch_owner_file_best_effort` (`utime`) on Linux SMB for known tokens.
3. Calling `_revalidate_parent_dir(parent)` inside `_lstat_dir_or_recheck_smb`, which
   executes `os.utime(parent)` / `fs.utime_now(parent, true)` / `ops.fs.utimes(parent, ...)`
   on Linux (`_fs.py:778–785`, `fs.rs:754–762`, `fs.ts:861–876`).

Public `inspect_xflock` MUST enforce a strict `read_only=True` path:

- Never `mkdir` `<parent>`, `<lock>/`, or the sidecar directory.
- Never `rmdir`, `unlink`, `rename`, or `utime` any path (in `read_only=True` mode, skip
  `utime` in `_revalidate_parent_dir` and use plain `listdir(parent)` / `lstat` recheck
  only).
- Never reclaim a dead holder.
- Obey **`XF-INS-05` unconditionally:** When `_may_look_into(lock_path)` is `False`
  (Linux SMB mounts or when `statfs` fails on both `<parent>` and `<lock>/`), NEVER call
  `listdir` or open files inside `<lock>/` (doing so during concurrent publish or release
  can hang the Linux 7.0 `cifs.ko` client in uninterruptible sleep). Return
  `status = "unlisted"`, `holder_state = None`, and an explicit `detail` explaining
  `XF-INS-05`. Do **not** add an unsafe `--force-list` bypass flag.
- Skip **`XF-NAM-05`** (Linux FUSE acquisition refusal), matching `release_xflock`, so
  operators can inspect lock paths even on unsupported FUSE mounts.
- Validate the path with `XF-NAM-04` and `XF-NAM-02` first (raising `ValueError` /
  `LockError::InvalidInput` / `RangeError` on invalid syntax).
- Treat missing `<parent>` as `status = "unlocked"` (matching `release_xflock`), setting
  `detail = "parent directory does not exist"` so mistyped paths stand out clearly.
- Propagate symlink, reparse-point, or non-directory targets at `<lock>` as
  `NotADirectoryError` / `LockError::NotADirectory` / `ENOTDIR` (matching `XF-INS-01`),
  and propagate operational I/O errors (`EACCES`, `EIO`, `EMFILE`) as OS errors. Update
  `XF-INS-04` in `docs/xflock-spec.md` to clarify that classifying transient inspection
  I/O errors as `unknown` applies to contending acquirers, whereas read-only
  `inspect_xflock` surfaces the OS error directly.
- **Explicit platform caveats (documented in API docs, CLI help, and conformance matrix):**
  - On **Windows in pure Node.js (TypeScript)**, `fs.Stats` lacks Win32 reparse-point
    attributes (`fs.ts:312–320`), regular-file reads fall back to check-then-open
    (`fs.ts:568–578`), and Windows PID liveness is unsupported (`holderState = "unknown"`).
    Users requiring Win32 `FILE_FLAG_OPEN_REPARSE_POINT` handles and Windows liveness
    should use Python or Rust.
  - On **remote NFS mounts**, a strictly read-only snapshot without timestamp refresh can
    reflect a stale client cache view (verified via `devtools/netfs/stale_cache_fuzz.py`).

#### Disappearing-Entry, NFS `ESTALE`, and False-`dead` Recheck

- Reuse `INSPECT_TRANSITION_RETRIES = 4` across all three languages (`locking.py:126`,
  `locking.rs:46`, `locking.ts:98`).
- Do **not** pass `raise_on_error=True` blindly to `_lstat_lock_dir`, because
  `_lstat_lock_dir` raises on `ESTALE` before classifying it as absent
  (`locking.py:831–834`, `locking.rs:953–955`). Retry `ESTALE` up to 4 times; if absent on
  re-`lstat`, return `status = "unlocked"`; if still churning after 4 attempts, return
  `status = "contended"`. Never call `_try_rmdir_empty_lock`.
- **False-`dead` race prevention (PR #25 D9):** When Rule 6 liveness evaluates a sole
  valid owner as `"dead"`, perform one non-mutating `lstat(<lock>/owner-<token>.json)`
  recheck. If the file is already gone (`ENOENT` or `ESTALE`), the holder released
  normally between read and probe—retry the inspection loop within the 4-attempt bound so
  normal short-lived holders never register false `dead` alerts.

#### Invalid Directory Partitioning, `invalid_reason`, `record_token`, and `foreign_entries`

When `<lock>/` is not empty and does not hold a single valid `f01` owner record, classify
`status = "invalid"` with a structured **`invalid_reason`** enum so scripts and agents
never parse English `detail` text:

| `invalid_reason` | Meaning | `owner` / `token` | `record_token` | `holder_state` | `foreign_entries` |
| --- | --- | --- | --- | --- | --- |
| `"foreign_entries"` | Sole valid `f01` `owner-<token>.json` alongside non-owner entries (`XF-INS-02`). | populated | `owner.token` | `"running"` \| `"dead"` \| `"unknown"` | sorted non-owner names |
| `"unsupported_format"` | Sole regular `owner-<token>.json` with newer format tag (`f02+`; upgrade, do not delete). | `None` | filename `<token>` | `None` | sorted non-owner names (if any) |
| `"unreadable_record"` | Sole `owner-<token>.json` that is 0-byte, truncated, corrupt, oversized, or non-regular/symlink/FIFO. | `None` | filename `<token>` **only if regular file**; `None` if symlink/FIFO/dir | `None` | sorted non-owner names (if any) |
| `"multiple_owners"` | Two or more `owner-*.json` entries in `<lock>/`. | `None` | `None` | `None` | sorted non-owner names (if any) |
| `"not_a_lock"` | One or more non-owner entries with zero `owner-*.json` entries. | `None` | `None` | `None` | sorted non-owner names |

Explicit subcase rules:

- **Damaged regular-file recovery (`record_token`):** Because `release_xflock` authorizes
  strictly by filename token (`XF-RET-01`), exposing `record_token` for a sole regular
  0-byte or truncated `owner-<token>.json` lets operators recover power-cut leftovers with
  `release_xflock(path, token=info.record_token)` instead of `rm -r`, while keeping
  `info.token` and `info.owner` `None` (so callers never mistake an unverified record for
  a parsed holder) and keeping `invalid_reason == "unsupported_format"` clearly distinct
  for `f02+` (where the runbook instructs upgrading rather than releasing).
- **Disappearing or I/O-erroring owner file alongside foreign entries:** Retry on
  `ENOENT`/`ESTALE` (`XF-INS-03`, within the 4-attempt bound); propagate `EACCES`/`EIO`/`EMFILE`
  consistently with single-entry reads.
- **`foreign_entries` encoding, sort order, and cap:**
  - Preserve native OS paths for filesystem lookup in Python and Rust. Convert undecodable
    Linux filenames to display strings using UTF-8 replacement (`U+FFFD`)—never emitting
    lone surrogates such as `\udcff` in Python JSON.
  - Sort `foreign_entries` in **Unicode scalar-value order** across all three languages
    (in TypeScript, use a code-point comparator rather than UTF-16 `.sort()`, which
    reverses `U+E000` and `U+10000`). Include both `U+E000`/`U+10000` and non-UTF-8 byte
    fixtures in tests.
  - Cap `LockInfo.foreign_entries` at **64 entries** (recording the total entry count in
    `detail` when truncated so `xflock inspect node_modules` never explodes memory or
    JSON output); text output shows up to 10 names plus `(+N more)`, matching
    `ForeignEntriesLeftoverError`.

#### Clean `LockStatus`, `LockOwnerLiveness`, `LockInvalidReason`, `LockOwner`, and `LockInfo` Model

| `status` | `holder_state` (`LockOwnerLiveness \| None`) | `invalid_reason` | `owner` / `token` | `record_token` | Meaning |
| --- | --- | --- | --- | --- | --- |
| `"unlocked"` | `None` | `None` | `None` | `None` | `<lock>` (or `<parent>`) does not exist (`ENOENT`). |
| `"empty"` | `None` | `None` | `None` | `None` | `<lock>/` exists with `0` entries (unlocked or mid-transition). |
| `"locked"` | `"running"` \| `"dead"` \| `"unknown"` | `None` | populated | `owner.token` | Sole valid `owner-<token>.json` evaluated under Rule 6 liveness. |
| `"unlisted"` | `None` | `None` | `None` | `None` | Directory exists on Linux SMB or unidentifiable Linux mount (`XF-INS-05`). |
| `"contended"` | `None` | `None` | `None` | `None` | Lock rotated concurrently across all 4 bounded inspection retries. |
| `"invalid"` | `"running"` \| `"dead"` \| `"unknown"` (only for `foreign_entries` with sole valid owner) or `None` | `LockInvalidReason` | populated only for `foreign_entries` with sole valid owner | filename token for sole regular `owner-*.json`; else `None` | Invalid directory contents per table above. |

Additional model invariants:

- **`LockOwner.host` is nullable** (`str | None`, `Option<String>`, `string | null`),
  matching `docs/xflock-spec.md:154`.
- **Store the parsed format tag** (`"f01"`) on internal Rust and TypeScript `OwnerRecord`
  structs rather than hardcoding `"f01"`.
- **`LockInfo.token` invariant:** Always equals `info.owner.token if info.owner else None`.
- **Single-probe Layer 2 liveness:** Refactor Layer 2’s internal liveness probe to return
  a 4-state verdict (`verified` | `unverified` | `dead` | `unknown`), mapping `verified`
  to `"running"`, `dead` to `"dead"`, and both `unverified` and `unknown` to `"unknown"`
  (preserving `locking.py:979` while eliminating the double `pid_identity` probe).

### 3. Lock-Name Validation (`is_valid_lock_name`)

Export the Layer 0 `XF-NAM-02` predicate verbatim across all three languages:

- **Python:** `is_valid_lock_name(name: str) -> bool`
- **Rust:** `pub fn is_valid_lock_name(name: &str) -> bool`
- **TypeScript:** `export function isValidLockName(name: string): boolean` (with an explicit
  `if (typeof name !== "string") return false;` runtime guard for untyped JavaScript
  callers).

Validates a single filename component (not a path; `/` and `\` return `False`/`false`).

### 4. Clean `XfLockError` Exception Hierarchy (Python and TypeScript)

- **Python (`python/src/xflock/_protocol.py` and `locking.py`):**
  - `class XfLockError(Exception):` with `__init__(self, message: str, *, lock_path: Path)`
    and `self.lock_path: Path = lock_path`.
  - `class LockTimeoutError(XfLockError):` (`lock_path`, `holder_token`, `holder_state`).
  - `class LockLostError(XfLockError):` (`lock_path`, `token`).
  - `class ForeignEntriesLeftoverError(XfLockError):` (`lock_path`, `token: str`,
    `entries: tuple[str, ...]`), threading `token` into `_finalize_lock_dir_after_retire`.
  - `class LockWrongProcessError(XfLockError):` (`lock_path`, `token`, `owner_pid`,
    `current_pid`), replacing bare `RuntimeError` on forked-child release and matching
    Rust’s `LockError::WrongProcess`.
  - Preserve full pickle round-trip support (`__reduce__`) on every `XfLockError` subclass.
  - **Fix PR #25 B5 (critical internal audit):** Update rollback (`locking.py:1613–1615`),
    context-manager exit (`locking.py:2000–2004`), and dead-owner reclaim
    (`locking.py:1393–1407`) so they never read `.strerror` on `ForeignEntriesLeftoverError`,
    catch `ForeignEntriesLeftoverError` explicitly alongside `OSError`, and preserve any
    primary body exception with a note. Add dedicated tests covering foreign entries during
    failing body exit, acquisition rollback, and concurrent dead-owner reclaim.
  - Keep raw operational filesystem errors (`FileNotFoundError`, `NotADirectoryError`,
    `PermissionError`, `OSError`) and invalid-input errors (`ValueError`) as standard Python
    exceptions; teardown hooks catching both protocol and I/O errors write
    `except (XfLockError, OSError):`.
- **TypeScript (`typescript/src/protocol.ts` and `locking.ts`):**
  - `export class XfLockError extends Error` with `readonly lockPath: string` and an
    `exactOptionalPropertyTypes`-safe constructor passing `{ cause }` only when defined.
  - `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError` (`readonly token: string`,
    `readonly entries: readonly string[]`, threading `token` into
    `finalizeLockDirAfterRetireGen`), and `LockWrongProcessError` all extend `XfLockError`
    without redeclaring `lockPath` (satisfying `noImplicitOverride: true`).
- **Rust (`rust/src/protocol.rs`):**
  - Already unified under `#[non_exhaustive] pub enum LockError` and `WithLockError<E>`.
    No cancellation hook added in `v0.2.0` (deferred to Phase 3 / `v0.3.0`, where it will
    be kept separate from `LockOptions` `PartialEq` to avoid `E0369`).

### 5. Standalone `xflock` CLI Design (Python in `v0.2.0`; Rust and TypeScript in `v0.3.0`)

#### Subcommands and Grammar

Three focused subcommands—no `acquire`-and-exit, no `hold`, no `--ttl`/`--force`/`clean`:

```text
xflock [--version | -V] [--help | -h] <command> ...

xflock run [OPTIONS] <LOCK_PATH> -- <COMMAND> [ARGS...]
  -w, --timeout <SECONDS>         Max contention wait (default: 30; unlike flock(1), finite)
  -n, --nonblock                  Try once (--timeout 0); mutually exclusive with --timeout
      --poll-interval <SECONDS>   Mean poll sleep in seconds (default: 0.05)
      --no-reclaim-dead           Disable automatic dead-owner reclaim
  -p, --make-parents              Create missing parent directories before staging
      --no-fsync                  Skip pre-commit fsync
  -E, --conflict-exit-code <N>    Exit code on LockTimeoutError (0..255; default: 75)
  -q, --quiet                     Suppress xflock diagnostics on stderr (child unaffected)

xflock inspect [--json] [--] <LOCK_PATH>
  Read-only inspection of <LOCK_PATH> via inspect_xflock().

xflock release [--json] --token <TOKEN> [--] <LOCK_PATH>
  ABA-safe operator retirement via release_xflock(lock_path, token=token).
  --token is mandatory and validated against XF-TOK-01.
```

For multi-step bash scripts that need local variables and shell functions under one lock,
document the tested self-re-exec pattern (PR #25 C14) instead of adding `acquire --pid`:

```bash
[ -n "${APP_LOCKED:-}" ] || exec env APP_LOCKED=1 xflock run /path/to/app.lock -- bash "$0" "$@"
```

Grammar and parser parity rules (enforced in `conformance/cli/`):

- **`--version` / `-V`:** Prints `xflock <VERSION> (<impl>)` (for example
  `xflock 0.2.0 (python)`) to `stdout` and exits `0`.
- **Strict decimal numbers:** Validate `--timeout` and `--poll-interval` against
  `^[0-9]+(\.[0-9]+)?$` before converting (rejecting `""`, `" 5 "`, `0x10`, `1_0`, `NaN`,
  `inf`, negatives) and set `allow_abbrev=False` in Python `argparse` so future Rust and
  TypeScript ports match identically.
- **Option ordering:** Options are accepted before or after `<LOCK_PATH>` on `inspect`
  and `release` (with `--` terminating option parsing so parent paths starting with `-`,
  such as `-dir/app.lock`, work per `XF-NAM-02`). For `run`, split `argv` at the first
  `--` (mandatory before `<COMMAND>`); options before `--` may appear before or after
  `<LOCK_PATH>`, while paths starting with `-` use `./-dir/app.lock`.
- **`-q` / `--quiet`:** Suppresses all `xflock:` stderr diagnostics while never affecting
  `<COMMAND>`’s stdout or stderr.
- **`-E 0` support:** `-E` exists strictly on `run` and accepts `0` (cron skip-if-busy),
  guarding against falsy-zero checks. Document that forwarded child exit codes (`73`–`76`)
  cannot be distinguished from wrapper codes without inspecting stderr.
- **No shell invocation and Windows batch files:** Always spawn `<COMMAND>` directly with
  `shell=False` and `close_fds=False` (preserving `<(...)` process substitutions and
  `make -j` jobserver fds). On Windows, if launching a `.cmd`/`.bat` file fails with
  `FileNotFoundError` or `WinError 193` (`ERROR_BAD_EXE_FORMAT`), emit a clear diagnostic
  suggesting `cmd /c ...` and exit `126` or `127`.
- **Module invocation hygiene:** Lead documentation with installed `xflock` and
  `uvx xflock`; where module form is shown, write `python -P -m xflock` so files in the
  current working directory (such as a local `json.py`) cannot shadow stdlib modules.

#### Exit-Code Contract

Uses `sysexits.h`-aligned wrapper codes so wrapper errors never collide with ordinary
command exit codes (`0`, `1`, `2`):

| Code | Meaning | Subcommands |
| --- | --- | --- |
| `0` | Success: child exited `0` and clean release (`run`); inspection completed (`inspect`); token retired (`release`). | all |
| `1` | Token not held (`released: false`); in `run`, `1` comes exclusively from `<COMMAND>`. | `release` |
| `64` (`EX_USAGE`) | CLI usage error, invalid option syntax, invalid lock path or name (`XF-NAM-02`/`04`), or invalid `--token` (`XF-TOK-01`). Matches `flock(1)` and `sysexits.h`. | all |
| `73` | `ForeignEntriesLeftoverError`: owner record was retired (lock released), but foreign entries remain in `<lock>/`. | `run` (when child exited `0`), `release` |
| `74` | Operational OS or filesystem error (`ParentNotFound`, `NotADirectory`, Linux FUSE `ENOTSUP`, `EACCES`, `ENOSPC`, `EIO`, missing child status, or release `OSError` when child exited `0`). | all |
| `75` | `LockTimeoutError` (contention, `-n`, or timeout; overridable via `-E`). | `run` |
| `76` | `LockLostError`: lock was already gone at release time (exclusivity may have been compromised). | `run` (when child exited `0`) |
| `126` | `<COMMAND>` found but not executable (`EACCES`, `EISDIR`, `ENOEXEC`; Windows `ERROR_BAD_EXE_FORMAT` / `ERROR_ACCESS_DENIED`). | `run` |
| `127` | `<COMMAND>` not found (`ENOENT`; Windows `ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`). | `run` |
| `128 + sig` | POSIX signal termination (implemented via Wait and Cooperative Exit: after release, restore `SIG_DFL` and self-signal `sig` so enclosing Bash loops stop on Ctrl-C). | `run` |
| `<C>` | Exact exit code of `<COMMAND>` when release succeeds (or when `C != 0` and release also fails; release diagnostic still goes to `stderr`). On Windows in Python, convert unsigned exit codes `>= 2**31` to signed 32-bit (`code - 2**32`) before `sys.exit()` so crash codes like `0xC0000005` pass through cleanly. | `run` |

`xflock inspect` exits `0` for `unlocked`, `empty`, `locked`, `unlisted`, `contended`, and
`invalid` (exiting non-zero only on usage `64` or operational/non-directory error `74`).

#### Text and Structured JSON Output Contract (`inspect` and `release`)

- **Text output (`inspect` and `release`):** Escape control characters on all disk-read
  paths, hostnames, and foreign filenames (using the library’s diagnostic escaping) so
  malicious filenames cannot inject terminal escape sequences. `inspect` text mode prints
  status, holder state, owner (`host`, `pid`, `token`, and human-readable lock age derived
  from the token’s UTC timestamp), `invalid_reason`, up to 10 `foreign_entries` plus
  `(+N more)`, and an actionable recovery hint when applicable (for example
  `xflock release <path> --token <token>` for dead holders or damaged regular records, or
  an upgrade notice for `f02+`).
- **JSON output (`--json`, schema `"xflock-cli/v1"`):**
  - Strictly structured data on `stdout` (diagnostics on `stderr`), omitting prose `hint`
    and redundant `token_utc`. Check and flush `stdout` before exiting.
  - Native paths are preserved through lookup in Python (and Rust); lossy UTF-8
    replacement (`U+FFFD`) applies only when rendering display/JSON strings, ensuring no
    lone surrogates ever appear in JSON.
  - **`xflock inspect --json <lock>`:**
    - Exit `0`:
      ```json
      {
        "schema": "xflock-cli/v1",
        "command": "inspect",
        "lock_path": "/abs/path/state/index.lock",
        "status": "locked",
        "holder_state": "running",
        "invalid_reason": null,
        "token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
        "record_token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
        "owner": {
          "xflock": "f01",
          "token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
          "host": "worker-01.example",
          "pid": 12345,
          "machine_id": "d37febb2c74b26b885fd490fa98c892c",
          "boot_id": "550e8400-e29b-41d4-a716-446655440000",
          "pidns": "pid:[4026531836]",
          "timens": "time:[4026531834]",
          "start": 987654
        },
        "foreign_entries": [],
        "detail": null,
        "error": null
      }
      ```
    - Exit `74` (`NotADirectoryError` or OS I/O error): emit valid JSON with
      `"status": null` (never `"error"`), `"holder_state": null`, `"invalid_reason": null`,
      `"token": null`, `"record_token": null`, `"owner": null`, `"foreign_entries": []`,
      `"detail": null`, and `"error": { "kind": "not_a_directory" | "io_error", "message": "..." }`.
  - **`xflock release --json --token <tok> <lock>`:**
    - Emits `"schema"`, `"command": "release"`, `"lock_path"`, `"token"`, `"released"`,
      `"foreign_entries"`, and `"error"`:
      - Exit `0`: `"released": true`, `"foreign_entries": []`, `"error": null`
      - Exit `1`: `"released": false`, `"foreign_entries": []`, `"error": null`
      - Exit `73`: `"released": true`, `"foreign_entries": [...]`, `"error": { "kind": "foreign_entries_leftover", "message": "..." }`
      - Exit `74`: `"released": null` (indeterminate per `XF-RET-01`—retirement rename may
        or may not have taken effect; retry only with the same original token),
        `"foreign_entries": []`, `"error": { "kind": "not_a_directory" | "io_error", "message": "..." }`
  - Exit `64` (usage/validation error): print standard usage/validation diagnostic on
    `stderr` without emitting partial JSON.

#### Signal, Process-Lifetime, and Failure-Precedence Semantics for `xflock run`

1. **Four-phase signal table (`SIGTERM`, `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`):**
   Install signal handlers **before** calling `acquire_xflock`, while **leaving any signal
   that was already `SIG_IGN` at startup ignored** (so `nohup xflock run ...` and
   background script jobs keep their inherited `SIG_IGN` behavior):

   | Phase | First signal | Later signals |
   | --- | --- | --- |
   | **Waiting for lock** | Stop acquire via one-shot handler, run full bounded rollback covering both the active token and `unsettled_tokens` (`XF-PUB-02`/`XF-PUB-05`), then exit by that signal (WCE). | Ignored until rollback finishes (prevents double-signal rollback abortion). |
   | **Acquired, before spawn** | Check cancellation flag before `Popen`; if set (or if spawn fails), release the lock cleanly and exit by that signal (or `126`/`127` on spawn failure). | Ignored until release finishes. |
   | **Command running** | Forward to `<COMMAND>` (except TTY `SIGINT`/`SIGQUIT` below), keep waiting for `<COMMAND>` to exit; never forward after wait completes. | Same. |
   | **Command ended, releasing** | Finish `lock.release()`, then report `<COMMAND>`’s result (or WCE if `<COMMAND>` died by signal). | Ignored until release finishes. |

2. **Interactive TTY and group-signal rules:**
   - Reset `SIGCHLD` to `SIG_DFL` before spawning `<COMMAND>` so an inherited ignored
     `SIGCHLD` never hides the child’s exit status.
   - Keep `<COMMAND>` in the same process group so interactive TTY reads and Ctrl-Z work.
   - For `SIGINT` and `SIGQUIT`, check portable TTY attachment (`sys.std*.isatty()` in
     Python): if any of stdin, stdout, or stderr is a TTY, catch the signal without
     re-sending it (the terminal driver already signaled the foreground group, letting
     `Ctrl-\` trigger Java thread dumps without killing the wrapper); if none is a TTY,
     forward it to `<COMMAND>`.
   - Always forward `SIGTERM`, `SIGHUP`, `SIGUSR1`, and `SIGUSR2` to `<COMMAND>` (unless
     inherited as `SIG_IGN`). Document that group-wide `SIGTERM`/`SIGHUP` (such as from
     `timeout(1)` or `systemd`) can therefore reach `<COMMAND>` twice.
   - If `<COMMAND>` catches a signal and exits `0`, `xflock run` exits `0`.
   - When `<COMMAND>` terminates by a POSIX signal `sig` (or acquire is interrupted by
     `sig`), after releasing the lock restore `SIG_DFL` for `sig` and self-signal
     `os.kill(os.getpid(), sig)` (Wait and Cooperative Exit) so enclosing Bash loops stop
     on Ctrl-C.
3. **Windows `CTRL_C_EVENT` without ignore inheritance:** Never use `signal.SIG_IGN` on
   Windows (which is inherited by `<COMMAND>` and breaks child Ctrl-C); install a custom
   no-op Python handler (`signal.signal(SIGINT, lambda *_: None)`) while waiting on
   `<COMMAND>` so the wrapper stays alive to call `lock.release()`. Document that Windows
   has no graceful `SIGTERM` and `v0.2` does not attach Win32 Job Objects.
4. **Workload lifetime and `SIGKILL` boundaries (documented prominently):**
   - **Direct child lifetime (contrasted with `flock(1)`):** Unlike `flock(1)` (where an
     inherited file descriptor keeps the lock held for detached background children),
     `xflock run` releases the lock as soon as `<COMMAND>` exits. `<COMMAND>` must stay
     alive until every protected writer stops (use foreground `exec` or wait on workers;
     detached background writers are unsupported).
   - **Wrapper-only `SIGKILL`:** `SIGKILL`ing *only* the `xflock run` process (including
     `subprocess.run(["xflock", "run", ...], timeout=...)`) kills the PID recorded in
     `owner-<token>.json` while leaving `<COMMAND>` running, permitting a local contender
     to reclaim the lock. Terminate via `SIGTERM`/`SIGINT` or signal the process group.
5. **Child versus release failure precedence:**
   - Child exits `0` and release fails → never exit `0`; print actionable `xflock:` message
     on `stderr` (naming `xflock release <path> --token <token>` on I/O error) and exit
     `76` (`LockLostError`), `73` (`ForeignEntriesLeftoverError`), or `74` (`OSError`).
   - Child exits `C != 0` and release fails → print the same `xflock:` diagnostic on
     `stderr` and preserve exit code `C`.

### API Changes

#### Python (`python/src/xflock/__init__.py`)

Additions and clean `0.2.0` hierarchy in `__all__`:

- `XfLockError(Exception)` (`lock_path: Path`)
- `LockTimeoutError(XfLockError)` (`lock_path: Path`, `holder_token: str | None`,
  `holder_state: LockHolderState`)
- `LockLostError(XfLockError)` (`lock_path: Path`, `token: str`)
- `ForeignEntriesLeftoverError(XfLockError)` (`lock_path: Path`, `token: str`,
  `entries: tuple[str, ...]`)
- `LockWrongProcessError(XfLockError)` (`lock_path: Path`, `token: str`, `owner_pid: int`,
  `current_pid: int`)
- `LockStatus = Literal["unlocked", "empty", "locked", "unlisted", "contended", "invalid"]`
- `LockOwnerLiveness = Literal["running", "dead", "unknown"]`
- `LockInvalidReason = Literal["foreign_entries", "unsupported_format", "unreadable_record", "multiple_owners", "not_a_lock"]`
- `LockOwner` (`@dataclass(frozen=True, slots=True)`: `format: str`, `token: str`,
  `host: str | None`, `pid: int`, `machine_id: str | None`, `boot_id: str | None`,
  `pidns: str | None`, `timens: str | None`, `start: int | None`)
- `LockInfo` (`@dataclass(frozen=True, slots=True)`: `lock_path: Path`,
  `status: LockStatus`, `holder_state: LockOwnerLiveness | None`,
  `invalid_reason: LockInvalidReason | None`, `owner: LockOwner | None`,
  `record_token: str | None`, `foreign_entries: tuple[str, ...]`, `detail: str | None`,
  plus `@property def token(self) -> str | None`)
- `inspect_xflock(lock_path: str | os.PathLike[str]) -> LockInfo`
- `is_valid_lock_name(name: str) -> bool`
- CLI entry points (Phase 2): `[project.scripts]` `xflock = "xflock._cli:main"` and
  `python -P -m xflock` (`python/src/xflock/__main__.py`).

#### Rust (`rust/src/lib.rs`)

Crate-root additions:

- `#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)] #[non_exhaustive] pub enum LockStatus { Unlocked, Empty, Locked, Unlisted, Contended, Invalid }` (`as_str`, `Display`)
- `#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)] #[non_exhaustive] pub enum LockOwnerLiveness { Running, Dead, Unknown }` (`as_str`, `Display`)
- `#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)] #[non_exhaustive] pub enum LockInvalidReason { ForeignEntries, UnsupportedFormat, UnreadableRecord, MultipleOwners, NotALock }` (`as_str`, `Display`)
- `#[derive(Clone, Debug, Eq, PartialEq)] #[non_exhaustive] pub struct LockOwner { pub format: String, pub token: String, pub host: Option<String>, pub pid: u32, pub machine_id: Option<String>, pub boot_id: Option<String>, pub pidns: Option<String>, pub timens: Option<String>, pub start: Option<u64> }`
- `#[derive(Clone, Debug, Eq, PartialEq)] #[non_exhaustive] pub struct LockInfo { pub lock_path: PathBuf, pub status: LockStatus, pub holder_state: Option<LockOwnerLiveness>, pub invalid_reason: Option<LockInvalidReason>, pub owner: Option<LockOwner>, pub record_token: Option<String>, pub foreign_entries: Vec<String>, pub detail: Option<String> }` (`pub fn token(&self) -> Option<&str>`)
- `pub fn inspect_xflock(lock_path: impl AsRef<Path>) -> Result<LockInfo, LockError>`
- `pub fn is_valid_lock_name(name: &str) -> bool`

#### TypeScript (`typescript/src/index.ts`)

Exports additions and clean `0.2.0` hierarchy:

- `export class XfLockError extends Error { readonly lockPath: string; }`
- `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError` (`readonly token: string`,
  `readonly entries: readonly string[]`), and `LockWrongProcessError` (`readonly token: string`,
  `readonly ownerPid: number`, `readonly currentPid: number`) all extending `XfLockError`
- `export type LockStatus = "unlocked" | "empty" | "locked" | "unlisted" | "contended" | "invalid"`
- `export type LockOwnerLiveness = "running" | "dead" | "unknown"`
- `export type LockInvalidReason = "foreign_entries" | "unsupported_format" | "unreadable_record" | "multiple_owners" | "not_a_lock"`
- `export interface LockOwner { readonly format: string; readonly token: string; readonly host: string | null; readonly pid: number; readonly machineId: string | null; readonly bootId: string | null; readonly pidns: string | null; readonly timens: string | null; readonly start: number | null }`
- `export interface LockInfo { readonly lockPath: string; readonly status: LockStatus; readonly holderState: LockOwnerLiveness | null; readonly invalidReason: LockInvalidReason | null; readonly token: string | null; readonly recordToken: string | null; readonly owner: LockOwner | null; readonly foreignEntries: readonly string[]; readonly detail: string | null }`
- `export function inspectXflock(lockPath: string): Promise<LockInfo>`
- `export function inspectXflockSync(lockPath: string): LockInfo`
- `export function isValidLockName(name: string): boolean`

### Packaging, Linting, and Verification Gate Updates

- **Phase 1:**
  - Commit frozen `conformance/compat/v0.1.0/` baseline (`xf-5dn3`) **before** changing
    dotfile sidecar vectors.
  - Update `test_locking_is_zero_dependency_stdlib_only` and
    `test_module_layer_dag_boundaries` in `python/tests/test_xflock.py:242–345` for new
    public exports.
  - Update `conformance/test-mapping/test-mapping.json` for every new test in
    `python/tests/test_xflock.py`.
- **Phase 2 (Python CLI in `v0.2.0`):**
  - Update `_PYTHON_SOURCES` in both `devtools/verify_release_plan.py:62` and
    `python/tests/test_verify_release_plan.py:94` for `_cli.py` and `__main__.py`.
  - Update `_inspect_python_wheel` to allow and exact-verify `<dist-info>/entry_points.txt`,
    and update the negative `entry_points.txt` test (`test_verify_release_plan.py:891`).
  - Update `devtools/verify_package.py:113–120` and `python/tests/test_verify_package.py`
    to require and smoke-test both `xflock` and `python -P -m xflock`.
  - Wire `conformance/cli/` into `make conformance` and `.github/workflows/ci.yml` across
    Linux, macOS, and Windows, failing immediately if a promised entry point is missing.
- **Phase 3 (`v0.3.0`, tracked in `xf-vmvo`):**
  - Rust: `src/bin/xflock/*`, separate cancellation parameter/helper (preserving
    `LockOptions` `PartialEq`), `"Win32_System_Console"` in `windows-sys`, RFC 8259 JSON
    escaper, `CARGO_BIN_EXE_xflock` integration tests keeping `cargo llvm-cov >= 90%`,
    and `verify_release_plan.py`/`verify_rust_package.py` allow-list updates.
  - TypeScript: async `src/cli.ts` (`await acquireXflock` + `spawn`), `tsdown` CLI entry
    with `resolveId` plugin mapping `./index.js` → external `./index.mjs` (`dts: false`,
    `0o755`, build-time version `define`), POSIX `U+FFFD` lock-path rejection (preventing
    lossy `process.argv` aliasing), ESLint Layer 4 rule, and `_inspect_npm_tarball` /
    `verify_ts_package.py` updates.

## Implementation Plan

Two `v0.2.0` phases completed (optional Rust and TypeScript CLI ports remain unscheduled in
backlog bead `xf-vmvo` under `xf-kw0u`):

### Phase 1: Core Ergonomics, Single-Dot Sidecars, Read-Only Inspection, and Library Docs (Python, Rust, TypeScript)

- [x] Complete `xf-5dn3`: commit the frozen `conformance/compat/v0.1.0/` wire-regression
  baseline before modifying Phase 1 vectors.
- [x] Update `docs/xflock-spec.md`: dotfile sidecars (`<name>.locktmp/` without adding a
  second `.` under `XF-LAY-02` and cross-format layout guarantee, keeping `XF-NAM-02`
  unchanged and recommending against confusingly similar names like `foo` and `.foo`) and
  read-only inspection rules (`XF-INS-01`, `XF-INS-02`, `XF-INS-04`, `XF-INS-05`).
- [x] Update sidecar derivation, Tier 1 vectors (`conformance/vectors/names_and_paths.json`
  and `conformance/vector-goldens.json`, adding `_job.lock` and `..job.lock` vectors),
  Tier 2 `lock-name-rule` scenario, mixed `0.1.x`/`0.2.0` sidecar interop test, and 3-way
  fuzzer across Python, Rust, and TypeScript.
- [x] Implement the clean `XfLockError` hierarchy (`LockTimeoutError`, `LockLostError`,
  `ForeignEntriesLeftoverError` with `token`, `LockWrongProcessError`) in Python and
  TypeScript, fixing Python rollback/context-exit `.strerror` and dead-owner reclaim
  handling (B5) with full tests.
- [x] Export `is_valid_lock_name` / `isValidLockName` across Python, Rust, and TypeScript
  (with TypeScript’s `typeof` runtime guard).
- [x] Implement strictly read-only `inspect_xflock` / `inspectXflock` / `inspectXflockSync`
  across Python, Rust, and TypeScript (zero `rmdir`/`utime`/`mkdir`, read-only SMB
  recheck without `utime`, safe NFS `ESTALE` retry, false-`dead` `lstat` recheck,
  `invalid_reason`, `record_token`, capped Unicode-scalar-sorted `foreign_entries` with
  `U+FFFD` replacement and no lone surrogates, missing-parent `detail`, `XF-INS-05` Linux
  SMB ban, `XF-NAM-05` skipped, nullable `LockOwner.host`, stored format tag, single-probe
  Layer 2 liveness, and explicit pure-Node Windows limits).
- [x] Add Tier 2 conformance scenarios, test-mapping entries, and native unit/fault tests.
- [x] Update `README.md`, `docs/xflock-reference.md`, and `{python,rust,typescript}/README.md`
  for `<name>.locktmp/` dotfile sidecars, avoiding confusingly similar lock names (such as
  `foo` and `.foo`), upgrade cleanup notes, `XF-NAM-02` rules and bounded-key
  collision-resistant hash recipe, unified error handling, and `inspect_xflock` examples
  (passing `test_docs_and_workflows.py`).

### Phase 2: Python Reference CLI, CI-Gated CLI Conformance Suite, and CLI-First Docs (`v0.2.0`)

- [x] Document the CLI contract (`run`, `inspect`, `release`, exit codes, `xflock-cli/v1`
  JSON schema, strict numeric grammar, 4-phase signal table, direct-child lifetime
  contrast with `flock(1)`, `SIGKILL` / `subprocess.run(timeout=...)` boundary, and
  C14 self-re-exec bash recipe) in `docs/xflock-cli.md`.
- [x] Implement Python CLI (`python/src/xflock/_cli.py`, `__main__.py`, `[project.scripts]`
  in `python/pyproject.toml`) using stdlib only (`argparse` with `allow_abbrev=False`,
  `subprocess` with `shell=False` and `close_fds=False`, `signal` with 4-phase table,
  `SIGCHLD` reset, inherited `SIG_IGN` preservation, POSIX WCE self-signal, Windows custom
  `CTRL_C_EVENT` handler, Windows signed 32-bit exit conversion, Windows `.cmd`/`.bat`
  guidance, escaped text output with lock age, and `xflock <VERSION> (python)`).
- [x] Build `conformance/cli/` and wire installed-wheel `xflock` and `python -P -m xflock`
  directly into `make conformance` and `.github/workflows/ci.yml` across Linux, macOS,
  and Windows.
- [x] Update Python wheel/release verifiers (`verify_release_plan.py`, `verify_package.py`,
  `test_verify_release_plan.py`, `test_verify_package.py`, `test_xflock.py` AST/DAG tests).
- [x] Update `README.md`, `docs/xflock-reference.md` (Operator Recovery, retaining manual
  SMB and foreign-entry fallback steps), and `python/README.md` to lead with `xflock` /
  `uvx xflock` / `python -P -m xflock` examples.

### Optional Future Work (Unscheduled, Tracked in Backlog `xf-vmvo`)

- **Rust and TypeScript CLIs (`xf-vmvo` under `xf-kw0u`, unscheduled):** Because Python’s
  zero-dependency CLI (`uvx xflock` / `uv tool install xflock`) works across Linux, macOS,
  and Windows and CLI latency is dominated by filesystem syscalls and the wrapped child
  command rather than runtime speed, Rust (`rust/src/bin/xflock/*`) and TypeScript
  (`typescript/src/cli.ts`) CLI ports are not scheduled unless ecosystem demand warrants
  them. Design notes (separate Rust cancellation flag preserving `LockOptions` `PartialEq`,
  `Win32_System_Console`, RFC 8259 JSON escaper, `tsdown` `resolveId` plugin, POSIX
  `U+FFFD` path rejection, and explicit pure-Node Windows limits) remain preserved in
  `xf-vmvo`.

## Testing Strategy

- **Unit and fault tests (all 3 languages):**
  - `XfLockError` single-inheritance hierarchy, `token` on `ForeignEntriesLeftoverError`,
    `LockWrongProcessError`, Python pickle round-trips, and B5 tests (foreign entries
    during failing body exit, acquisition rollback, and concurrent dead-owner reclaim).
  - `is_valid_lock_name` and single-dot dotfile sidecar naming (including `_job.lock` and
    `..job.lock`) across Tier 1 vectors, hand-worked goldens, 3-way differential fuzzing,
    and mixed `0.1.1`/`0.2.0` sidecar interop.
  - `inspect_xflock` strict non-mutation proofs (`ENOENT`, `ESTALE`, and Linux SMB
    `ENOTDIR` recheck verifying zero `rmdir`, `utime`, `mkdir`, or `unlink` calls), all 5
    `invalid_reason` states, `record_token` recovery on 0-byte/truncated records, false-`dead`
    `lstat` recheck, `U+E000`/`U+10000` and non-UTF-8 byte `foreign_entries` fixtures (no
    lone surrogates in Python JSON), missing-parent `detail`, and `XF-INS-05` Linux SMB
    refusal.
- **Tier 2 packaged conformance (`conformance/run_packaged_suite.py`):**
  - Scenarios for single-dot dotfile sidecars, `inspect_xflock`, `is_valid_lock_name`, and
    `XfLockError` across packaged Python, Rust, and TypeScript artifacts.
- **Black-box CLI conformance (`conformance/cli/`, wired into `make conformance` and CI in Phase 2):**
  - Exercises installed-wheel `xflock` and `python -P -m xflock` on Linux, macOS, and
    Windows:
    - `run`: contention, `-n`, `-w`, `-E 0`, strict numeric parser cases (`""`, `0x10`,
      `1_0`, `" 5 "`, `--time`), binary stdio transparency, `<(...)` process substitution
      (`close_fds=False`), `SIGCHLD` ignored by parent, `nohup` `SIG_IGN` preservation,
      `SIGTERM` child-wait-before-release, `SIGQUIT`-surviving child, double-signal
      acquire rollback, pre-spawn cancel/spawn-failure release, shell-plus-background-worker
      demonstration, Bash `for`-loop Ctrl-C WCE termination, `126`/`127`, Windows `.cmd`
      handling and crash exit code `>= 2**31`, and Linux FUSE `ENOTSUP`.
    - `inspect`: all 6 `LockStatus` values, all 5 `invalid_reason` values, `record_token`,
      `--json` success and exit `74` (`status: null`) schemas, non-UTF-8 parent paths,
      escaped control characters in text mode, lock age, and `XF-INS-05`.
    - `release`: ABA safety, `--token` validation (exit `64`), exit `0`/`1`/`73`/`74`,
      `--json` (`released: true | false | null`), and recovery of a 0-byte record.
- **Network-FS QA (`verify-network-fs.yml`):**
  - Run `inspect_xflock` and `xflock inspect` on live loopback Linux SMB 3.0 (`status = "unlisted"`,
    zero `utime` writes, zero hangs) and live NFSv4.2/3 (including `stale_cache_fuzz.py`).
- **Packaging and release gates:**
  - `make check`, `make conformance`, and `make verify-package`.

## Rollout Plan

1. Complete `xf-5dn3` (frozen `v0.1.0` compat baseline) and merge Phase 1 and Phase 2 PRs
   to `main` with full CI (Linux, macOS, Windows, and network-FS) green on every PR.
2. Verify all three registries’ packaged artifacts offline via `make verify-package` and
   `devtools/verify_release_plan.py`.
3. Bump all manifests and `VERSION` to `0.2.0` via `devtools/set_version.py`, update
   `CHANGELOG.md` (including the `0.1` to `0.2` Python exception catch migration notes and
   dotfile sidecar upgrade note), and cut the synchronized release across PyPI, crates.io,
   npm, and GitHub Releases via `release.yml`.
4. Close [Issue #24](https://github.com/jlevy/xflock/issues/24) referencing `v0.2.0` and
   linking deferred items (`xf-vmvo`, `xf-b053`, `xf-rswv`).

## Resolved Design Decisions

All four open questions from the initial draft are resolved following PR #25 Reviews A–D
and owner guidance:

1. **CLI rollout timing:** **Option A**—ship all 3 library APIs and the Python CLI (plus
   CI-gated `conformance/cli/` and Python CLI docs) in `v0.2.0`; ship Rust and TypeScript
   CLIs in `v0.3.0` (`xf-vmvo`).
2. **`..`-prefixed lock names:** **Keep valid** in `XF-NAM-02` so `v0.2.0` can always
   inspect and release any lock created by `v0.1.x`; dotfile locks simply omit an extra
   leading `.` (`<name>.locktmp/`), and documentation recommends against confusingly
   similar lock names in the same directory (such as `foo` and `.foo`).
3. **`safe_lock_name(key)`:** **Defer**; export `is_valid_lock_name` and document a
   bounded-key collision-resistant hash-suffix recipe.
4. **Non-directory / symlink at `<lock>` in `inspect_xflock`:** **Raise**
   `NotADirectoryError` / `LockError::NotADirectory` / `ENOTDIR` (matching `XF-INS-01`),
   with `xflock inspect --json` emitting `"status": null` and `"error": { "kind": "not_a_directory", ... }`
   at exit `74`.

## References

- [GitHub Issue #24](https://github.com/jlevy/xflock/issues/24): Post-v0.1.0 ergonomics
  feedback.
- [GitHub PR #25](https://github.com/jlevy/xflock/pull/25): Planning specification and
  independent Reviews A, B, C, and D.
- [docs/xflock-spec.md](../../../xflock-spec.md): Normative protocol (`XF-LAY-02`,
  `XF-NAM-02`, `XF-NAM-04`, `XF-NAM-05`, `XF-INS-01` through `XF-INS-05`, `XF-RET-01`
  through `XF-RET-04`, `XF-LIV-01` through `XF-LIV-07`).
- [docs/xflock-reference.md](../../../xflock-reference.md): Design rationale, intentional
  omissions, and Operator Recovery runbook.
- [docs/development.md](../../../development.md): Five-tier conformance suite and Mode B
  spec and behavior change workflow.
- [docs/publishing.md](../../../publishing.md): Synchronized OIDC multi-channel release
  procedure.
- [plan-2026-12-24-cross-language-conformance-and-ports.md](./plan-2026-12-24-cross-language-conformance-and-ports.md):
  Completed v0.1 architecture and conformance plan.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
