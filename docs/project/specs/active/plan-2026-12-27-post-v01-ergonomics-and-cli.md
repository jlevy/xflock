---
title: Post-v0.1.0 Ergonomics, Sidecar Cleanup, Read-Only Inspection, and Standalone CLI
description: Architectural plan for v0.2.0 library ergonomics (inspect_xflock, is_valid_lock_name, XfLockError, single-dot sidecar naming for dotfile locks), documentation improvements, and a zero-dependency standalone xflock CLI across Python, Rust, and TypeScript.
author: Joshua Levy (github.com/jlevy) with LLM assistance
date: 2026-12-27
status: draft
---
# Feature: Post-v0.1.0 Ergonomics, Sidecar Cleanup, Read-Only Inspection, and Standalone CLI

**Date:** 2026-12-27 (last updated 2026-12-27)

**Author:** Joshua Levy (with LLM assistance)

**Status:** Draft

## Overview

Early adoption of `xflock` `v0.1.0` across context-manager blocks and split-lifecycle
daemons validated the core locking semantics and public API, while surfacing practical
ergonomics gaps documented in [Issue #24](https://github.com/jlevy/xflock/issues/24).
Downstream callers and operator runbooks currently have to poke into `<lock>/owner-*.json`
by hand, re-implement `XF-NAM-02` filename checks, catch unrelated exception base classes
for protocol errors, work around double-dot sidecar directories (`..settings.lock.locktmp/`)
for dotfile lock names, and wrap Python one-liners to inspect or release stuck locks.
At the same time, shell scripts and AI coding agents lack a standalone `xflock` CLI for
debugging locks or running critical-section shell commands without kernel `flock(1)`.

Because `xflock` is a brand-new pre-1.0 library (`0.1.x` to `0.2.0`), the owner has
explicitly prioritized **clean API design over backward compatibility** for `0.2.0`.
The on-disk owner record format (`f01`) already meets every requirement and stays
completely unchanged.

## Goals

- **Encapsulate strictly read-only lock inspection:** Export `inspect_xflock` /
  `inspectXflock` / `inspectXflockSync` across Python, Rust, and TypeScript so operators,
  tools, and the CLI never read `<lock>/owner-*.json` directly and always inherit
  `O_NOFOLLOW` and reparse-point safety (`XF-PUB-03`), foreign-entry visibility
  (`XF-INS-02`), Rule 6 liveness, and the Linux SMB directory-listing ban (`XF-INS-05`).
- **Fix double-dot sidecar naming for dotfile locks:** Replace `..settings.lock.locktmp/`
  with an injective single-dot naming scheme (`.-settings.lock.locktmp/`) that avoids
  leading `..`, avoids macOS AppleDouble `._*`, keeps non-dotfile sidecars unchanged, and
  preserves `f01` wire compatibility.
- **Ship a protocol-safe standalone `xflock` CLI:** Provide `xflock run` (recommended
  default), `xflock inspect`, `xflock release`, and an explicit opt-in
  `xflock acquire --pid <PID>` for split-lifecycle shell scripting—with zero extra runtime
  dependencies, clean structured JSON output, transparent stdio for shell pipelines, and
  deterministic exit codes.
- **Eliminate `XF-NAM-02` validation drift:** Export `is_valid_lock_name` /
  `isValidLockName` across all three languages directly from Layer 0.
- **Design a clean, unified `XfLockError` exception hierarchy:** Replace ad-hoc exception
  bases in Python and TypeScript with clean single-inheritance subclasses of `XfLockError`,
  matching Rust’s unified `LockError` enum.
- **Close documentation gaps:** Document single-dot dotfile sidecars, `XF-NAM-02` naming
  constraints, unified error handling, and CLI-first operator recovery across `README.md`,
  `docs/xflock-reference.md`, and all three package READMEs.
- **Preserve core architectural invariants:** Keep zero runtime dependencies (`libc` and
  `windows-sys` only in Rust), universal `py3-none-any` wheels, the 4-artifact
  `release.yml` model, and an unchanged `f01` owner record format.

## Non-Goals

- **Implicit or PID-less `xflock acquire` (acquire-and-exit without `--pid`):** Broken by
  construction under PID-bound owner records (see
  [Fundamental Protocol Constraint for CLI Locking](#fundamental-protocol-constraint-for-cli-locking)).
  Guessing `$PPID` is also forbidden because `$PPID` is a transient subshell inside
  `$(...)` command substitution.
- **Coprocess or fd-style shell holder (`xflock hold`):** Brittle across POSIX shells
  (macOS ships Bash 3.2 without `coproc`, Alpine uses `ash`, Windows uses PowerShell),
  prone to inherited-fd deadlocks, and superseded by `xflock run` and explicit
  `xflock acquire --pid "$$"`.
- **Time-based expiry, token-less force release, or `.locktmp` deletion in CLI:** Flags
  such as `--stale-after`, `--ttl`, `--force`, or `xflock clean` violate `XF-LIV-05`,
  ABA-safe recovery (`XF-RET-03`), and persistent sidecar invariants (`XF-LAY-02`,
  `XF-PRN-05`).
- **`display_path` or `dir_fd` (`*at` syscalls) in the core path API (Issue #24 Item 4):**
  Excluded from `v0.2.0` because `dir_fd` is non-portable (absent in Node `node:fs` and
  Win32) and `display_path` creates split-brain error invariants and masks fd-lifetime ABA
  hazards on `/proc/self/fd/<fd>/...`.
- **Opinionated `safe_lock_name` sanitizer in core `v0.2.0` (Issue #24 Item 2b):**
  Deferred in favor of `is_valid_lock_name` plus a documented collision-free hash-suffix
  recipe (see [Open Questions](#open-questions)).
- **Public scoped process-liveness and `machine_id` library API (Issue #24 Item 6):**
  Out of scope for `xflock` core; keep the public surface focused on locking, inspection,
  and recovery.
- **Rust binary wrapped in a Python wheel (`maturin`) or prebuilt GitHub Release binaries
  in `v0.2.0`:** Python stays pure stdlib (`py3-none-any`), and Rust’s `[[bin]]` ships
  inside the existing `.crate` (`cargo install xflock`) without expanding `release.yml`’s
  4-artifact pipeline. Prebuilt binaries remain an independent future enhancement.

## Background

### Issue #24 Disposition Matrix

Every item surfaced in [Issue #24](https://github.com/jlevy/xflock/issues/24) plus the
standalone scripting CLI maps to one explicit engineering decision:

| Item | Surface | Decision | First-Principles Rationale |
| --- | --- | --- | --- |
| **1a. `inspect_xflock(lock_path)`** | Python, Rust, TypeScript | **Ship (Phase 1)** | Closes the encapsulation hole forcing manual `<lock>/owner-*.json` reads; inherits `O_NOFOLLOW`, `XF-INS-02`, Rule 6 liveness, and `XF-INS-05` Linux SMB hang protection without mutating disk. |
| **1b. Standalone `xflock` CLI (`run`, `inspect`, `release`, `acquire --pid`)** | Python (Phase 2), Rust and TypeScript (Phase 3) | **Ship (Phases 2–3)** | Replaces multi-line `python -c` and `ls` operator runbooks with `uvx`/`npx`/`cargo`-runnable commands and gives shell scripts and AI agents a cross-platform `flock(1)` alternative. |
| **2a. `is_valid_lock_name(name)`** | Python, Rust, TypeScript | **Ship (Phase 1)** | Pure Layer 0 helper already implemented and fuzzed in all three languages; eliminates regex drift on `XF-NAM-02` (leading `-`, trailing `.`, `.locktmp`, Windows device stems). |
| **2b. `safe_lock_name(key)`** | Library | **Defer (Open Question)** | Naive sanitization causes lossy lock collisions; a cross-language hash-suffix encoding freezes wire-visible filenames forever and encourages unbounded dynamic lock names that leak persistent `.<name>.locktmp/` directories. Document the bounded-key `slug` and `sha256` recipe instead unless clear demand justifies freezing a shared format. |
| **3. Shared `XfLockError` base class** | Python, TypeScript (Rust already unified) | **Ship (Phase 1)** | Clean single-inheritance hierarchy (`XfLockError` base for `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError`, and `LockWrongProcessError`) with zero C-level `OSError` MRO traps and 1:1 parity with Rust `LockError`. |
| **4. `display_path` and `dir_fd`** | Library | **Out of Scope for v0.2** | Passing `/proc/self/fd/<fd>/<lock>` is Linux-only and caller-managed: `XfLock` does not `dup()` the fd, so closing or reusing the fd breaks or misdirects `release()`. Rewriting only `XfLockError` messages leaves raw `OSError.filename` leaking `/proc/self/fd/...`, while rewriting `exc.lock_path` breaks `release_xflock(exc.lock_path, token=...)`. True `*at(dir_fd)` has no Node `node:fs` or Win32 equivalent. With `XfLockError` and structured attributes (`holder_token`, `holder_state`, `entries`), callers needing custom formatting can render domain errors without string replacement. |
| **5. Double-dot sidecar naming (`..name.locktmp/`)** | Spec, all 3 implementations, docs | **Fix cleanly (Phase 1)** | Map dotfile locks `.foo.lock` to `.-foo.lock.locktmp/` (keeping non-dotfiles at `.foo.lock.locktmp/`), which is provably injective because `XF-NAM-02` forbids leading `-`, eliminates `..*` sidecars, avoids macOS AppleDouble `._*`, and keeps `f01` unchanged. Also close README and error-handling doc gaps. |
| **6. Scoped process liveness and `machine_id` export** | Library | **Out of Scope** | Internally decoupled (Layer 0 and Layer 2), so extraction into a separate small package remains easy later without widening `xflock`’s public contract or exposing pure-Node Windows liveness caveats to non-locking callers. |

### Backward Compatibility Requirements

Per `tbd guidelines backward-compatibility-rules` and the owner’s explicit decision for
pre-1.0 minor release `0.2.0`:

- **Internal code:** **DO NOT MAINTAIN.** Refactor internal inspection, liveness, and
  sidecar helpers cleanly across Python, Rust, and TypeScript without retaining legacy
  internal shims.
- **Library APIs (`0.1.x` to `0.2.0`):** **DO NOT MAINTAIN.** Pre-1.0 minor bump `0.2.0`
  prioritizes clean, symmetric APIs (for example, clean single inheritance on
  `XfLockError` without multiple-inheritance `RuntimeError`/`OSError` shims, and clean
  `LockInfo` typing). `cargo-semver-checks` treats `0.1.x` to `0.2.0` as a SemVer-breaking
  minor transition automatically.
- **Server APIs:** **N/A.** `xflock` has no server API.
- **Plugin and extension APIs:** **N/A.** `xflock` has no plugin API.
- **File formats (`owner-<token>.json` `f01`):** **SUPPORT BOTH (unchanged `f01`).**
  Nothing in this plan requires changing `owner-<token>.json`; `f01` remains identical.
- **Persisted client state:** **DO NOT MAINTAIN for dotfile sidecars; UNCHANGED for
  non-dotfile sidecars.** Non-dotfile locks keep `.<name>.locktmp/`; dotfile locks switch
  from `..<name>.locktmp/` to `.-<name[1:]>.locktmp/`. Even if a `0.1.x` peer and a `0.2.0`
  peer contend on the same dotfile lock during an upgrade, atomic `rename` onto `<lock>`
  inside the same `<parent>` still preserves mutual exclusion.
- **Database schemas:** **N/A.**

## Design

### Approach

The design preserves `xflock`’s four-layer acyclic DAG (`protocol` → `fs` → `liveness` →
`locking`) and adds an optional Layer 4 (`cli`) strictly above `locking`, keeping Layers
0–3 free of CLI concerns:

```text
Layer 0: protocol   (is_valid_lock_name, sidecar naming, LockOwner, LockInfo, XfLockError)
Layer 1: fs         (O_NOFOLLOW/reparse read, XF-INS-05 _may_look_into, read-only recheck)
Layer 2: liveness   (Rule 6 holder liveness; 4-state verdict; target-PID snapshot for acquire)
Layer 3: locking    (acquire, release, with, read-only inspect_xflock, Rust cancel flag)
Layer 4: cli        (run, inspect, release, acquire --pid; zero-dep arg parsing and JSON)
```

### 1. Fixing Double-Dot Sidecar Naming (`XF-LAY-02` and `XF-NAM-02`)

In `v0.1`, `<parent>/.<name>.locktmp/` turns dotfile locks such as `.settings.lock` into
`..settings.lock.locktmp/` (and `..app.lock.locktmp/` in `docs/xflock-spec.md:100`).
Names starting with `..` look like bugs, confuse naive path-traversal checks and file
watchers, and clutter hidden state directories such as `.state/`.

#### Injective Single-Dot Sidecar Rule

Because `XF-NAM-02` already forbids any valid lock `<name>` from starting with `-`:

- If `<name>` does **not** start with `.`: sidecar is `<parent>/.<name>.locktmp/`
  (character at index 1 is always in `[A-Za-z0-9_]`).
- If `<name>` **does** start with `.`: sidecar is `<parent>/.-<name[1:]>.locktmp/`
  (character at index 1 is always `-`).

Examples:

```text
.state/settings.lock   -> .state/.settings.lock.locktmp/
.state/.settings.lock  -> .state/.-settings.lock.locktmp/
.xflock                -> .-xflock.locktmp/
```

Invariants guaranteed by this mapping:

1. **Provably injective and collision-free:** The image sets `.[A-Za-z0-9_]*.locktmp` and
   `.-*.locktmp` are disjoint at character index 1. No two distinct lock names ever share
   a sidecar directory (preserving cross-user permissions, holder-only pruning, and safe
   manual cleanup of unused sidecars).
2. **Never starts with `..` and never collides with AppleDouble `._*`:** Every sidecar
   starts with `.` followed by `[A-Za-z0-9_-]` (never `.`, never `._` for dotfiles).
3. **Never collides with any valid lock name:** Every sidecar ends in `.locktmp`, which
   `XF-NAM-02` forbids case-insensitively.
4. **Identical bounds and tooling compatibility:** Maximum length remains 137 bytes
   (`1 + 128 + 8` and `2 + 127 + 8`), ASCII case-insensitivity on APFS/NTFS/SMB holds
   because `-` has no case variants, and `.gitignore` pattern `.*.locktmp/` continues to
   match every sidecar.
5. **Optional `XF-NAM-02` tightening:** Since `0.2.0` prioritizes clean design, also
   forbid lock names starting with `..` (e.g., `..foo.lock`), keeping dotfile lock names
   to standard single-leading-dot names (`.xflock`, `.settings.lock`) and ensuring
   `.-.foo.lock.locktmp` never arises either.

### 2. Read-Only Lock Inspection (`inspect_xflock`)

#### Strict Non-Mutating Invariant

Auditing internal `_inspect_lock_path` across Python (`locking.py:857`, `_try_rmdir_empty_lock`
at `:950`), Rust (`locking.rs:990`, `try_rmdir_empty_lock` at `:1095`), and TypeScript
(`locking.ts:1192`, `tryRmdirEmptyLock` at `:1294`), as well as `_lstat_dir_or_recheck_smb`
(`_fs.py:804–833`, `fs.rs:785–816`, `locking.ts:468–498`), uncovered **three** mutating
side effects that acquirers perform but read-only inspection **must never perform**:

1. Calling `_try_rmdir_empty_lock(lock_path)` on the final `ENOENT`/`ESTALE` retry when
   an owner file disappears mid-read.
2. Calling `touch_owner_file_best_effort` (`utime`) on Linux SMB when probing known tokens.
3. Calling `_revalidate_parent_dir(parent)` inside `_lstat_dir_or_recheck_smb`, which
   executes `os.utime(parent)` / `fs.utime_now(parent, true)` / `ops.fs.utimes(parent, ...)`
   on Linux (`_fs.py:778–785`, `fs.rs:754–762`, `fs.ts:861–876`).

Public `inspect_xflock` MUST enforce a strict `read_only=True` path:

- Never `mkdir` `<parent>`, `<lock>/`, or the sidecar directory.
- Never `rmdir`, `unlink`, `rename`, or `utime` any path (including `<parent>` during
  Linux SMB non-directory rechecks: in `read_only=True` mode, skip `utime` in
  `_revalidate_parent_dir` and use plain `listdir(parent)` / `lstat` recheck only).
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
- Treat missing `<parent>` the same as missing `<lock>` (`ENOENT` → `status = "unlocked"`),
  matching `release_xflock`.
- Propagate symlink, reparse-point, or non-directory targets at `<lock>` as
  `NotADirectoryError` / `LockError::NotADirectory` / `ENOTDIR` (matching `XF-INS-01`),
  and propagate operational I/O errors (`EACCES`, `EIO`, `EMFILE`) as OS errors rather
  than hiding failures in normal return values.

#### Disappearing-Entry and NFS `ESTALE` Handling Without Mutation

- Reuse the existing `INSPECT_TRANSITION_RETRIES = 4` constant across all three languages
  (`locking.py:126`, `locking.rs:46`, `locking.ts:98`).
- Do **not** pass `raise_on_error=True` blindly to `_lstat_lock_dir`, because
  `_lstat_lock_dir` currently raises on `ESTALE` before classifying it as absent
  (`locking.py:831–834`, `locking.rs:953–955`). In `inspect_xflock`, treat `ESTALE` on
  `lstat` as a retryable transition (re-trying up to 4 times; if absent, return
  `status = "unlocked"`; if still churning on `ESTALE`/`ENOENT` after 4 attempts, re-`lstat`
  and return `status = "unlocked"` if gone or `status = "contended"` if still a directory).
- Never call `_try_rmdir_empty_lock`.

#### Foreign Entries Alongside a Valid Owner (`XF-INS-02`)

When `listdir(<lock>)` returns `len(entries) > 1`, partition entries into `owner_files`
(matching `^owner-(<TOKEN>)\.json$`) and `foreign_entries` (all other names, sorted
lexicographically):

1. Always classify the directory as `status = "invalid"` (matching contenders’ fail-closed
   `XF-INS-02` behavior).
2. If **exactly one** `owner-<token>.json` exists alongside one or more `foreign_entries`,
   read it safely via `read_regular_file` (`O_NOFOLLOW | O_NONBLOCK` on POSIX;
   `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) and handle all five outcomes explicitly:
   - **Valid `f01` record with matching filename token:** Populate `owner`, evaluate Rule 6
     liveness to populate `holder_state` (`"running"` | `"dead"` | `"unknown"`), populate
     `foreign_entries`, and explain in `detail` that foreign entries sit alongside an
     owner record. Operators immediately see both the token/owner/liveness (for ABA-safe
     `release_xflock`) and the leftover filenames.
   - **Unsupported newer format (`f02+`):** Leave `owner = None` and `holder_state = None`,
     populate `foreign_entries`, and preserve `"unsupported lock format: fXX"` in `detail`
     so operators upgrade instead of deleting a newer format’s lock.
   - **Non-regular, symlink, FIFO, oversized, or corrupt owner file:** Leave `owner = None`
     and `holder_state = None`, populate `foreign_entries`, and note both the unreadable
     owner file and foreign entries in `detail` (never expose a `token` from an unreadable
     or non-regular entry).
   - **Disappearing owner file (`ENOENT` or `ESTALE`):** Retry the bounded 4-attempt
     inspection loop (`XF-INS-03`) rather than returning stale `foreign_entries`.
   - **Operational read error (`EACCES`, `EIO`, `EMFILE`):** Propagate the OS error
     consistently with single-entry reads.
3. If **multiple** `owner-*.json` files exist, leave `owner = None` and
   `holder_state = None`, place only non-owner names in `foreign_entries`, and report the
   owner-file count in `detail`.
4. If **zero** `owner-*.json` files exist, leave `owner = None` and `holder_state = None`,
   place all entries in `foreign_entries`, and explain in `detail`.

#### Clean `LockStatus`, `LockOwnerLiveness`, `LockOwner`, and `LockInfo` Model

Separating directory status from owner liveness eliminates redundant or misleading
mappings (such as calling an unlisted Linux SMB lock `"contended"`) and preserves owner
liveness on `XF-INS-02` dirty locks without adding a third enum:

- `LockStatus`: `"unlocked"` | `"empty"` | `"locked"` | `"unlisted"` | `"contended"` | `"invalid"`
- `LockOwnerLiveness`: `"running"` | `"dead"` | `"unknown"` (or `None` when no valid owner
  record was parsed)

| `status` | `holder_state` (`LockOwnerLiveness \| None`) | `owner` | `foreign_entries` | Meaning |
| --- | --- | --- | --- | --- |
| `"unlocked"` | `None` | `None` | empty | `<lock>` (or `<parent>`) does not exist (`ENOENT`). |
| `"empty"` | `None` | `None` | empty | `<lock>/` exists with `0` entries (unlocked or mid-transition). |
| `"locked"` | `"running"` \| `"dead"` \| `"unknown"` | populated | empty | Sole valid `owner-<token>.json` evaluated under Rule 6 liveness. |
| `"unlisted"` | `None` | `None` | empty | Directory exists on Linux SMB or unidentifiable Linux mount (`XF-INS-05`). |
| `"contended"` | `None` | `None` | empty | Lock rotated concurrently across all 4 bounded inspection retries. |
| `"invalid"` | `"running"` \| `"dead"` \| `"unknown"` (sole valid owner with foreign entries) or `None` (all other invalid cases) | populated only for sole valid owner with foreign entries; else `None` | sorted non-owner names | Foreign entries, multiple owners, corrupt/non-regular owner file, or `f02+` format. |

Additional model invariants:

- **`LockOwner.host` is nullable** (`str | None`, `Option<String>`, `string | null`),
  matching `docs/xflock-spec.md:154` and all three parsers.
- **Store the parsed format tag** (`"f01"`) on internal Rust and TypeScript `OwnerRecord`
  structs rather than hardcoding `"f01"` (preserving forward compatibility for future
  readers).
- **`LockInfo.token` convenience accessor:** Derived strictly from `owner.token`
  (`info.token == (info.owner.token if info.owner else None)`), exposed as a read-only
  property in Python, `pub fn token(&self) -> Option<&str>` in Rust, and `readonly token: string | null`
  in TypeScript.
- **Single-probe Layer 2 liveness:** Refactor Layer 2’s internal liveness probe to return
  a 4-state verdict (`verified` | `unverified` | `dead` | `unknown`), mapping `verified`
  to `"running"`, `dead` to `"dead"`, and both `unverified` and `unknown` to `"unknown"`
  (preserving `locking.py:979` while eliminating the current double `pid_identity` probe).

### 3. Lock-Name Validation (`is_valid_lock_name`)

Export the Layer 0 `XF-NAM-02` predicate across all three languages:

- **Python:** `is_valid_lock_name(name: str) -> bool`
- **Rust:** `pub fn is_valid_lock_name(name: &str) -> bool`
- **TypeScript:** `export function isValidLockName(name: string): boolean` (with an explicit
  `if (typeof name !== "string") return false;` runtime guard for untyped JavaScript
  callers).

Validates a single filename component (not a path; `/` and `\` return `False`/`false`).

### 4. Clean `XfLockError` Exception Hierarchy (Python and TypeScript)

Taking full advantage of the clean `0.2.0` design mandate, Python and TypeScript adopt a
single-inheritance protocol error hierarchy mirroring Rust’s unified `LockError` enum:

- **Python (`python/src/xflock/_protocol.py` and `locking.py`):**
  - `class XfLockError(Exception):` with `__init__(self, message: str, *, lock_path: Path)`
    and `self.lock_path: Path = lock_path`.
  - `class LockTimeoutError(XfLockError):` (`lock_path`, `holder_token`, `holder_state`).
  - `class LockLostError(XfLockError):` (`lock_path`, `token`).
  - `class ForeignEntriesLeftoverError(XfLockError):` (`lock_path`, `token: str`,
    `entries: tuple[str, ...]`). Removing `OSError` inheritance eliminates C-level
    `OSError` MRO and `__slots__` constraints, avoids conflating a successful release with
    an OS I/O failure inside `except OSError:` blocks, and aligns `token: str` with Rust’s
    `LockError::ForeignEntriesLeftover` (threading `token` into
    `_finalize_lock_dir_after_retire`).
  - `class LockWrongProcessError(XfLockError):` (`lock_path`, `token`, `owner_pid`,
    `current_pid`), replacing bare `RuntimeError` on forked-child release and matching
    Rust’s `LockError::WrongProcess`.
  - Preserve full pickle round-trip support (`__reduce__`) on every `XfLockError` subclass.
  - Keep raw operational filesystem errors (`FileNotFoundError`, `NotADirectoryError`,
    `PermissionError`, `OSError`) and invalid-input errors (`ValueError`) as standard Python
    exceptions; document clearly that teardown hooks catching both protocol and I/O errors
    write `except (XfLockError, OSError):`.
- **TypeScript (`typescript/src/protocol.ts` and `locking.ts`):**
  - `export class XfLockError extends Error` with `readonly lockPath: string` and an
    `exactOptionalPropertyTypes`-safe constructor passing `{ cause }` only when defined.
  - `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError` (with
    `readonly token: string` and `readonly entries: readonly string[]`, threading `token`
    into `finalizeLockDirAfterRetireGen`), and `LockWrongProcessError` all extend
    `XfLockError` without redeclaring `lockPath` (satisfying `noImplicitOverride: true`).
- **Rust (`rust/src/protocol.rs`):**
  - Already unified under `#[non_exhaustive] pub enum LockError` and `WithLockError<E>`.
  - Add `LockError::Cancelled { lock_path: PathBuf, message: String }` to support
    clean acquire-phase interruption via `LockOptions::cancel_flag(Arc<AtomicBool>)` (see
    [Rust Acquire-Phase Cancellation](#rust-acquire-phase-cancellation)).

### 5. Standalone `xflock` CLI Design

#### Fundamental Protocol Constraint for CLI Locking

Every `xflock` owner record binds the lock to a live local process identity (`host`,
`pid`, `machine_id`, `boot_id`, `pidns`, `timens`, `start`).

Therefore, a naive `xflock acquire <lock>` that uses the CLI’s own PID and exits is
**broken by construction**: the moment the CLI exits, its PID is dead, and the next local
contender running with default `reclaim_dead=True` positively proves it dead under Rule 6
and reclaims the lock while the caller believes it holds exclusivity. Guessing `$PPID` is
also broken because inside `TOKEN=$(xflock acquire ...)` the parent process is a transient
command-substitution subshell that exits immediately.

Two sound, complementary CLI locking modes satisfy this protocol law:

1. **`xflock run [OPTIONS] <LOCK_PATH> -- <COMMAND> [ARGS...]` (Recommended Default):**
   The `xflock` wrapper stays alive holding the lock under its own PID, spawns `<COMMAND>`
   with inherited stdio, forwards termination signals, waits for `<COMMAND>` to exit, and
   releases the lock cleanly. Works identically on every OS and filesystem (including Linux
   SMB, cross-host NFS, and pure-Node Windows) with zero chance of forgetting `trap`.
   Named `run` rather than `exec` because POSIX `exec` implies `execve(2)`, which would
   leave no wrapper process to release the lock on exit.
2. **`xflock acquire --pid <PID> [OPTIONS] <LOCK_PATH>` (Explicit Split-Lifecycle Mode):**
   For bash scripts or non-Python/Rust/TypeScript programs that cannot wrap their critical
   section in a single command (for example, multi-step scripts relying on shell functions
   and local variables):

   ```bash
   TOKEN=$(xflock acquire --pid "$$" /path/to/app.lock)
   trap 'xflock release /path/to/app.lock --token "$TOKEN"' EXIT
   ```

   POSIX guarantees `$$` is always the outer shell’s PID even inside `$(...)`, and
   PowerShell (`$PID`) and other languages pass their own PID explicitly. Invariants:
   - **`--pid <PID>` is mandatory** (never defaults to self or `$PPID`).
   - **Pre-acquire identity snapshot:** Before entering the contention loop, probe `<PID>`
     via Layer 2 to capture `(pid, start, pidns, timens)`. Reject immediately (exit `2` or
     `74`) if `<PID>` is not running, is a zombie (`Z`/`X`), belongs to another user or
     unreadable process (`EPERM`/`EACCES`), cannot produce a verified `start` timestamp
     (including TypeScript pure-Node on Windows, which fails honestly with `ENOTSUP` /
     exit `74`), or lives in a different Linux PID or time namespace than the CLI.
   - **No PID-reuse race across contention waits:** Write the exact snapshotted
     `(pid, start, pidns, timens)` into `owner-<token>.json`. Re-verify `(pid, start)` is
     still alive immediately before publishing and immediately after publishing (rolling
     back the newly published token if `<PID>` died in flight). If `<PID>` dies after that
     post-check, the behavior is identical to any holder crashing after acquisition and is
     automatically reclaimed locally by Rule 6.
   - **Output:** In default text mode, prints only `<TOKEN>\n` to `stdout` so
     `TOKEN=$(xflock acquire --pid "$$" ...)` requires zero parsing.
   - **Explicit operational trade-off documented in help and docs:** Unlike `xflock run`,
     if a script using `acquire --pid` exits without running `xflock release`, dead-PID
     auto-reclaim applies only on local and same-host NFS mounts with `reclaim_dead=True`;
     on Linux SMB (`XF-INS-05`) or cross-host NFS, forgetting `trap` leaves the lock held
     until manual `xflock release`.

#### CLI Grammar and Subcommands

```text
xflock [--version | -V] [--help | -h] <command> ...

xflock run [OPTIONS] <LOCK_PATH> -- <COMMAND> [ARGS...]
  -w, --timeout <SECONDS>         Max contention wait (finite >= 0; default: 30)
  -n, --nonblock                  Try once (--timeout 0); mutually exclusive with --timeout
      --poll-interval <SECONDS>   Mean poll sleep in seconds (default: 0.05)
      --no-reclaim-dead           Disable automatic dead-owner reclaim
  -p, --make-parents              Create missing parent directories before staging
      --no-fsync                  Skip pre-commit fsync
  -E, --conflict-exit-code <N>    Exit code on LockTimeoutError (0..255; default: 75)
  -q, --quiet                     Suppress xflock diagnostics on stderr (child unaffected)

xflock acquire --pid <PID> [OPTIONS] [--json] [--] <LOCK_PATH>
  --pid <PID>                     Required live owner PID (e.g. "$$" in POSIX sh/bash)
  -w, --timeout <SECONDS>         Max contention wait (finite >= 0; default: 30)
  -n, --nonblock                  Try once (--timeout 0); mutually exclusive with --timeout
      --poll-interval <SECONDS>   Mean poll sleep in seconds (default: 0.05)
      --no-reclaim-dead           Disable automatic dead-owner reclaim
  -p, --make-parents              Create missing parent directories before staging
      --no-fsync                  Skip pre-commit fsync
  -E, --conflict-exit-code <N>    Exit code on LockTimeoutError (0..255; default: 75)
  -q, --quiet                     Suppress xflock diagnostics on stderr
      --json                      Emit structured xflock-cli/v1 JSON on stdout

xflock inspect [--json] [--] <LOCK_PATH>
  Read-only inspection of <LOCK_PATH> via inspect_xflock().

xflock release [--json] --token <TOKEN> [--] <LOCK_PATH>
  ABA-safe operator retirement via release_xflock(lock_path, token=token).
  --token is mandatory and validated against XF-TOK-01.
```

Grammar rules enforced identically across all languages:

- **`--version` / `-V`:** Prints `xflock <VERSION>` to `stdout` and exits `0`.
- **Option ordering:** Options are accepted before or after `<LOCK_PATH>` on `acquire`,
  `inspect`, and `release` (with `--` terminating option parsing so parent paths starting
  with `-`, such as `-dir/app.lock`, are valid per `XF-NAM-02`). For `run`, split `argv`
  at the first `--` (mandatory before `<COMMAND>`); options before `--` may appear before
  or after `<LOCK_PATH>`, while paths starting with `-` use `./-dir/app.lock`.
- **`-q` / `--quiet`:** Suppresses all `xflock:` stderr diagnostics (contention timeouts
  and error lines) while never touching `<COMMAND>`’s stdout or stderr.
- **`-E 0` support:** Explicitly accept `0` as a valid conflict exit code (the standard
  cron skip-if-busy idiom), guarding against falsy-zero argument handling.
- **No shell invocation:** `xflock run` always spawns `<COMMAND>` directly with
  `shell=False` / `shell: false`.

#### Zero-Dependency Implementation Architecture

- **Python (`python/src/xflock/_cli.py`, `__main__.py`, `[project.scripts]`):**
  Stdlib `argparse`, `subprocess`, `signal`, and `json`. Universal `py3-none-any` wheel;
  runnable via `uvx xflock`, `uv tool install xflock`, `pipx run xflock`, and
  `python -m xflock`.
- **Rust (`rust/src/bin/xflock/`):**
  Zero extra runtime crates (`std::env::args_os` parser, dedicated ~30-LOC RFC 8259 JSON
  string escaper because `protocol::serialize_owner_record` is `pub(crate)` and does not
  escape `"` or `\`, and a private `signal.rs` submodule inside the binary crate using
  `#[expect(unsafe_code, reason = "...")]` with plain `AtomicI32`/`AtomicBool`—never
  `Once`/`OnceLock`/`LazyLock`, which `rust/clippy.toml:6–10` forbids, and never leaking
  CLI code into `lib.rs` or `fs.rs`). Add `"Win32_System_Console"` to `windows-sys`
  features in `rust/Cargo.toml` for `SetConsoleCtrlHandler`. Keeps
  `ALLOWED_RUNTIME_CRATES = {"xflock", "libc", "windows-sys", "windows-link"}` intact.
- **TypeScript (`typescript/src/cli.ts` → `dist/cli.mjs`):**
  Node 20+ built-in `node:util` `parseArgs` and **async** `await acquireXflock(..., { signal })`
  plus `node:child_process` `spawn(..., { stdio: "inherit" })` plus `await lock.release()`
  (never `spawnSync` or `acquireXflockSync`, which block Node’s event loop and prevent
  `SIGINT`/`SIGTERM` handlers from running). Emit `dist/cli.mjs` via a separate `tsdown`
  entry with `dts: false`, external `./index.mjs` (zero hashed split chunks),
  `#!/usr/bin/env node` banner, executable mode `0o755`, and build-time `define` for
  `--version`.

#### Rust Acquire-Phase Cancellation

Today Python handles acquire-phase interruption via `KeyboardInterrupt` unwinding
`_rollback_failed_acquire` (`locking.py:1882–1884`), and TypeScript accepts
`signal?: AbortSignal` on async `acquireXflock`. Rust’s `LockOptions` has no cancellation
hook and `RealClock::sleep` restarts `nanosleep` on `EINTR` (`rust/src/fs.rs:110–114`).

To provide faithful acquire-phase rollback (`XF-PUB-02` and `XF-PUB-05`) in Rust without
looping short `acquire_xflock` calls (which would drop `state.unsettled_tokens`):

- Add `LockOptions::cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self` to Rust’s public
  API (useful to library callers running threads or signal handlers, not just the CLI).
- Check `flag.load(Ordering::Acquire)` before staging, before/after commit, and in bounded
  sleep slices (for example 25 ms slices during long poll sleeps).
- When cancelled, run the existing bounded rollback on `state.unsettled_tokens` and return
  `LockError::Cancelled { lock_path, message }`.

#### Exit-Code Contract

Uses `sysexits.h`-aligned wrapper codes so `xflock` errors never collide with ordinary
child exit codes (`0`, `1`, `2`) or POSIX exec/signal codes (`126`–`128+`):

| Code | Meaning | Subcommands |
| --- | --- | --- |
| `0` | Success: child exited `0` and clean release (`run`); token acquired (`acquire`); inspection completed (`inspect`); token retired (`release`). | all |
| `1` | Token not held (`released: false`); in `run`, `1` comes exclusively from `<COMMAND>`. | `release` |
| `2` | CLI usage error, invalid lock path or name (`XF-NAM-02`/`04`), invalid `--token` (`XF-TOK-01`), or invalid `--pid`. | all |
| `73` | `ForeignEntriesLeftoverError`: owner record was retired (lock released), but foreign entries remain in `<lock>/`. | `run` (when child exited `0`), `release` |
| `74` | Operational OS or filesystem error (`ParentNotFound`, `NotADirectory`, Linux FUSE `ENOTSUP`, `EACCES`, `ENOSPC`, `EIO`, target PID dead/unreadable/unsupported on `acquire --pid`, or release `OSError` when child exited `0`). | all |
| `75` | `LockTimeoutError` (contention, `-n`, or timeout; overridable via `-E`). | `run`, `acquire` |
| `76` | `LockLostError`: lock was already gone at release time (exclusivity may have been compromised). | `run` (when child exited `0`) |
| `126` | `<COMMAND>` found but not executable (`EACCES`, `EISDIR`, `ENOEXEC`; Windows `ERROR_BAD_EXE_FORMAT` / `ERROR_ACCESS_DENIED`). | `run` |
| `127` | `<COMMAND>` not found (`ENOENT`; Windows `ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`). | `run` |
| `128 + sig` | POSIX `<COMMAND>` terminated by signal `sig`, or wrapper interrupted during acquire. | `run`, `acquire` |
| `<C>` | Exact exit code of `<COMMAND>` when release succeeds (or when `C != 0` and release also fails; release diagnostic still goes to `stderr`). On Windows, pass through the child’s 32-bit `DWORD` exit status cleanly. | `run` |

`xflock inspect` exits `0` for `unlocked`, `empty`, `locked`, `unlisted`, `contended`, and
`invalid` (exiting non-zero only on usage `2` or operational/non-directory error `74`) so
diagnostics work cleanly under `set -e` and AI agent tool harnesses and discourage TOCTOU
`if xflock inspect ...` shell guards.

#### Structured JSON Output Contract (`--json` on `inspect`, `release`, and `acquire`)

Versioned (`"schema": "xflock-cli/v1"`), emitted on `stdout` (with human diagnostics on
`stderr`), identical keys across Python, Rust, and TypeScript. Keep `--json` strictly
structured data: omit redundant `token_utc` (already the first 23 characters of `token`)
and omit English prose `hint` (render human recovery hints only in text mode and `stderr`).
Encode non-UTF-8 Linux parent path bytes lossily with UTF-8 replacement (`U+FFFD`) in JSON
mode so serialization never crashes.

- **`xflock inspect --json <lock>`:**
  - On exit `0` (`unlocked`, `empty`, `locked`, `unlisted`, `contended`, `invalid`):
    ```json
    {
      "schema": "xflock-cli/v1",
      "command": "inspect",
      "lock_path": "/abs/path/state/index.lock",
      "status": "locked",
      "holder_state": "running",
      "token": "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n",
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
  - On exit `74` (for example `NotADirectoryError` or `EACCES`/`EIO`): emit valid JSON on
    `stdout` with `"status": "error"`, `"holder_state": null`, `"token": null`,
    `"owner": null`, `"foreign_entries": []`, `"detail": null`, and
    `"error": { "kind": "not_a_directory" | "io_error", "message": "..." }`, plus the
    diagnostic line on `stderr`.
- **`xflock release --json --token <tok> <lock>`:**
  - Always emits `"schema"`, `"command": "release"`, `"lock_path"`, `"token"`, `"released"`
    (`true` on exit `0` **and** exit `73`; `false` on exit `1` and `74`),
    `"foreign_entries"`, and `"error"` (`null` on exit `0` and `1`;
    `{ "kind": "foreign_entries_leftover" | "not_a_directory" | "io_error", "message": "..." }`
    on exit `73` and `74`).
- **`xflock acquire --pid <PID> --json <lock>`:**
  - Emits `"schema"`, `"command": "acquire"`, `"lock_path"`, `"pid"`, `"token"` (string on
    exit `0`, `null` otherwise), `"holder_state"` (on exit `75` timeout, else `null`),
    `"holder_token"` (on exit `75` timeout, else `null`), and `"error"` (`null` on exit
    `0`; structured `{ "kind": ..., "message": ... }` on exit `74` or `75`).
- On exit `2` (CLI argument usage or invalid syntax before execution), print standard usage
  or validation diagnostics to `stderr` without emitting partial JSON.

#### Signal, Process-Group, and Failure-Precedence Semantics for `xflock run`

1. **Wait for child before releasing:** On `SIGTERM`, `SIGHUP`, or `SIGINT`, never call
   `lock.release()` until `<COMMAND>` has exited. Releasing while the child still writes
   breaks mutual exclusion.
2. **Portable POSIX signal forwarding (zero `tcgetpgrp` fragility):** Keep `<COMMAND>` in
   the same process group so interactive TTY reads and Ctrl-Z work normally.
   - Always forward `SIGTERM` and `SIGHUP` to `<COMMAND>`.
   - For `SIGINT`, check portable, zero-unsafe TTY attachment (`sys.std*.isatty()` in
     Python, `std::io::IsTerminal` in Rust, `process.std*.isTTY` in Node): if any of
     stdin, stdout, or stderr is a TTY, wait for `<COMMAND>` without re-sending `SIGINT`
     (the terminal driver already signaled the foreground group); if none is a TTY,
     forward `SIGINT` to `<COMMAND>`. Document the edge cases (redirected interactive TTY
     or targeted `kill -INT <wrapper_pid>` inside a TTY) honestly.
   - If `<COMMAND>` catches `SIGINT` or `SIGTERM` and exits `0`, `xflock run` exits `0`
     (reflecting the child’s actual exit status).
3. **Acquire-phase interruption:** During contention polling before `<COMMAND>` spawns,
   `SIGINT` or `SIGTERM` aborts polling cleanly, runs `xflock`’s existing bounded rollback
   if a commit was in flight (`XF-PUB-02` and `XF-PUB-05`), and exits `128 + sig` without
   spawning `<COMMAND>`.
4. **Windows `CTRL_C_EVENT` without ignore inheritance:** Never use `signal.SIG_IGN` or
   `SetConsoleCtrlHandler(NULL, TRUE)` on Windows because Windows inherits the ignore
   flag into `<COMMAND>`, silently breaking child Ctrl-C. Instead, install a custom
   no-op/recording handler in the wrapper (`signal.signal(SIGINT, lambda *_: None)` in
   Python, `SetConsoleCtrlHandler(Some(handler), 1)` returning `1` in Rust,
   `process.on("SIGINT", () => {})` in Node) so the child receives `CTRL_C_EVENT` while
   the wrapper stays alive to wait and call `lock.release()`. Document that Windows has no
   graceful `SIGTERM` and `v0.2` does not attach Win32 Job Objects.
5. **Document the wrapper `SIGKILL` boundary:** Unlike `flock(1)` (where an inherited fd
   keeps the lock alive if the wrapper is `SIGKILL`ed), `SIGKILL`ing *only* the
   `xflock run` wrapper while `<COMMAND>` keeps running kills the PID recorded in
   `owner-<token>.json`, permitting a local contender to reclaim the lock while the
   orphaned child still writes. Document prominently: terminate via `SIGTERM`/`SIGINT` or
   signal the whole process group, never `SIGKILL` only the wrapper.
6. **Child versus release failure precedence:**
   - Child exits `0` and release fails → never exit `0`; print actionable `xflock:` message
     on `stderr` (naming `xflock release <path> --token <token>` on I/O error) and exit
     `76` (`LockLostError`), `73` (`ForeignEntriesLeftoverError`), or `74` (`OSError`).
   - Child exits `C != 0` and release fails → print the same `xflock:` diagnostic on
     `stderr` and preserve exit code `C` (matching `with xflock()` and `WithLockError::Body`).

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
- `LockOwner` (`@dataclass(frozen=True, slots=True)`: `format: str`, `token: str`,
  `host: str | None`, `pid: int`, `machine_id: str | None`, `boot_id: str | None`,
  `pidns: str | None`, `timens: str | None`, `start: int | None`)
- `LockInfo` (`@dataclass(frozen=True, slots=True)`: `lock_path: Path`,
  `status: LockStatus`, `holder_state: LockOwnerLiveness | None`, `owner: LockOwner | None`,
  `foreign_entries: tuple[str, ...]`, `detail: str | None`, plus `@property def token(self) -> str | None`)
- `inspect_xflock(lock_path: str | os.PathLike[str]) -> LockInfo`
- `is_valid_lock_name(name: str) -> bool`
- CLI entry points: `[project.scripts]` `xflock = "xflock._cli:main"` and `python -m xflock`
  (`python/src/xflock/__main__.py`).

#### Rust (`rust/src/lib.rs`)

Crate-root additions:

- `#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)] #[non_exhaustive] pub enum LockStatus { Unlocked, Empty, Locked, Unlisted, Contended, Invalid }`
  (with `as_str(&self) -> &'static str` and `Display`)
- `#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)] #[non_exhaustive] pub enum LockOwnerLiveness { Running, Dead, Unknown }`
  (with `as_str(&self) -> &'static str` and `Display`)
- `#[derive(Clone, Debug, Eq, PartialEq)] #[non_exhaustive] pub struct LockOwner { pub format: String, pub token: String, pub host: Option<String>, pub pid: u32, pub machine_id: Option<String>, pub boot_id: Option<String>, pub pidns: Option<String>, pub timens: Option<String>, pub start: Option<u64> }`
- `#[derive(Clone, Debug, Eq, PartialEq)] #[non_exhaustive] pub struct LockInfo { pub lock_path: PathBuf, pub status: LockStatus, pub holder_state: Option<LockOwnerLiveness>, pub owner: Option<LockOwner>, pub foreign_entries: Vec<String>, pub detail: Option<String> }`
  (with `pub fn token(&self) -> Option<&str>`)
- `LockOptions::cancel_flag(self, flag: Arc<AtomicBool>) -> Self` and
  `LockError::Cancelled { lock_path: PathBuf, message: String }`
- `pub fn inspect_xflock(lock_path: impl AsRef<Path>) -> Result<LockInfo, LockError>`
- `pub fn is_valid_lock_name(name: &str) -> bool`
- CLI binary target `[[bin]] name = "xflock"` (`rust/src/bin/xflock/main.rs` and private
  submodules), zero extra runtime crates (`Win32_System_Console` added to `windows-sys`).

#### TypeScript (`typescript/src/index.ts`)

Exports additions and clean `0.2.0` hierarchy:

- `export class XfLockError extends Error { readonly lockPath: string; }`
- `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError` (`readonly token: string`,
  `readonly entries: readonly string[]`), and `LockWrongProcessError` (`readonly token: string`,
  `readonly ownerPid: number`, `readonly currentPid: number`) all extending `XfLockError`
- `export type LockStatus = "unlocked" | "empty" | "locked" | "unlisted" | "contended" | "invalid"`
- `export type LockOwnerLiveness = "running" | "dead" | "unknown"`
- `export interface LockOwner { readonly format: string; readonly token: string; readonly host: string | null; readonly pid: number; readonly machineId: string | null; readonly bootId: string | null; readonly pidns: string | null; readonly timens: string | null; readonly start: number | null }`
- `export interface LockInfo { readonly lockPath: string; readonly status: LockStatus; readonly holderState: LockOwnerLiveness | null; readonly token: string | null; readonly owner: LockOwner | null; readonly foreignEntries: readonly string[]; readonly detail: string | null }`
- `export function inspectXflock(lockPath: string): Promise<LockInfo>`
- `export function inspectXflockSync(lockPath: string): LockInfo`
- `export function isValidLockName(name: string): boolean`
- CLI binary `"bin": { "xflock": "./dist/cli.mjs" }` built from `typescript/src/cli.ts`.

### Packaging, Linting, and Verification Gate Updates

Adding new exports, dotfile sidecar naming, and CLI binaries touches mechanically
enforced checks across the repository:

- **Python:**
  - Update `test_locking_is_zero_dependency_stdlib_only` and
    `test_module_layer_dag_boundaries` in `python/tests/test_xflock.py:242–345` for new
    exports and Layer 4 (`_cli.py`, `__main__.py`).
  - Update `conformance/test-mapping/test-mapping.json` for every new test added to
    `python/tests/test_xflock.py`.
  - Update `_PYTHON_SOURCES` in both `devtools/verify_release_plan.py:62` and
    `python/tests/test_verify_release_plan.py:94`, update `_inspect_python_wheel` to allow
    and exact-verify `<dist-info>/entry_points.txt`, update the negative `entry_points.txt`
    test (`test_verify_release_plan.py:891`), and update `devtools/verify_package.py:113–120`
    and `python/tests/test_verify_package.py` to smoke-test `xflock` and `python -m xflock`.
- **Rust:**
  - Update `_RUST_SOURCES` in both `devtools/verify_release_plan.py` and
    `python/tests/test_verify_release_plan.py:94–101` plus `REQUIRED_CRATE_RELPATHS` in
    `devtools/verify_rust_package.py` for `src/bin/xflock/*`.
  - Add `"Win32_System_Console"` to `windows-sys` features in `rust/Cargo.toml`; keep
    `ALLOWED_RUNTIME_CRATES` unchanged in `devtools/check_rust_cross_lint.py`.
  - Cover `src/bin/xflock/*` directly via Rust integration tests (`CARGO_BIN_EXE_xflock`)
    so `cargo llvm-cov --fail-under-lines 90` stays above 90%.
- **TypeScript:**
  - Configure `typescript/tsdown.config.mjs` with a separate CLI build entry (`dts: false`,
    external `./index.mjs`, `#!/usr/bin/env node` banner, `0o755` executable mode,
    build-time version `define`) so outputs stay deterministic (`dist/index.mjs`,
    `dist/index.d.mts`, `dist/cli.mjs`) with zero hashed chunks.
  - Update `typescript/eslint.config.mjs` DAG rules so `src/cli.ts` sits above Layer 3.
  - Update `_inspect_npm_tarball` in `devtools/verify_release_plan.py`,
    `test_verify_release_plan.py`, and `devtools/verify_ts_package.py` (verifying `0o755`
    mode and packaged `xflock` bin execution after `npm pack`).

## Implementation Plan

Three incremental phases, each sized as one clean, reviewable PR (or small stack):

### Phase 1: Core Ergonomics, Single-Dot Sidecars, Read-Only Inspection, and Docs (Python, Rust, TypeScript)

- [ ] Update `docs/xflock-spec.md` for single-dot dotfile sidecars (`.-<name[1:]>.locktmp/`
  under `XF-LAY-02`, optionally forbidding leading `..` in `XF-NAM-02`) and explicit
  read-only inspection invariants under Section 3.2 (`XF-INS-01`, `XF-INS-02`, `XF-INS-05`).
- [ ] Update sidecar derivation, Tier 1 vectors (`conformance/vectors/names_and_paths.json`
  and `conformance/vector-goldens.json`), Tier 2 `lock-name-rule` scenario, and 3-way
  fuzzer across Python, Rust, and TypeScript.
- [ ] Implement the clean `XfLockError` hierarchy (`LockTimeoutError`, `LockLostError`,
  `ForeignEntriesLeftoverError` with `token`, `LockWrongProcessError`) in Python and
  TypeScript, and add `LockOptions::cancel_flag` and `LockError::Cancelled` in Rust.
- [ ] Export `is_valid_lock_name` / `isValidLockName` across Python, Rust, and TypeScript
  (with TypeScript’s `typeof` runtime guard).
- [ ] Implement strictly read-only `inspect_xflock` / `inspectXflock` / `inspectXflockSync`
  across Python, Rust, and TypeScript (zero `rmdir`/`utime`/`mkdir`, read-only SMB
  recheck without `utime`, safe NFS `ESTALE` retry, `XF-INS-02` sole-owner and
  foreign-entries handling, `XF-INS-05` Linux SMB ban, `XF-NAM-05` skipped, nullable
  `LockOwner.host`, stored format tag, single-probe Layer 2 liveness).
- [ ] Add Tier 2 conformance scenarios (`conformance/scenarios/core_scenarios.json`),
  test-mapping entries, and native unit/fault tests for all new APIs.
- [ ] Update `README.md`, `docs/xflock-reference.md`, and `{python,rust,typescript}/README.md`
  for `.-<name[1:]>.locktmp/` dotfile sidecars, `XF-NAM-02` rules and bounded-key
  hash-suffix recipe, unified error handling, and `inspect_xflock` examples (passing
  `test_docs_and_workflows.py`).

### Phase 2: CLI Specification, Python Reference CLI, and Shared CLI Conformance Suite

- [ ] Document the CLI contract (`run`, `acquire --pid`, `inspect`, `release`, exit codes,
  `xflock-cli/v1` JSON schema, signal and `SIGKILL` boundaries) in `docs/xflock-cli.md`
  (linked from `README.md` and `docs/xflock-reference.md`).
- [ ] Implement target-PID owner-identity snapshotting (rejecting dead, zombie, unreadable,
  and cross-namespace PIDs; verifying `(pid, start)` before and after publish) and
  Python CLI (`python/src/xflock/_cli.py`, `__main__.py`, `[project.scripts]`).
- [ ] Build a language-neutral black-box CLI conformance suite under `conformance/cli/`
  covering `run` (contention, `-n`, `-w`, `-E 0`, exit-code forwarding, binary stdio pipe
  transparency, `SIGTERM`/`SIGINT` forwarding and child-wait-before-release, release
  failure precedence, `126`/`127`, FUSE `ENOTSUP`, Windows `CTRL_C_EVENT`),
  `acquire --pid` (live shell PID, dead/zombie/invalid PID rejection, PID-reuse safety,
  `--json` and bare-token text output), `inspect` (all 6 `LockStatus` states, `--json`
  success and exit `74` error schema, `XF-INS-02`, `XF-INS-05`, non-mutation), and
  `release` (ABA safety, `--token` validation, exit `0`/`1`/`73`, `--json`).
- [ ] Update Python wheel and release verifiers (`devtools/verify_release_plan.py`,
  `devtools/verify_package.py`, `python/tests/test_verify_release_plan.py`,
  `python/tests/test_verify_package.py`, `test_xflock.py` AST/DAG checks).

### Phase 3: Symmetric Rust and TypeScript CLIs, Packaging Gates, and v0.2.0 Docs

- [ ] Implement zero-dependency Rust CLI (`rust/src/bin/xflock/*`, target-PID snapshot,
  RFC 8259 JSON escaper, private POSIX/Win32 signal module using `LockOptions::cancel_flag`,
  `Win32_System_Console` feature) with direct Rust integration tests (`CARGO_BIN_EXE_xflock`,
  `cargo llvm-cov >= 90%`) and full `conformance/cli/` pass.
- [ ] Implement zero-dependency async TypeScript CLI (`typescript/src/cli.ts` →
  `dist/cli.mjs` via `tsdown`, `"bin"` in `package.json`, ESLint Layer 4 rule, honest
  Windows `ENOTSUP` for `acquire --pid`) and full `conformance/cli/` pass.
- [ ] Update Rust and TypeScript package/release verifiers (`verify_release_plan.py`,
  `verify_rust_package.py`, `verify_ts_package.py`, `Makefile`, `.github/workflows/ci.yml`)
  and wire `conformance/cli/` into `make conformance` and CI across Linux, macOS, and
  Windows.
- [ ] Update `README.md`, `docs/xflock-reference.md` (Operator Recovery), and package
  READMEs to lead with `uvx xflock`, `npx xflock`, and `cargo install xflock` examples,
  replacing legacy manual `ls` and `python -c` runbooks.

## Testing Strategy

- **Unit and fault tests (all 3 languages):**
  - `XfLockError` single-inheritance hierarchy, `isinstance`/`instanceof`, `token` on
    `ForeignEntriesLeftoverError`, `LockWrongProcessError`, and Python pickle round-trips.
  - `is_valid_lock_name` and single-dot dotfile sidecar naming (`.-<name[1:]>.locktmp/`)
    across Tier 1 vectors, hand-worked goldens, and 3-way differential fuzzing.
  - `inspect_xflock` strict non-mutation proofs (fault-injected `ENOENT`, `ESTALE`, and
    Linux SMB `ENOTDIR` recheck verifying zero `rmdir`, `utime`, `mkdir`, or `unlink`
    calls), all 5 `XF-INS-02` dirty-lock subcases, and `XF-INS-05` Linux SMB `statfs`
    refusal (verifying zero `listdir` or `open` calls).
  - Rust `LockOptions::cancel_flag` interruption during contention polling and mid-commit
    bounded rollback (`XF-PUB-02` and `XF-PUB-05`).
- **Tier 2 packaged conformance (`conformance/run_packaged_suite.py`):**
  - Scenarios for single-dot dotfile sidecars, `inspect_xflock`, `is_valid_lock_name`, and
    `XfLockError` across packaged Python, Rust, and TypeScript artifacts with zero
    unclassified parity diffs.
- **Language-neutral black-box CLI conformance (`conformance/cli/`):**
  - Run the exact same matrix against packaged Python (`xflock` and `python -m xflock`),
    Rust (`xflock`), and TypeScript (`dist/cli.mjs` / installed bin) on Linux, macOS, and
    Windows:
    - Cross-language CLI interop: Python `xflock run` and `acquire --pid` contending with
      Rust and TypeScript CLIs, inspected and recovered via each other’s `inspect` and
      `release`.
    - Binary stdout pipe transparency; all `xflock:` diagnostics on `stderr`.
    - Signal forwarding: `SIGTERM` sent to wrapper while child traps `SIGTERM` and sleeps
      before exiting—verify lock stays held until child exits, then releases cleanly; also
      verify child trapping `SIGINT` and exiting `0` produces wrapper exit `0`.
    - Non-UTF-8 Linux parent path with `inspect --json`.
- **Network-FS QA (`verify-network-fs.yml`):**
  - Run `inspect_xflock` and `xflock inspect` on live loopback Linux SMB 3.0 (proving
    `status = "unlisted"`, zero `utime` mutations, and zero hangs under concurrent
    contention) and live NFSv4.2/3.
- **Packaging and release gates:**
  - `make check`, `make conformance`, and `make verify-package`.

## Rollout Plan

1. Merge Phase 1, Phase 2, and (if included in `v0.2.0`) Phase 3 PRs sequentially to
   `main` with full CI (Linux, macOS, Windows, and network-FS) green on every PR.
2. Verify all three registries’ packaged artifacts offline via `make verify-package` and
   `devtools/verify_release_plan.py`.
3. Bump all manifests and `VERSION` to `0.2.0` via `devtools/set_version.py`, update
   `CHANGELOG.md` (explicitly documenting the clean `0.2.0` `XfLockError` and single-dot
   dotfile sidecar changes), and cut the synchronized release across PyPI, crates.io, npm,
   and GitHub Releases using the tokenless OIDC `release.yml` workflow documented in
   `docs/publishing.md`.
4. Close [Issue #24](https://github.com/jlevy/xflock/issues/24) referencing the `v0.2.0`
   release and summarizing the deliberate non-goals.

## Open Questions

1. **CLI rollout timing across `v0.2.0` and `v0.3.0`:**
   - *Option A (Python CLI first in `v0.2.0`, Rust and TypeScript CLIs in `v0.3.0`):* Ships
     Phase 1 (all 3 libraries and docs) and Phase 2 (Python `uvx xflock` CLI and shared
     `conformance/cli/` suite) in `v0.2.0` so real-world CLI usage validates flags, exit
     codes, and `xflock-cli/v1` JSON before writing the Rust and TypeScript CLI ports in
     `v0.3.0`.
   - *Option B (All 3 CLIs together in `v0.2.0`):* Ships Phases 1–3 together so `v0.2.0`
     has immediate 3-language CLI symmetry across `uvx`, `cargo install`, and `npx`.
2. **Disallow leading `..` in `XF-NAM-02` alongside the `.-<name[1:]>.locktmp/` sidecar fix:**
   - *Recommendation:* Reject lock names starting with `..` (for example `..foo.lock`) in
     `XF-NAM-02`, keeping standard single-dot Unix dotfiles (`.xflock`, `.settings.lock`)
     valid while preventing awkward `.-.foo.lock.locktmp/` sidecars.
   - *Alternative:* Keep `XF-NAM-02` unchanged and allow `..foo.lock` → `.-.foo.lock.locktmp/`.
3. **Deterministic `safe_lock_name(key)` helper (Issue #24 Item 2b):**
   - *Recommendation:* Export only `is_valid_lock_name(name)` in `v0.2.0` and document a
     short, collision-free `slug` and `sha256` recipe (with the bounded-key warning about
     persistent sidecar directories).
   - *Alternative:* Export a cross-language deterministic `safe_lock_name(key, suffix=".lock")`
     with conformance vectors if multiple polyglot callers need identical derived filenames.
4. **Behavior of `inspect_xflock` when `<lock>` is a regular file or symlink:**
   - *Recommendation:* Raise `NotADirectoryError` / `LockError::NotADirectory` / `ENOTDIR`
     in the library API (matching `XF-INS-01`, `acquire_xflock`, and `release_xflock`),
     with `xflock inspect` exiting `74` and emitting `"status": "error"` JSON in `--json`
     mode.
   - *Alternative:* Return `LockInfo(status="invalid", detail="not a directory")` so
     callers of `inspect_xflock` never catch `NotADirectoryError` separately.

## References

- [GitHub Issue #24](https://github.com/jlevy/xflock/issues/24): Post-v0.1.0 ergonomics
  feedback (`inspect` API and CLI, lock-name validation, shared exception base,
  `display_path`, double-dot sidecars, scoped liveness).
- [docs/xflock-spec.md](../../../xflock-spec.md): Normative protocol (`XF-LAY-02`,
  `XF-NAM-02`, `XF-NAM-04`, `XF-NAM-05`, `XF-INS-01` through `XF-INS-05`, `XF-RET-01`
  through `XF-RET-04`, `XF-LIV-01` through `XF-LIV-07`).
- [docs/xflock-reference.md](../../../xflock-reference.md): Design rationale, intentional
  omissions, and Operator Recovery runbook.
- [docs/development.md](../../../development.md): Five-tier conformance suite and Mode B
  spec and behavior change workflow.
- [docs/publishing.md](../../../publishing.md): Synchronized OIDC multi-channel release
  procedure.
- [plan-2026-12-24-cross-language-conformance-and-ports.md](../done/plan-2026-12-24-cross-language-conformance-and-ports.md):
  Completed v0.1 architecture and conformance plan.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
