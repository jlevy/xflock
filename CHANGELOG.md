# Changelog

All notable user-facing changes to `xflock` are documented here.
The repository version in [`VERSION`](VERSION) follows
[Semantic Versioning](https://semver.org/) and is shared across the Python, Rust, and
TypeScript packages.

## [Unreleased]

## [0.3.0] - 2026-12-30

Self-contained `f02` wire format, fail-fast container validation, offline container cleanup
(`clean_xflock` / `cleanXflock` / `xflock clean`), live-verified Windows SMB 3.1.1 support
(with macOS `smbfs` explicitly unsupported), and ergonomics across Python, Rust, and
TypeScript (`assert_owned`, `private`, context-managed `XfLock`, `holder_owner` /
`on_contention`, `LockNameError`, indefinite waits, `on_foreign_entries`, `cancel_event`,
and `release_command`).

### Breaking Changes

- **Self-contained `f02` wire format (non-rolling upgrade from `v0.1`/`v0.2` `f01`):**
  Every protocol artifact now lives inside one persistent container directory `<lock>/`
  marked by an immutable 0-byte `<lock>/.xflock-f02` file:
  - Active owner record: `<lock>/held/owner-<token>.json` with `"xflock": "f02"` (same-directory
    atomic publish `rename(<lock>/stage-<token>/, <lock>/held/)`).
  - Transient sidecars: `<lock>/stage-<token>/`, `<lock>/retire-<attempt_id>.json`,
    `<lock>/clean-<id>/`, and one-time initialization `<lock>/.init-<token>`.
  - Sibling `.<name>.locktmp/` directories are **no longer created or used**.
  - Idle `<lock>/` containers (containing only `.xflock-f02`) remain on disk after release
    so `<parent>` stays untouched after first use.
  - `f02` does **not** share locks with `f01` (`v0.1`/`v0.2`) callers and rejects `"f01"`
    owner records with `"unsupported lock format: f01"`. Off Linux SMB, pointing
    `f02` at an existing `f01` `<lock>/owner-<token>.json` directory or any non-empty
    unrelated directory fails fast with `InvalidLockContainerError`
    (`LockError::InvalidContainer` in Rust) carrying `reason="legacy_f01_lock"` (with
    `record_token`) or `reason="not_a_lock"`.

### Operational Trade-Offs vs `v0.2.x` (`f01`)

`f02` introduces zero known correctness regressions and strictly improves throughput,
parent-directory quiescence, Windows `MAX_PATH` headroom, and read-only `<parent>` support,
with five deliberate operational trade-offs inherent to the persistent-container layout:

- **Non-rolling cutover and rollback:** `f01` and `f02` cannot share a lock path
  concurrently; drain `v0.2.x` callers (and remove legacy sibling `.locktmp` directories on
  Linux SMB) before starting `v0.3.0`, and run `xflock clean` before rolling back to
  `v0.2.x`.
- **`test -d <lock>` no longer indicates held state:** Idle `<lock>/` containers stay on
  disk containing `.xflock-f02` so `<parent>` stays untouched; use `xflock inspect` /
  `inspect_xflock()` (or `test -d <lock>/held`) to check held state.
- **Offline cleanup via `clean_xflock()` / `xflock clean`:** Bare `rmdir <lock>` returns
  `ENOTEMPTY` because `.xflock-f02` stays inside `<lock>/`. If a crash leaves an orphan
  `stage-*`, `clean_xflock()` refuses with `reason="not_empty"` until one normal
  acquire-and-release cycle after the 1-hour expiry prunes it.
- **Sticky-parent multi-user restriction (`XF-PUB-08`):** Containers in POSIX sticky
  world-writable directories (such as `/tmp`) owned by another non-root UID fail with
  `PermissionError`; place cross-user locks in a dedicated group-writable non-sticky
  directory.
- **One-time init cost, faster steady state:** First creation of a brand-new lock path runs
  ~15–25 extra initialization syscalls once; steady-state hot-path acquires do zero
  `listdir`s and match or outperform `f01` (2.1× faster contended Windows NTFS,
  4.6×–28× faster crowded FAT/exFAT, and ~35×–50× fewer NFSv4 `<parent>` scan RPCs).

### Platform Support

- **Windows SMB 3.1.1 verified in CI:** Live loopback Windows Server 2025 UNC share tests
  now verify 3-language mutual exclusion and cross-language crash recovery.
- **macOS SMB (`smbfs`) explicitly unsupported:** Moved from unverified to unsupported
  after live loopback testing on macOS 26.7.3 against Samba 4.25.3 showed Apple’s `smbfs`
  kernel client deadlocking in permanent uninterruptible `U`-state sleep under concurrent
  multi-session lock contention.

### Known Issues

- **Linux 7.0+ NFSv4.1/v4.2 `SIGKILL` directory-delegation stalls
  ([#31](https://github.com/jlevy/xflock/issues/31)):** Pre-existing upstream Linux 7.0+
  client kernel bug in `_nfs4_proc_getattr()` (present on `v0.2.0`/`f01` and `v0.3.0`/`f02`
  alike; still unfixed through Linux 7.5-rc1).
  - **Scope:** Affects Linux 7.0+ clients mounting **NFSv4.1 or NFSv4.2** with default
    `nfsv4.directory_delegations=Y` when a contending process is killed with `SIGKILL`
    mid-`GET_DIR_DELEGATION` (observed in ~0.2% of continuous `SIGKILL` stress rounds: 6 of
    2,952 with delegations enabled, 0 of 1,566 disabled). Does **not** affect NFSv3, Linux
    kernels before 7.0, non-Linux clients, local disks, SMB, or normal process exits.
  - **Impact and workaround:** Stalls conflicting mutations inside `<lock>/` on
    `NFS4ERR_DELAY` for up to the server lease period plus recall grace (~90 s default,
    observed 103–119 s; blocks the Node.js event loop for synchronous `node:fs` calls in
    TypeScript). **Mutual exclusion is preserved (`overlaps=0`).** Set
    `nfsv4.directory_delegations=N` on affected Linux clients **before mounting** (never
    toggle at runtime while delegations are held). `f02` reduces cross-directory renames
    from 2 to 1 per cycle and stops mutating `<parent>`.

### Upgrading from `v0.2.x` to `v0.3.0`

Follow this cutover checklist for any deployment or repository upgrading from `v0.1.x` or
`v0.2.x` (`f01`):

1. **Stop `v0.1`/`v0.2` callers on shared lock paths (non-rolling cutover):** `f01` and
   `f02` cannot contend on the same lock path concurrently. Drain active jobs, ensure
   existing locks are released (check with `xflock inspect`), upgrade all peers sharing a
   lock path to `v0.3.0`, and restart. Off Linux SMB, if a stray `f01` lock remains on
   disk, `f02` fails fast with `InvalidLockContainerError(reason="legacy_f01_lock")`
   naming its token; clear it with `v0.2` `release_xflock` (or, once every `f01` caller
   has stopped, remove `<lock>/owner-<TOKEN>.json`, `<lock>/`, and its sibling
   `.locktmp` directory).
   - **Linux SMB (`cifs`/`smb3`) mounts:** Under `XF-INS-05`, `f02` never lists `<lock>/`
     on Linux SMB, so during first-time initialization it checks for legacy sibling
     `.<name>.locktmp/` (and `<name>.locktmp/` for dotfile lock names) directories via
     `lstat` only (ignoring any `.locktmp` directory that carries its own valid 0-byte
     `.xflock-f02` marker) and fails fast with
     `InvalidLockContainerError(reason="legacy_f01_lock")`. You **must** remove old
     sibling `.locktmp` directories after stopping all `v0.1`/`v0.2` callers before
     starting `v0.3.0` on Linux SMB—and because `f02` still cannot list `<lock>/` if the
     sibling `.locktmp` was removed while an `f01` lock remained held, verify on the
     server that no legacy `f01` `<lock>/owner-*.json` directories remain before cutover.
2. **Clean up legacy sibling `.<name>.locktmp/` directories:** `v0.3.0` never creates or
   deletes old `.<name>.locktmp/` (or `v0.1` `..<name>.locktmp/` / `v0.2` dotfile
   `<name>.locktmp/`) directories. Once all `v0.1`/`v0.2` callers have stopped, remove
   leftover idle `*.locktmp` directories safely (required before first `v0.3.0` acquire
   on Linux SMB).
3. **Audit error handling, permissions, `.gitignore`, watchers/backups, and helper scripts:**
   - **New fail-fast exception and CLI exit code (`InvalidLockContainerError` / exit `74`):**
     Callers that previously caught `LockTimeoutError` when pointing `xflock` at an
     unrelated non-empty directory now receive `InvalidLockContainerError` immediately
     (`LockError::InvalidContainer` in Rust; subclasses `XfLockError`, not
     `LockTimeoutError`), and `xflock run` exits `74` (`EX_IOERR`) instead of `75`
     (`EX_TEMPFAIL`).
   - **POSIX sticky-parent ownership check (`XF-PUB-08`, e.g., `/tmp`):** Multi-user
     workflows placing shared locks directly in a sticky world-writable directory (`1777`)
     where user B acquires a container created by user A now fail immediately with
     `PermissionError` (`EACCES`). Use a shared non-sticky group directory (such as mode
     `2770`) for cross-user locks.
   - **Ignore rules, file watchers, and backup/sync exclusions:** Rules targeting
     `*.locktmp/` or `.*.locktmp/` are no longer needed for `v0.3.0` (only `*.lock/` is
     required). Watchers or sync/backup tools that previously filtered `.<name>.locktmp/`
     should note that `.xflock-f02`, `.init-<token>`, `held/`, `stage-<token>/`,
     `retire-<attempt_id>.json`, and `clean-<id>/` now live inside `<lock>/` (and
     `<lock>/` stays permanently on disk while idle).
   - **Shell/monitoring scripts checking lock state:** Because `<lock>/` persists while idle
     with `.xflock-f02`, `test -d <lock>` or `Path(lock_path).exists()` no longer indicates
     that a lock is held. Use `xflock inspect <lock>` (or `inspect_xflock` / `inspectXflock`)
     instead.
   - **CLI JSON and legacy `f01` recovery:** `xflock inspect --json` adds
     `"legacy_f01_lock"` to `invalid_reason` (with `record_token` set to the `f01`
     filename token). `v0.3.0` `release_xflock` / `xflock release` only retires `f02`
     `<lock>/held/owner-<token>.json` records and raises
     `InvalidLockContainerError(reason="legacy_f01_lock")` (CLI exit `74`, JSON
     `error.kind="invalid_container"`) when pointed at a legacy `f01`
     `<lock>/owner-<token>.json` record; stop all `f01` peers and either release with
     `v0.2` or remove the stopped `<lock>/` and its sibling `.locktmp` directory.
   - **Scripts inspecting owner records or temp files directly:** Owner records moved from
     `<lock>/owner-<token>.json` to `<lock>/held/owner-<token>.json`, and staging/retire
     files moved from `.<name>.locktmp/` into `<lock>/`. Prefer `inspect_xflock`,
     `release_xflock`, and `clean_xflock` over direct filesystem access.
   - **Custom offline cleanup scripts:** Replace `rm -rf <lock> .<name>.locktmp` on retired
     lock paths with `xflock clean <lock>` or `clean_xflock(lock_path)` (`cleanXflock` in
     TypeScript), which refuses active, non-empty, unmarked, or legacy `f01` directories.
   - **Lock-name filters and error hierarchy:** `is_valid_lock_name()` / `isValidLockName()`
     no longer reject names ending in `.locktmp` (for example, `foo.locktmp` is now valid
     under `XF-NAM-02`). In Python, `LockNameError` subclasses both `XfLockError` and
     `ValueError` so existing `except ValueError:` handlers keep working (TypeScript
     continues to throw `RangeError` for invalid lock names; Rust returns
     `LockError::InvalidInput`).
   - **TypeScript `timeoutMs: null` semantics:** Previously, passing `timeoutMs: null` in
     TypeScript fell through (`options?.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS`) to the 30 s
     default; it now waits indefinitely. Synchronous `acquireXflockSync` / `withXflockSync`
     with `timeoutMs: null` block the JS thread with `Atomics.wait`, so external timers and
     `AbortSignal.timeout()` cannot fire during waits (use async `acquireXflock` /
     `withXflock` for externally cancellable indefinite waits).

#### Rolling Back to `v0.2.x`

If you need to roll back a deployment from `v0.3.0` (`f02`) to `v0.2.x` (`f01`):

1. Stop every `v0.3.0` caller sharing the lock path and confirm no lock is held.
2. Run `xflock clean <LOCK_PATH>` (or `clean_xflock(lock_path)`) on every idle `f02`
   container directory so `<lock>/.xflock-f02` and `<lock>/` are removed. If an idle `f02`
   container remains on disk, `v0.2.x` treats `<lock>/` as an occupied foreign directory
   and times out with `"this is not a valid xflock lock"`.
3. Start the `v0.2.x` callers.

### Features

- **Offline container cleanup (`clean_xflock`, `cleanXflock`, `cleanXflockSync`, `xflock clean`):**
  Safely removes an unused, idle `f02` container directory after verifying `.xflock-f02` is
  its sole entry; refuses active, non-empty (`reason="not_empty"`), unmarked
  (`reason="not_a_lock"`), or legacy `f01` (`reason="legacy_f01_lock"`) directories without
  removing `.xflock-f02`.
- **Fail-fast container validation and POSIX sticky-parent ownership (`XF-LAY-06`, `XF-PUB-08`):**
  Added `InvalidLockContainerError` (Python and TypeScript) and `LockError::InvalidContainer`
  (Rust) with structured reasons (`legacy_f01_lock`, `not_a_lock`, `not_empty`). On POSIX
  sticky world-writable parents (such as `/tmp`), `acquire` verifies
  `lstat(<lock>).st_uid in {geteuid(), stat(<parent>).st_uid}` before writing inside `<lock>/`.
- **Linux SMB zero-listing compliance (`XF-INS-05`, `XF-PRN-04`):** On Linux SMB
  (`cifs`/`smb3`) mounts, one-time container initialization creates `.xflock-f02` directly
  via `O_CREAT | O_EXCL | O_NOFOLLOW`, inspection skips listing `<lock>/` and
  `<lock>/held/`, and post-commit pruning skips `<lock>/`—performing zero `listdir` calls
  across the entire acquire/inspect/release lifecycle.
- **Release, cancellation, ownership checks, and ergonomics:**
  - Point-in-time server-validated pre-publish ownership checks via `XfLock.assert_owned()`
    (`assertOwned()` / `assertOwnedSync()` in TypeScript; not a storage-enforced fencing
    token) and public `XfLock.is_acquiring_process()` (`isAcquiringProcess()` in
    TypeScript) across Python, Rust, and TypeScript—checking process/fork identity, release
    state, non-blocking `O_NOFOLLOW` regular-file status, and server timestamp revalidation
    (`futimens`/`SETATTR` on POSIX, `utimensat` without opening on Linux SMB per
    `XF-INS-05`, Win32 `SetFileTime` on Windows; failing closed on remote/unverified mounts
    if timestamp revalidation is unsupported or denied).
  - Owner-only POSIX modes via `private=True` (Python), `LockOptions::private(true)`
    (Rust), `private: true` (TypeScript), and `xflock run --private` (CLI), creating
    newly created parent directories (`make_parents`), `<lock>/`, `<lock>/held/`, and
    protocol files atomically at `0o700` / `0o600` without `chmod`ing existing directories.
  - Context-managed `XfLock` in Python (`with lease:`) matching `xflock()`’s exact
    release contract for split acquire/release error mapping (TypeScript already supports
    `using` / `await using` and Rust provides `Drop` / `with_xflock`).
  - Structured `holder_owner` (`LockOwner`) on `LockTimeoutError` / `LockError::Timeout`
    (`holderOwner` in TypeScript) across all three languages, plus one-shot
    `on_contention` / `onContention` callbacks in Python and TypeScript invoked right
    before the first contention sleep without extra disk I/O.
  - `LockNameError(XfLockError, ValueError)` in Python for `XF-NAM-02` / `XF-NAM-04`
    validation failures, caught by both `except XfLockError:` and `except ValueError:`.
  - Indefinite contention waits via `timeout=None` (Python, honoring `cancel_event`),
    `LockOptions::no_timeout()` (Rust; loop with a finite timeout for cancellable waits),
    and `timeoutMs: null` (TypeScript; async API honors `AbortSignal`, while sync API blocks
    the JS thread via `Atomics.wait`).
  - `on_foreign_entries: Literal["raise", "warn"] = "raise"` on Python `xflock()` and
    `XfLock.release()`; `onForeignEntries` callback on TypeScript `XfLock.release()`,
    `releaseSync()`, `withXflock()`, and `withXflockSync()`.
  - Cooperative cancellation via `cancel_event: threading.Event | None = None` and
    `LockCancelledError` on Python `acquire_xflock()` and `xflock()`.
  - Shell-safe CLI recovery command helpers: `format_release_command()`,
    `XfLock.release_command()`, and `LockInfo.release_command()` in Python.

### Fixes

- **Persisted per-handle `retire_attempt_id`:** `XfLock` handles persist one
  `retire_attempt_id` across retries of `release()` across Python, Rust, and TypeScript so
  retrying after a lost rename reply and transient unreadable receipt reconciles its own
  `retire-<attempt_id>.json` instead of reporting false lock loss.
- **Server-clock prune age anchoring on TypeScript and Windows:** `maybePruneExpiredSidecarsGen`
  in TypeScript (all platforms) and `maybe_prune_expired_sidecars` in Python and Rust on
  Windows lazily probe the filesystem clock when pruning candidates exist rather than
  anchoring on client-clock `lutimesSync`/`SetFileTime` timestamps on `owner-<token>.json`,
  eliminating client/server clock-skew pruning hazards on NFS and Windows SMB.
- **Linux NFSv4 `EREMOTEIO` retry:** Bounded retry (up to 3 attempts) on transient Linux
  NFSv4 `EREMOTEIO` during retirement even after a slow RPC exceeds the 1 s local retry cap.
- **Linux 7.0 `cifs.ko` transient `ENOTDIR` recheck window:** Raised
  `SMB_NOT_A_DIR_RECHECK_S` from `2.0 s` to `4.0 s` across Python, Rust, and TypeScript to
  cover back-to-back `cifs.ko` `bogus file nlink value 0` cache-refresh intervals.

### Documentation

- **First-principles protocol design guide (`docs/xflock-design.md`):** Added a standalone
  first-principles derivation of the protocol from six named physical filesystem constraints
  (`PC1`–`PC6`), walking through seven design forks and the `f02` container layout.
- **Current `f02` documentation refresh:** Updated `docs/xflock-spec.md`,
  `docs/xflock-reference.md` (including explicit `LOCK_SH`/`pass_fds` non-goals, NFS
  `poll_interval` guidance, and a safe legacy 0-byte `fcntl.flock` migration recipe),
  `docs/xflock-cli.md`, `docs/xflock-notes.md`, `docs/network-fs-qa.md`,
  `conformance/fs-policy-matrix.md`, and package READMEs for `f02`.

## [0.2.0] - 2026-12-28

Ergonomics, read-only inspection, single-dot dotfile sidecars, and standalone Python CLI
release across Python, Rust, and TypeScript. The `f01` owner record format is unchanged.

### Features

- **Standalone zero-dependency Python CLI (`xflock`, `uvx xflock`, `python -P -m xflock`):**
  Added `xflock run`, `xflock inspect`, and `xflock release` with `sysexits.h`-aligned exit
  codes (`64`, `73`–`76`, `126`, `127`), structured `xflock-cli/v1` JSON output, strict
  numeric option validation, four-phase POSIX signal forwarding and Wait and Cooperative
  Exit (WCE), direct child execution (`shell=False`, `close_fds=False`), and Windows batch
  and unsigned crash-code handling (`docs/xflock-cli.md`), verified by a cross-platform
  black-box CLI conformance suite (`conformance/cli/`).
- **Strictly read-only lock inspection across all three languages:** Exported
  `inspect_xflock` in Python and Rust and `inspectXflock` / `inspectXflockSync` in
  TypeScript, returning `LockInfo` (`status`, `holder_state`, `invalid_reason`, `owner`,
  `token`, `record_token`, capped Unicode-scalar-sorted `foreign_entries`, and `detail`)
  without creating sidecars, modifying timestamps, or reclaiming locks (respecting
  `XF-INS-05` on Linux SMB and skipping `XF-NAM-05` for operator inspection on FUSE mounts).
- **Public lock-name validation across all three languages:** Exported
  `is_valid_lock_name` in Python and Rust and `isValidLockName` in TypeScript to validate
  candidate lock filenames against `XF-NAM-02`.
- **Single-dot sidecar naming for dotfile locks (`XF-LAY-02`):** Dotfile lock names
  starting with `.` now use `<parent>/<name>.locktmp/` (for example, `.settings.lock` uses
  `.settings.lock.locktmp/` instead of `..settings.lock.locktmp/`), while ordinary names
  continue to use `<parent>/.<name>.locktmp/`.

### Breaking Changes

- **Unified `XfLockError` exception hierarchy (Python and TypeScript):** Added
  `XfLockError` (`lock_path` / `lockPath`) as the single base class for `LockTimeoutError`,
  `LockLostError`, `ForeignEntriesLeftoverError` (now also carrying `token`), and
  `LockWrongProcessError` (`lock_path`, `token`, `owner_pid`, `current_pid`). In Python,
  `ForeignEntriesLeftoverError` no longer subclasses `OSError` and `LockWrongProcessError`
  no longer subclasses `RuntimeError`; catch `(XfLockError, OSError)` in code that handles
  both protocol and filesystem errors.
- **Dotfile lock sidecar migration:** When upgrading an existing dotfile lock from `v0.1.x`
  (which created `..<name>.locktmp/`), wait until all callers are stopped and the lock is
  released, then remove the old empty `..<name>.locktmp/` directory. Avoid using
  confusingly similar lock names in the same directory (such as `foo.lock` and `.foo.lock`
  at once, which share `.foo.lock.locktmp/`).

### Documentation

- **CLI reference and streamlined guides:** Added `docs/xflock-cli.md`, updated Operator
  Recovery in `docs/xflock-reference.md` to lead with `xflock inspect` and `xflock release`,
  documented safe lock-name construction and unified error handling across package READMEs,
  and stated the pure-Node Windows Win32 FFI boundary concisely in `README.md` and
  `typescript/README.md`.

## [0.1.1] - 2026-12-27

Patch release validating end-to-end tokenless OIDC Trusted Publishing across PyPI,
crates.io, and npm and updating release documentation. No protocol, API, or runtime
behavior changes from `0.1.0`.

### Documentation

- **Steady-state publishing runbook:** Updated `docs/publishing.md` and `AGENTS.md` to
  document the live `release` GitHub Environment, `Protect release tags` ruleset,
  tokenless OIDC Trusted Publishing across all three registries, and post-`v0.1.0`
  release verification.

## [0.1.0] - 2026-12-27

Initial multi-language release implementing the normative `xflock` wire protocol
across Python, Rust, and TypeScript.

### Features

- **Normative `xflock` directory mutex protocol:** Cross-platform, `flock`-free
  advisory file locking safe across local disks (also in VMs and containers), SMB,
  FAT/exFAT, and default-option NFSv3/v4, using staged `owner-<token>.json` commits,
  token-named ABA-safe retirement, bounded sidecar pruning, and fail-closed local
  dead-owner reclamation.
- **Python package (`xflock`, Python 3.11 or newer):** Zero-dependency standard-library
  implementation providing `xflock`, `acquire_xflock`, `release_xflock`, `XfLock`,
  `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError`, and
  `LockHolderState`.
- **Rust crate (`xflock`, Edition 2024, MSRV 1.85):** Native library with minimal OS
  bindings (`libc` on Unix, narrow `windows-sys` features on Windows) providing
  `with_xflock`, `acquire_xflock`, `release_xflock`, `XfLock` with a `release` that can be
  tried again and a panic-safe `Drop`, `LockOptions`, and typed `LockError` and
  `WithLockError`.
- **TypeScript package (`xflock`, Node.js 20 or newer):** Zero-dependency ESM package
  with `.d.mts` declarations, an asynchronous API
  that yields to the event loop between polls and accepts an `AbortSignal`, and
  `Symbol.dispose` and `Symbol.asyncDispose` support, providing `withXflock`,
  `withXflockSync`, `acquireXflock`, `acquireXflockSync`, `releaseXflock`,
  `releaseXflockSync`, `XfLock`, `LockTimeoutError`, `LockLostError`, and
  `ForeignEntriesLeftoverError`.
- **Cross-language interoperability:** Python, Rust, and TypeScript processes contend
  safely on shared lock directories, support cross-language operator release by token,
  and reclaim proven-dead local holders across languages. The owner record is one flat JSON
  object with a self-descriptive format tag (`"f01"`), and every format reads the records
  of earlier ones.

### Known Limits

- **Hidden directory:** One empty directory, `.<name>.locktmp/`, stays next to each lock.
  You may delete it when no process uses the lock.
- **Lock names:** The last component of a lock path is up to 128 ASCII letters, digits, `_`,
  `-`, and `.`, not starting with `-`, not ending with `.` or `.locktmp`, and not a Windows
  device name such as `NUL`.
- **SMB mounts on Linux:** The lock of a dead holder is not reclaimed automatically, and a
  timeout names no holder, because listing `<lock>/` or opening a record in it can hang
  the client kernel. An operator releases the lock by its token; automatic reclaim there is
  planned.
- **Unsupported filesystems:** FUSE mounts, closed or unverified host-to-VM/container
  folder shares (including `virtiofs` in `v0.1`), `9p` (`v9fs`, including WSL2 `/mnt/c`),
  NFS `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquiring a lock on a `FUSE_SUPER_MAGIC` mount (including
  `virtiofs`) fails with `ENOTSUP` (`Unsupported` in Rust) as a best-effort guardrail;
  other platforms and unsupported mount types are not refused automatically. Local
  block-device disks and named volumes inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Windows paths:** `C:name`, `\name`, and a drive that is not a letter are refused.
- **TypeScript on Windows:** Never reclaims the lock of a dead holder, and two concurrent
  releases of one lock can both report success. A file or link that another program creates
  at the lock path during an acquire can be replaced by the lock.
- **TypeScript paths:** Cannot name a lock below a directory whose name is not valid UTF-8,
  and refuses a relative lock path if the working directory has such a name.
- **Python on Windows:** Paths longer than 260 characters need the system setting
  `LongPathsEnabled` or a `\\?\` path.

See the [TypeScript README](typescript/README.md#platform-and-implementation-notes) and the
[policy matrix](conformance/fs-policy-matrix.md) for details.

### Documentation

- **Protocol and operations documentation:** Added the normative `xflock` wire
  specification (`docs/xflock-spec.md`), design rationale and operational boundaries
  (`docs/xflock-reference.md`), implementation notes (`docs/xflock-notes.md`),
  network-filesystem QA runbook (`docs/network-fs-qa.md`), and release publishing guide
  (`docs/publishing.md`).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
