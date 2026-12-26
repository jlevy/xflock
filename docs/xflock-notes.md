# xflock Implementation Notes

> **Non-Normative:** Living supplemental implementation notes, verification records,
> and per-language port traps. Normative wire behavior lives solely in
> [`xflock-spec.md`](xflock-spec.md), and design rationale, operational boundaries, and
> operator recovery live in [`xflock-reference.md`](xflock-reference.md).

## CPython Reference Implementation Notes (`xflock.locking`)

Implementation choices, verification records, and the public API of the
[`xflock.locking`](../python/src/xflock/locking.py) CPython reference implementation.

### Default Durability (`fsync=True`)

`xflock()` and `acquire_xflock()` default to `fsync=True` (with `fsync=False` as
an explicit opt-out), unlike typical atomic-write helpers that default to `fsync=False`:

- **Why `xflock` defaults to `fsync=True`:** Overwriting an *existing* file via rename
  triggers ext4’s `auto_da_alloc` implicit data flush; even if a data file were lost,
  only that file is affected.
  `xflock` renames a staging directory onto a *non-existent* `<lock>` path, which
  does not trigger `auto_da_alloc`. In loopback ext4 power-cut experiments with
  `fsync=False`, holds aged 6–36 seconds left a 0-byte `owner-<token>.json` on disk that
  failed closed forever as `"invalid"`, disabling earlier-boot recovery for every
  contender. With `fsync=True`, every sampled power cut left either an absent lock or a
  complete, automatically reclaimable record.
- **Cost and flush mechanics:** The flush costs ~0.9–2 ms paid **once per acquisition**
  (not once per poll).
  On POSIX, `xflock` calls `os.fsync()` on `owner-<token>.json`, detaches the fd before
  `close()` so NFS close-time flush errors are never masked, and calls `os.fsync()` on
  `stage-<token>/`. On Windows, it calls Win32 `FlushFileBuffers` via `ctypes`,
  falling back to `_commit()` only if `ctypes` is unavailable.
  Only unsupported-operation errnos (`EINVAL`, `ENOTSUP`, `EOPNOTSUPP`, `ENOSYS`,
  `EISDIR` on POSIX; `ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED` on Windows) are
  suppressed; real errors (`EIO`, `ESTALE`, `EACCES`, `EMFILE`) propagate.

### Single Path-Based Implementation and Handle Design

Because every mutation in `xflock/v1.0` targets an explicit `owner-<token>.json`
filename, `xflock.locking` uses one path-based implementation rather than parallel
pinned-directory-fd and path-based layers:

- **POSIX:** `lstat` checks plus `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (refusing
  `ELOOP`, FreeBSD `EMLINK`, and NetBSD `EFTYPE`) and `S_ISREG` verification before
  reading files.
- **Windows:** `lstat` checks (`S_ISLNK`, `st_reparse_tag`,
  `FILE_ATTRIBUTE_REPARSE_POINT`) plus Win32 `CreateFileW` with
  `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`,
  `FILE_FLAG_OPEN_REPARSE_POINT`, and `FILE_FLAG_BACKUP_SEMANTICS`, verifying
  `GetFileInformationByHandle` on the open handle to reject reparse points and
  directories.
- **Minimal public handle:** `XfLock` exposes only `lock_path`, `token`, `released`,
  and `release()` publicly; it does not expose or bind `(st_dev, st_ino)` or `pid`.

### Runtime Behavior, Performance, and Ownership

- **I/O error classification:** Inspection distinguishes filesystem I/O failures (such
  as `EMFILE` or `EIO`) from invalid on-disk content, surfacing `LockTimeoutError` with
  `holder_state="unknown"` and the observed errno rather than `"invalid"`.
- **Empty-directory retry pacing:** When an empty `<lock>/` cannot be removed by
  `os.rmdir()` (such as an empty mount point or a Windows/SMB open handle), waiters
  sleep for the jittered poll interval instead of spinning at 100% CPU, retrying
  immediately only after `os.rmdir()` succeeds.
- **Prune throttling:** Post-acquisition sidecar pruning runs at most once per
  `retention_s / 4` per lock path per process, is skipped for `timeout=0`, and processes
  at most 64 expired candidates per pass so crash leftovers do not slow steady-state
  acquisitions.
- **Per-fork cached owner identity:** Truly process-constant identity fields (`boot_id`,
  `pidns`, `timens`, and own start metadata) are cached per fork generation, while
  `host` (via live `os.uname().nodename` / `socket.gethostname()`, bypassing Python’s
  cached `platform.node()`) and `machine_id` are read live on each acquire/reclaim probe
  so processes running across a VM snapshot restore or hostname change immediately pick
  up rotated identities.
  Linux liveness compares `start_ticks` before reading `/proc/stat` `btime`, avoiding
  repeated `/proc` scans on every contention poll.
- **Windows liveness (`SYNCHRONIZE`):** `OpenProcess` requests
  `PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE` first (falling back to
  `PROCESS_QUERY_LIMITED_INFORMATION` on `ERROR_ACCESS_DENIED`), checking
  `WaitForSingleObject(handle, 0) == WAIT_OBJECT_0` before `GetExitCodeProcess` so an
  exited process returning exit code `259` (`STILL_ACTIVE`) while another handle stays
  open is accurately detected as dead.
- **Parameter validation and jitter:** `timeout` and `poll_interval` reject `bool`,
  non-finite, negative, or `> threading.TIMEOUT_MAX` values with `ValueError`. Backoff
  sleeps `poll_interval × U(0.5, 1.5)` capped at remaining time using a local/CSPRNG
  jitter source that does not mutate global `random` state.
- **Process, thread, fork, and signal ownership:**
  - Per-path retirement is serialized in-process by a reentrant `threading.RLock`. Each
    `XfLock` also guards its own release state with a reentrant `threading.RLock`, so
    calling `lock.release()` early inside `with xflock(...) as lock:`—or from a
    same-thread signal handler—completes without deadlocking and skips duplicate release
    on `with`-block exit without raising a spurious `LockLostError`.
  - Fork safety combines `os.register_at_fork(after_in_child=...)` (rotating an internal
    fork-generation token and resetting per-path `RLock`s) with an `os.getpid()` check
    (guarding against native C `fork()` calls that bypass Python at-fork hooks).
    Inherited handles fail in forked children (`XfLock.release()` raises
    `RuntimeError`; exiting `with xflock()` is a no-op) even when a PID-1 process
    forks into a new PID namespace where the child also has PID 1.
  - Normal `with` exit raises `LockLostError` if release returns `False` and propagates
    `OSError`, annotated (`exc.add_note(...)`) with `token` and `release_xflock(...)`.
    If the block raised, release loss or failure is logged as a warning, and a failure is
    annotated the same way on the propagating exception.
    Nested acquire of the same path times out with `holder_state == "running"`.
  - Release raises `ForeignEntriesLeftoverError` (an `OSError`) if it retired the record
    but foreign entries kept it from removing `<lock>`. The handle is then released, so no
    note suggests `release_xflock(...)`. If the block raised, the note on its exception
    says that the lock is released and which entries remain.
- **Standard library only and pickling:** `import xflock` works without `_ctypes`.
  `ctypes` and the UTF-8 codec are loaded with the package and never inside a lock
  operation, because a fork during another thread’s import would hang the child at its
  next import. macOS `libc.gethostuuid` declares explicit `argtypes` and `restype`.
  `LockTimeoutError` and `LockLostError` inherit from `RuntimeError` (not `OSError`).
  They and `ForeignEntriesLeftoverError` implement `__reduce__` so attributes survive
  `multiprocessing` and `concurrent.futures`.
- **Network-mount dentry and Linux CIFS/SMB 3.0 resilience:**
  - On default-caching Linux NFSv3/v4.2 (`acdirmin` is 30 s), `_ensure_locktmp_dir()`,
    `_prepare_stage_dir()`, `_retire_lock()`, and `_reconcile_lost_rename()` revalidate
    the parent directory (`os.listdir`) on transient `ENOENT`/`ESTALE`, purge stuck
    stale `.locktmp/` positive dentries via `os.rmdir` on `ESTALE`, and fall back to
    token-safe direct `unlink` if `.locktmp/` remains `ESTALE` during release.
  - On Linux 7.0, NFSv4 directory delegations let a client keep a stale entry for
    `.locktmp/` or `<lock>` after another mount of the same export on the same host
    replaced it, for as long as the delegation lasts.
    Using a stale `.locktmp/` fails with `ENOENT` although `mkdir` returns `EEXIST`; a
    stale `<lock>` reads as absent, empty, or `ESTALE` although the publish `rename`
    finds it taken. Listing the parent does not clear this.
    Setting the timestamp of the entry and of its parent does, so the library does that
    after such a contradiction.
  - On Linux `cifs.ko` mounts (`SMB_SUPER_MAGIC`, `CIFS_SUPER_MAGIC`,
    `SMB2_SUPER_MAGIC`), transient `EIO` (`STATUS_SHARING_VIOLATION`) and `ENOTDIR`
    contended rename collisions are retried (a symlink fails at once, and a real regular
    file after about 2 s; if the timeout ends first, `acquire` raises `LockTimeoutError`,
    because the answer may be wrong); release retries a refused
    retire rename for up to 60 s, or until the acquire deadline when it reclaims a dead
    holder’s lock, and does not unlink the record in place; mid-inspection
    synthetic `st_ino` shifts (`noserverino` or `cifs_autodisable_serverino`) never trigger
    spurious `LockLostError`; and ephemeral Linux CIFS `.__smb*` silly-rename
    placeholders are ignored during inspection and release cleanup.
  - The Linux SMB client can leak a server handle when a process is killed while it opens
    a file: `smb2_handle_cancelled_mid()` looks up the tree ID in the reply header, which
    an asynchronous reply does not carry, so it never sends the close.
    The handle stays open until the share is unmounted.
    An in-place `unlink` of a record with such a handle stays pending inside `<lock>` and
    blocks the lock for good, while a rename succeeds once the server gives up on the
    handle (35 s on Samba).
    An open record can also refuse that rename (`EIO`).
    On these mounts, each process therefore remembers a valid record after reading it, and a
    waiter with a timeout of 2 s or more does not read the record of a holder that it first
    saw less than 2 s ago, unless its deadline has passed.
    Recovering a lock whose holder just died can take 2 s longer as a result.
    With `timeout=0`, recovery tries the rename only once, so a refusal ends the attempt.
  - The Linux SMB client can also keep a phantom `.locktmp/` that is gone on the server, if
    it looked the directory up while another client deleted it.
    `mkdir` then returns `EEXIST`, and using the directory fails with `ENOENT`, with no time
    limit.
    After repeated failures the library renames a new `.locktmp-<token>/` onto it,
    which clears the phantom.
    A process killed between those two calls leaves that empty directory behind.

### Verification Boundary

- **Local OS CI (`ci.yml`):** Linux (ext4; Python 3.11–3.15), macOS (APFS), and Windows
  (NTFS). [`python/tests/test_xflock.py`](../python/tests/test_xflock.py) runs
  multi-thread and multi-process counter oracles, real dead-owner reclaim, real Linux
  PID namespaces via `unshare` (`XFLOCK_REQUIRE_NAMESPACE_TESTS=1`), independent
  machine-ID cross-checks (`/etc/machine-id`, `ioreg`, `reg query`), fork-into-new-PID-1
  ownership checks, and deterministic fault-injection replays (lost NFSv3 `RENAME`,
  `ESTALE`, stale directory views, one wrong answer at each release step, `.locktmp`
  vanish races, empty-`<lock>` races, Linux SMB
  `EIO`/`ENOTDIR`/`.__smb*`/synthetic-`st_ino` shifts, NFS close-time flush errors,
  post-commit interrupts).
  Time namespaces are tested with synthetic values only.
- **Live-executed network-filesystem CI (`verify-network-fs.yml`):** Runs on PRs
  touching lock or harness files, on a weekly schedule, and as a pre-release gate in
  `publish.yml` without slowing down everyday `ci.yml` runs.
  On Ubuntu 24.04 against real Linux kernel `nfsd` and Samba 4.19,
  [`devtools/verify_network_fs.py`](../devtools/verify_network_fs.py) verifies five live
  mounts with distinct kernel superblocks:
  - **Default-option NFSv4.2** across two client caches (`nosharecache`; one host, so
    the server sees a single NFSv4 client; default `acdirmin`/`acregmin`—*not*
    `noac`): negative broken-lock probe, multi-process `CLOCK_MONOTONIC` overlap oracle
    (`160/160` holds, `0` overlaps), `SIGKILL` crash-recovery stress (`350+` holds,
    `45+` kills, `0` overlaps, ~7–8 ms recovery), non-local Q3 / foreign-sibling Q5 /
    operator-release invariants (~6.8 ms uncontended cycle), and the targeted lock
    pytest suite on live NFSv4.2 (`215` passed, `5` local-only skipped, `0` failed).
  - **Default-option NFSv4.1** (offered by AWS EFS, Azure Files, and GCP Filestore)
    across two client caches on one host: overlap oracle (`160/160` holds, `0`
    overlaps), `SIGKILL` stress (`590` holds, `49` kills, `0` overlaps, ~4 ms recovery),
    and invariants. This tests the protocol version on Linux `nfsd`, not those services.
  - **Stale-cache search** on NFSv4.2, NFSv4.1, and NFSv3
    ([`devtools/netfs/stale_cache_fuzz.py`](../devtools/netfs/stale_cache_fuzz.py)): one
    lock operation at a time through either mount, with process deaths at each stage,
    for 60 s each (39,697 steps on 2026-12-23, none stalled).
  - **Default-option NFSv3** across two independent client caches (`nosharecache`):
    overlap oracle (`160/160` holds, `0` overlaps), `SIGKILL` stress (`460+` holds,
    `45+` kills, `0` overlaps, ~7 ms recovery), and invariants (~5.7 ms uncontended
    cycle).
  - **Default-option SMB 3.0** across two independent client sessions (`nosharesock`,
    `vers=3.0`, `cache=strict`, `actimeo=1`, `closetimeo=1`): overlap oracle (`160/160`
    holds, `0` overlaps), `SIGKILL` stress (`110+` holds, `45+` kills, `0`
    overlaps), and invariants (~10.4 ms uncontended cycle).
  - **SMB 3.0 with `noserverino`** (synthetic client-side inode numbers): overlap oracle
    (`100/100` holds, `0` overlaps), `SIGKILL` stress (`220+` holds, `30+` kills, `0`
    overlaps), and invariants (~10.0 ms uncontended cycle).
- **Local disk formats (`verify-network-fs.yml`, `devtools/netfs/loopback.sh disks`):**
  btrfs, xfs, vfat, exfat, tmpfs, and overlayfs on Linux each pass the overlap oracle
  and the `SIGKILL` stress with `0` overlaps.
  The lock pytest suite also passes on all but vfat and exfat, which lack the symlinks,
  modes, and FIFOs it needs.
  vfat, exfat, and overlayfs are not on the verified-local list, so a lock whose holder
  died in an earlier boot needs an operator release there.
- **Separate machines (`devtools/netfs/multihost_lab.py`, 2026-12-23, Linux 7.0 virtual
  machines; not yet run on a CI runner):** An NFS server and two clients.
  All scenarios passed: contention with process deaths on NFSv4.2, NFSv4.1, NFSv3, and
  9p; live and dead remote holders; client power loss; server restart; network
  partition; and cold-booted clones on NFSv4.2 and 9p. Clones restored from one memory
  snapshot still need unique machine IDs; see
  [Fail-Closed Local Scope and Intentional Omissions in `v1.0`](xflock-reference.md#fail-closed-local-scope-and-intentional-omissions-in-v10).
- **Manual btrfs and xfs pass (2026-12-23, kernel 6.18; not CI):** On loop mounts of
  each, the lock pytest suite passed (260 passed, 6 skipped) and `verify_network_fs.py`
  found `0` overlaps (btrfs 316 holds, 31 kills; xfs 343 holds, 31 kills).
- **Manual stale-cache search on real NFSv4.2 (2026-12-23, Linux 7.0 virtual machine;
  not CI):** Two mounts of one export on one host, one lock operation at a time, with
  process deaths at each stage.
  Without the stale-view recovery, acquire stalled within about ten operations; with it,
  1,869 operations completed.
- **Manual single-host Linux pass (2026-12-23, commit `06f24ee`, kernel 6.18, x86_64,
  Python 3.13; not CI):** Run on local and FUSE mounts only; no cloud or multi-host
  network drive was available.
  - **ext4, tmpfs, and overlayfs:** `SIGKILL` contention with 8 processes and with 4
    processes × 4 threads, checked by both a non-blocking kernel `flock` witness and a
    `CLOCK_MONOTONIC` overlap oracle: 26,401 holds, 1,374 kills, `0` violations.
  - **ext4 power cut** (`EXT4_IOC_SHUTDOWN` without a journal flush, then remount): with
    `fsync=True`, no zero-byte or partial owner record in 80 locks; with `fsync=False`,
    all 40 locks cut 2.5 s after acquisition kept a zero-byte owner record.
  - **FUSE:** `bindfs` (one mount) passed `verify_network_fs.py` (`0` overlaps) and the
    full lock pytest suite.
    `sshfs` (two mounts of one local directory over a local OpenSSH SFTP pipe) passed
    `verify_network_fs.py` in that narrow same-user `posix-rename@openssh.com` setup,
    but failed the lock pytest suite on SFTP v3 semantics (`EPERM` errno collapse,
    forged `ctime`, server `umask`, missing `mkfifo`, `EBADMSG` on long names) and is
    explicitly **unsupported** (see [Operational Boundaries](xflock-reference.md#operational-boundaries)).
- **Outside single-host CI:** Independent multi-host cloud and LAN mounts (such as AWS
  EFS, GCP Filestore, Azure Files, or multi-machine SMB servers) and non-Linux SMB
  clients (macOS/Windows clients writing AppleDouble `._*` sidecars on xattr-less
  shares) cannot be exercised on a single loopback runner; those environments rely on
  the protocol invariants in [`xflock-spec.md`](xflock-spec.md), fault-injection coverage, and external multi-host
  verification runs.

### Public Python API Surface (`xflock`)

- **Top-level `xflock` exports (8 symbols):** `xflock`, `acquire_xflock`,
  `release_xflock`, `XfLock`, `LockTimeoutError`, `LockLostError`,
  `ForeignEntriesLeftoverError`, `LockHolderState`.
- **`xflock.locking` module constants:**

```python
LOCK_OWNER_FILE_PREFIX: str = "owner-"
LOCK_FORMAT_VERSION: str = "xflock/v1.0"
DEFAULT_LOCK_TIMEOUT_S: float = 30.0
DEFAULT_LOCK_POLL_INTERVAL_S: float = 0.05
```

- **Signatures and types:**

```python
LockHolderState = Literal["running", "contended", "unknown", "dead", "invalid"]

def xflock(
    lock_path: str | os.PathLike[str],
    *,
    timeout: float = DEFAULT_LOCK_TIMEOUT_S,
    poll_interval: float = DEFAULT_LOCK_POLL_INTERVAL_S,
    reclaim_dead: bool = True,
    make_parents: bool = False,
    fsync: bool = True,
) -> Generator[XfLock, None, None]: ...

def acquire_xflock(
    lock_path: str | os.PathLike[str],
    *,
    timeout: float = DEFAULT_LOCK_TIMEOUT_S,
    poll_interval: float = DEFAULT_LOCK_POLL_INTERVAL_S,
    reclaim_dead: bool = True,
    make_parents: bool = False,
    fsync: bool = True,
) -> XfLock: ...

def release_xflock(
    lock_path: str | os.PathLike[str],
    *,
    token: str,
) -> bool: ...

class XfLock:
    lock_path: Path
    token: str
    @property
    def released(self) -> bool: ...
    def release(self) -> bool: ...

class LockTimeoutError(RuntimeError):
    lock_path: Path
    holder_token: str | None
    holder_state: LockHolderState

class LockLostError(RuntimeError):
    lock_path: Path
    token: str

class ForeignEntriesLeftoverError(OSError):
    lock_path: Path
    entries: tuple[str, ...]
```

* * *

## Implementing `xflock/v1.0` in Rust

Notes for a wire-interoperable Rust crate implementing
[`xflock-spec.md`](xflock-spec.md) so Rust and Python (`xflock`) processes can share the
same lock directories safely on Linux, macOS, Windows, NFS, and SMB.

[`xflock-spec.md`](xflock-spec.md) is language-neutral: no `v1.0` wire-format changes
are required for a Rust port.
A self-contained crate needs only two OS-binding crates (`libc` on Unix and a narrow
feature set of `windows-sys` on Windows) with zero transitive dependencies (or
optionally `serde_json` and `getrandom`).

### Critical Rust Standard-Library Syscall Traps

Audited against Rust’s `library/std/src/sys/fs/{windows,unix}.rs` (`rustc 1.100.1`),
three `std::fs` defaults diverge silently from `xflock/v1.0` requirements and MUST
be bypassed with direct OS calls:

1. **Do NOT use `std::fs::rename` on Windows (`sys/fs/windows.rs`):** Python’s
   `os.rename` calls `MoveFileExW(src, dst, 0)` (no replace flag).
   Rust’s `std::fs::rename` calls `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` and, on
   `ERROR_ACCESS_DENIED`, falls back to `SetFileInformationByHandle(FileRenameInfoEx)`
   with `FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS`. That
   fallback can silently overwrite an existing directory symlink or NTFS junction at
   `<lock>` instead of failing, and lets file-to-file retire renames overwrite an
   existing destination.
   Call Win32 `MoveFileExW(src, dst, 0)` directly on Windows for all three protocol
   renames (`stage -> lock`, `owner -> retire`, `stage -> clean`). (On Unix,
   `std::fs::rename` calls plain `libc::rename`.)
2. **Do NOT use `std::fs::File::sync_all()` or `sync_data()` on macOS
   (`sys/fs/unix.rs`):** On Apple targets, both methods invoke `fcntl(fd, F_FULLFSYNC)`
   rather than `fsync(2)`. `F_FULLFSYNC` costs ~10–40 ms per call on APFS and returns
   `ENOTSUP`/`ENOTTY` on some external and network mounts.
   Call `libc::fsync(fd)` directly on Unix (suppressing only `EINVAL`, `ENOTSUP`,
   `EOPNOTSUPP`, and `ENOSYS`). On Windows, `File::sync_all()` maps directly to
   `FlushFileBuffers` and is safe.
3. **Do NOT rely on `File::drop` when closing staged `owner-<token>.json` on Unix NFS:**
   On NFS close-to-open cache coherence, `close(2)` flushes dirty pages and can return
   `ENOSPC`, `EDQUOT`, or `EIO`. `File::drop` ignores `close(2)` errors.
   Transfer ownership via `into_raw_fd()`, call `libc::fsync(fd)` when `fsync` is
   enabled, and explicitly check `libc::close(fd) == 0` once (never double-closing on
   error).

### Platform, Drop, Fork, and Async Notes

- **Windows `OpenOptions` and long paths (`\\?\`):** Rust’s `std::fs::OpenOptions`
  already defaults to `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` and
  supports `OpenOptionsExt::custom_flags(FILE_FLAG_OPEN_REPARSE_POINT |
  FILE_FLAG_BACKUP_SEMANTICS)` plus `GetFileInformationByHandle` on `as_raw_handle()`.
  Because `.<name>.locktmp/stage-<token>/owner-<token>.json` adds ~100+ characters below
  `<parent>`, normalizing long Windows paths to `\\?\` verbatim paths (as in
  `astral-sh/uv` PR `#21627`) avoids legacy `MAX_PATH` (260) failures.
- **No-follow `utimensat` and Linux `statfs` + `mnt_id`:** Use
  `libc::utimensat(AT_FDCWD, c_path, ptr::null(), AT_SYMLINK_NOFOLLOW)` for stale-cache
  timestamp refreshes on Linux NFSv4.2 without opening directory fds.
  Cast `statfs.f_type as u64 & 0xFFFF_FFFF` (handling signed/unsigned `f_type`
  differences across Linux ABIs/musl), open with `O_PATH | O_CLOEXEC`, read `mnt_id`
  from `/proc/self/fdinfo/<fd>`, and match against `/proc/self/mountinfo` splitting
  strictly on `b'\n'`.
- **Drop and unwinding safety:** Never panic inside `Drop` (panicking during unwind
  aborts the process).
  Expose consuming `XfLock::release(self) -> Result<bool, ...>`, a closure helper
  `with_xflock(path, opts, |lock| ...)` matching Python’s context manager
  (`LockLostError` on normal return; preserving body errors/panics on failure), and a
  best-effort non-panicking `Drop`.
- **Fork safety (`pthread_atfork`):** Register one `pthread_atfork` child handler via
  `std::sync::Once` that performs *only* an async-signal-safe
  `FORK_GEN.fetch_add(1, Ordering::Release)`—never lock a `Mutex` or allocate inside the
  child handler. Key process-local caches and release-lock tables by `(fork_gen, pid)`
  and replace stale entries lazily after fork.
- **Async runtimes:** If wrapping `xflock` for `tokio` or another async runtime, do
  not sleep inside `spawn_blocking` across the retry loop (which risks blocking-pool
  starvation under high contention, as seen in
  [`astral-sh/uv#22348`](https://github.com/astral-sh/uv/issues/22348)); run short
  single-attempt filesystem steps and sleep on the async timer between polls.

* * *

## Implementing `xflock/v1.0` in TypeScript

The planned TypeScript/Node.js implementation (tracked in bead `xf-qtim`; see
[`typescript/README.md`](../typescript/README.md)) implements the same normative
[`xflock-spec.md`](xflock-spec.md) wire contract using Node.js built-ins only
(`engines.node >= 20`) with zero runtime dependencies.

Port-specific syscall traps (Windows `MoveFileExW` versus `fs.rename` replace
semantics, `fsync` versus `F_FULLFSYNC` on macOS, NFS close-time flush errors, and
worker-thread or child-process ownership) will be recorded here as the TypeScript port
is designed and audited.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
