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
  `FILE_ATTRIBUTE_REPARSE_POINT`), Win32 `CreateFileW` with
  `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`,
  `FILE_FLAG_OPEN_REPARSE_POINT`, and `FILE_FLAG_BACKUP_SEMANTICS` plus
  `GetFileInformationByHandle` for non-blocking regular-file reads, and
  `_rename_file_exclusive_on_win32` (`CreateFileW` with `DELETE` and
  `FILE_SHARE_READ | FILE_SHARE_WRITE`—omitting `FILE_SHARE_DELETE`—plus
  `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=0)`) for single-winner
  Rule 4 retirement (`owner -> retire`) so concurrent NTFS retirers cannot both succeed.
- **Minimal public handle:** `XfLock` exposes only `lock_path`, `token`, `released`,
  and `release()` publicly; it does not expose or bind `(st_dev, st_ino)` or `pid`.

The small alphabet of lock names (`XF-NAM-02`) avoids names that a system reads as another
entry: in CI, NTFS on `windows-latest` opened `x.lock::$INDEX_ALLOCATION` as the directory
`x.lock`, and Samba 4.23.6 stored the `:` in a name made through a Linux mount as U+F022.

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
    This is skipped on a verified local filesystem. No path on Windows counts as one, so
    a contradiction between two answers costs a listing of the parent on a local drive
    too. An acquire and release without contention lists nothing.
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
  `release.yml` without slowing down everyday `ci.yml` runs.
  On Ubuntu 26.04 against the real Linux kernel `nfsd` and Samba,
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

The Rust crate ([`rust/`](../rust/), Edition 2024, MSRV `1.85`) implements
[`xflock-spec.md`](xflock-spec.md) directly so Rust, Python, and TypeScript processes
share lock directories safely on Linux, macOS, Windows, NFS, and SMB.

### Four-Layer Acyclic Architecture and Zero Third-Party Runtime Crates

`rust/src/` mirrors Python’s four-layer acyclic module layout:

1. **`protocol.rs` (`#![forbid(unsafe_code)]`):** Wire constants, public types
   (`LockOptions`, `LockHolderState`, `LockError`, `WithLockError`), token and path/name
   validation, pure-Rust SHA-256 and HMAC-SHA256 `machine_id` derivation, strict RFC
   8259 JSON parser and deterministic serializer, Linux `/proc` and `mountinfo` parsers,
   and the two-stage pure Rule 6 liveness evaluator.
2. **`fs.rs` (scoped `#[expect(unsafe_code)]` FFI with `// SAFETY:` comments):**
   Narrow internal `FsOps` and `ClockOps` seams, OS CSPRNG, direct Unix and Win32
   filesystem primitives, `\\?\` verbatim long-path normalization, verified local-FS
   gates, Linux SMB anomaly detection, and stale-cache timestamp refresh.
3. **`liveness.rs` (scoped `#[expect(unsafe_code)]` FFI):** `ForkSafe<T>` and
   `ReentrantLock` synchronization primitives, `pthread_atfork` fork-generation
   tracking, live host/machine-ID/boot-ID reads, and lazy OS process probes.
4. **`locking.rs` (`#![forbid(unsafe_code)]`) and `lib.rs`:** Platform-neutral Rules 1–6
   state machine, non-generic public `XfLock` handle, `with_xflock`, `acquire_xflock`,
   and `release_xflock`.

The only runtime dependencies are `libc` on Unix and a narrow feature set of
`windows-sys` on Windows—zero other runtime crates.

### Critical Rust Standard-Library and Windows Syscall Traps

Audited against Rust’s `library/std/src/sys/fs/{windows,unix}.rs`, four OS defaults
diverge silently from `xflock/v1.0` requirements and are bypassed in `rust/src/fs.rs`:

1. **Non-replacing directory renames on Windows (`MoveFileExW(..., 0)`):** Rust’s
   `std::fs::rename` calls `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` and, on
   `ERROR_ACCESS_DENIED`, falls back to `SetFileInformationByHandle(FileRenameInfoEx)`
   with `FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS`. That
   fallback can silently overwrite an existing directory symlink or NTFS junction at
   `<lock>`. `rust/src/fs.rs` calls Win32 `MoveFileExW(src, dst, 0)` directly on `\\?\`
   verbatim paths for directory publish (`stage -> lock`) and cleanup
   (`stage -> clean`).
2. **Single-winner Rule 4 file retirement on Windows (`CreateFileW` without
   `FILE_SHARE_DELETE` and `SetFileInformationByHandle(FileRenameInfo)`):** Plain
   `MoveFileExW(src, dst, 0)` opens `src` with `FILE_SHARE_DELETE` before calling
   `NtSetInformationFile(FileRenameInformation)`. On NTFS, two concurrent processes
   retiring the same `owner-<token>.json` to distinct `retire-<attempt>.json` targets
   can both open the same MFT entry before the first rename commits; the second call
   then renames the already-moved `retire-A.json` to `retire-B.json` and both callers
   observe success. `win_rename_file_exclusive_for_retire` in `rust/src/fs.rs` (matching
   CPython’s `_rename_file_exclusive_on_win32`) opens `src` via
   `CreateFileW(DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING,
   FILE_FLAG_OPEN_REPARSE_POINT)`—explicitly omitting `FILE_SHARE_DELETE`—so concurrent
   retirers serialize in the NT kernel (`ERROR_SHARING_VIOLATION`) without blocking
   `FILE_SHARE_ALL` readers, and then calls `SetFileInformationByHandle(FileRenameInfo)`
   with `ReplaceIfExists = 0` on `\\?\` verbatim paths.
3. **Direct `libc::fsync(fd)` on Unix instead of `File::sync_all()` or `sync_data()`:**
   On macOS, both `std::fs::File` methods invoke `fcntl(fd, F_FULLFSYNC)` (~10–40 ms per
   call on APFS; `ENOTSUP`/`ENOTTY` on some mounts) rather than `fsync(2)`, and
   `sync_data()` calls `fdatasync(2)` on Linux. `rust/src/fs.rs` calls `libc::fsync(fd)`
   directly on Unix (suppressing only `EINVAL`, `ENOTSUP`, `EOPNOTSUPP`, and `ENOSYS`)
   and `FlushFileBuffers` on Windows.
4. **Checked single `libc::close(fd)` instead of `File::drop` on Unix NFS:** On NFS
   close-to-open cache coherence, `close(2)` flushes dirty pages and can return
   `ENOSPC`, `EDQUOT`, or `EIO`, which `File::drop` silently ignores. `rust/src/fs.rs`
   detaches the raw descriptor, calls `libc::fsync(fd)` when `fsync` is enabled, and
   checks `libc::close(fd) == 0` once (never double-closing on error).

### Platform, Fork, Drop, and Async Notes

- **Windows long paths (`\\?\`) and non-following reads:** `normalize_win_verbatim_str`
  normalizes absolute Win32 paths to `\\?\` (or `\\?\UNC\`) before Win32 calls so
  `.<name>.locktmp/stage-<token>/owner-<token>.json` never hits legacy `MAX_PATH` (260).
  Regular-file reads open with `FILE_FLAG_OPEN_REPARSE_POINT |
  FILE_FLAG_BACKUP_SEMANTICS` and verify `GetFileInformationByHandle` on the handle.
- **No-follow `utimensat` and Linux `statfs` and `mnt_id`:** Uses
  `libc::utimensat(AT_FDCWD, c_path, ptr::null(), AT_SYMLINK_NOFOLLOW)` for stale-cache
  timestamp refreshes on Linux NFSv4.2. Casts `(statfs.f_type as u64) & 0xFFFF_FFFF`
  (handling signed/unsigned `f_type` across Linux ABIs), opens with `O_PATH |
  O_CLOEXEC`, reads `mnt_id` from `/proc/self/fdinfo/<fd>`, and matches against
  `/proc/self/mountinfo` splitting strictly on `b'\n'`.
- **`ForkSafe<T>` and `pthread_atfork`:** `rust/src/liveness.rs` registers a
  `pthread_atfork` child handler that performs *only* an async-signal-safe
  `FORK_GEN.fetch_add(1, Ordering::Release)`—never locking a `Mutex` or allocating in the
  child handler. An `AtomicBool`, set after the registration, records that it is done.
  A `std::sync::Once` would not do, because a child that is forked while another thread
  runs it would wait for it forever; `rust/clippy.toml` disallows `Once` and `OnceLock`.
  Process-local caches and release-lock tables live
  inside `ForkSafe<T>`, an `AtomicPtr<ForkSlot<T>>` container keyed by
  `(fork_gen, std::process::id())` that lazily allocates a fresh unlocked `T::default()`
  whenever either changes, preventing forked children (including native C `fork()`
  calls) from deadlocking on mutexes held by parent threads. Same-thread reentrant
  release locking uses `ReentrantLock`.
- **Release, `with_xflock`, and `Drop`:** `XfLock::release(&self) -> Result<bool,
  LockError>` borrows the handle, so a failed release can be tried again.
  `with_xflock(path, &opts, |lock| ...)` returns `Result<T, WithLockError<E>>`:
  - `Acquire(LockError)`: the lock was not acquired and the closure did not run.
  - `Body { error, release }`: the closure returned an error.
    `release` tells why the release after it failed, if it did.
  - `Release(LockError)`: the closure returned `Ok` and the release failed, with
    `LockError::Lost` if this acquisition no longer held the lock.

  `Drop` releases on a best-effort basis and never panics.
- **`lock_name` with an unpaired surrogate:** JSON can escape one (`"\ud800"`), but a Rust
  `String` cannot hold it, so the Rust parser reads such a `lock_name` as missing.
  The field is informational: all three implementations judge the record valid.
- **Async runtimes:** When integrating with `tokio` or another async runtime, do not
  sleep inside `spawn_blocking` across the retry loop (which risks blocking-pool
  starvation under contention); run short single-attempt steps and sleep on the async
  timer between polls.

See [`rust/README.md`](../rust/README.md) for the Rust public API and usage examples.

* * *

## Implementing `xflock/v1.0` in TypeScript

The TypeScript package ([`typescript/`](../typescript/), ESM with `.d.mts`
declarations, `engines.node >= 20`, zero runtime dependencies) implements
[`xflock-spec.md`](xflock-spec.md) using Node.js built-ins only.

### Four-Layer Architecture and Strict `bigint` JSON Parser

`typescript/src/` mirrors the same four-layer acyclic layout (`protocol.ts` → `fs.ts` →
`liveness.ts` → `locking.ts`, re-exported from `index.ts`) over an internal
`RuntimeOps` (`FsOps` and `ClockOps`) injection seam.
The seam supplies raw facts: system calls, the output of a system utility, and clocks.
Everything that decides, such as the parsers and the liveness rules, is above it and runs
in the tests as it runs in production.

- **Strict RFC 8259 `bigint` JSON parser (`protocol.ts`):** Because JavaScript’s
  `JSON.parse()` decodes every number as IEEE-754 float64—corrupting 64-bit
  `start_ticks` values above `2^53 - 1` and accepting float literals such as `1.0` as
  integers—`protocol.ts` implements a zero-dependency RFC 8259 parser and deterministic
  serializer directly. It decodes integer fields as exact `bigint`, enforces `pid` in
  `[1, 2^32 - 1]` and `start_ticks` in `[0n, 2n**64n - 1n]`, rejects booleans, float
  literals (`1.0`, `1e2`), and `NaN`/`Infinity` anywhere (including unknown `v1.x`
  keys), and enforces the 64 KiB byte cap and 128-level nesting cap.

### Shared Generator Step Machine, Aborts, and What Blocks the Thread

- **Single step machine for sync and async APIs (`locking.ts`):** Both synchronous
  (`withXflockSync`, `acquireXflockSync`, `releaseXflockSync`) and asynchronous
  (`withXflock`, `acquireXflock`, `releaseXflock`) entry points execute one shared
  generator (`StepGen<T>`) yielding `{ sleepMs }` effects, eliminating drift between
  sync and async protocol state machines.
- **Aborts:** When an `AbortSignal` fires, `runSync` or `runAsync` throws a private
  `GeneratorAbort` into the steps, at most once and only at a sleep that may be
  interrupted.
  It is not an `Error`, so no step takes it for a file-system error.
  The sleeps of a rollback or cleanup are not interruptible, so an abort never strands
  staged files or a published owner record.
  An abort that loses the race against a successful acquire returns the lock, and the
  caller then releases it as usual.
- **What blocks the thread:** The synchronous API blocks the thread until it returns, and
  waits with `Atomics.wait` on a private 4-byte `SharedArrayBuffer`. The asynchronous API
  yields to the event loop between polls, in `setTimeout` sleeps (`sleepAsync`, chunked to
  the 32-bit `setTimeout` limit). Each file-system call runs synchronously there too, and
  so does each system utility that reads an identity on macOS and Windows, which takes up
  to 5 s if the utility stalls.
  No call uses the libuv thread pool, so many waiters cannot starve it.
- **In-process release serialization and disposal:** Concurrent async releases on the
  same canonical lock path serialize through a per-path `Promise` queue
  (`releaseQueues`). `XfLock` implements `Symbol.dispose` and `Symbol.asyncDispose` for
  `using` and `await using` scopes.

### Documented OS Boundaries (Pure Node.js `>= 20`)

Full per-operation parity and boundaries are tracked in
[`conformance/fs-policy-matrix.md`](../conformance/fs-policy-matrix.md):

- **libuv unnamed POSIX errnos (`getErrnoCode` in `fs.ts`):** Node.js/libuv has no name
  for some errnos, such as `ESTALE` and `EDQUOT`, and throws
  `code: "Unknown system error -<N>"`. `getErrnoCode()` looks the number up in
  `os.constants.errno`, so NFS `ESTALE` recovery, the `EDQUOT` fallback of Rule 4, and
  `fsync` classification work under Node.js.
- **All systems:** Node.js replaces bytes that are not UTF-8 in `process.cwd()`, so a
  relative lock path is refused if the working directory cannot be named as text.
- **Linux:** Uses pure `node:fs` (`statfsSync`, `/proc/self/fdinfo`,
  `/proc/self/mountinfo`, `/proc/<pid>/stat`, `O_NOFOLLOW | O_NONBLOCK`, `O_DIRECTORY`,
  `/etc/machine-id`) and cached `getconf CLK_TCK` when `needCreateTime` is required.
  Node `fs.constants` lacks `O_PATH` (falls back to `O_RDONLY | O_NONBLOCK`) and
  `llistxattr`.
- **macOS:** Uses live `/usr/sbin/ioreg` (`IOPlatformUUID`), `/usr/sbin/sysctl`
  (`kern.bootsessionuuid`, `kern.boottime`), `/bin/df -P -l --` cross-checked with
  `/sbin/mount` for verified local-FS checks, and `/bin/ps` for zombie detection and
  process start time. Each utility starts a process, so a waiting acquire probes the same
  holder at most once per second. libuv routes `fs.fsyncSync` through `fcntl(F_FULLFSYNC)`
  (~10–40 ms per call) and `fs.lutimesSync` passes explicit client timestamps rather
  than `UTIME_NOW`.
- **Windows (limited, non-full-v1):** Each acquire reads `MachineGuid` once with
  `%SystemRoot%\System32\reg.exe` (`/reg:64`), and takes the boot time from
  `Date.now()/1000 - os.uptime()`. Pure Node cannot call the Win32 handle APIs, so:
  - Every holder is `"unknown"`, and a dead one is never reclaimed.
    Probes return at once, without a subprocess and without `process.kill(pid, 0)`
    (`XF-LIV-06`).
  - Owner records have no `create_time`. Python and Rust reclaim the lock of a dead
    TypeScript holder by its PID.
  - `fs.Stats` does not show reparse points that Node.js does not report as symbolic
    links.
  - `fs.renameSync` calls `MoveFileExW`, so two concurrent releases of one token can both
    return `true`.
    It also passes the flag that replaces the target, so a file or link that appears at the
    lock path between the check and the rename is replaced by the lock.

  These are limits of this pure-Node package.
  If Windows users come to need reclaim or single-winner release, that will be a separate
  native package.
  The Tier 2 run on Windows includes TypeScript.
  Where a scenario expects `running` or `dead`, it must report `unknown`.
  `DECLINED_SCENARIOS` in
  [`conformance/parity_classes.py`](../conformance/parity_classes.py) lists the scenarios
  that need what is missing, with reasons.
  Each runs up to the step that has to reclaim a lock, and there the acquire must leave the
  lock alone.
  Only the race between two releases is not run, because either result can occur.
- **Lock paths on Windows:** See
  [`fs-policy-matrix.md`](../conformance/fs-policy-matrix.md#lock-paths-on-windows) for
  the paths that the implementations treat differently.

See [`typescript/README.md`](../typescript/README.md) for the TypeScript public API and
usage examples.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
