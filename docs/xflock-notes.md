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

Because every mutation in `xflock` targets an explicit `owner-<token>.json`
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
- **Empty-directory retry pacing:** When an empty `<lock>/held/` cannot be removed by
  `os.rmdir()` (such as an empty mount point or an open handle on Windows), waiters
  sleep for the jittered poll interval instead of spinning at 100% CPU, retrying
  immediately only after `os.rmdir()` succeeds.
- **Prune throttling:** Pruning of `<lock>/` after an acquire runs at most once per
  15 minutes per lock path per process, is skipped for `timeout=0`, and processes
  at most 64 expired candidates per pass so crash leftovers do not slow steady-state
  acquisitions.
- **Per-fork cached owner identity:** Truly process-constant identity fields (`boot_id`,
  `pidns`, `timens`, and own start metadata) are cached per fork generation, while
  `host` (via live `os.uname().nodename` / `socket.gethostname()`, bypassing Python’s
  cached `platform.node()`) and `machine_id` are read live on each acquire/reclaim probe
  so processes running across a VM snapshot restore or hostname change immediately pick
  up rotated identities.
  On Linux, a probe of a holder needs no boot time, because `start` is in clock ticks
  since boot.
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
    `LockWrongProcessError`; exiting `with xflock()` is a no-op) even when a PID-1 process
    forks into a new PID namespace where the child also has PID 1.
  - Normal `with` exit raises `LockLostError` if release returns `False` and propagates
    `OSError`, annotated (`exc.add_note(...)`) with `token` and `release_xflock(...)`.
    If the block raised, release loss or failure is logged as a warning, and a failure is
    annotated the same way on the propagating exception.
    Nested acquire of the same path times out with `holder_state == "running"`.
  - Release raises `ForeignEntriesLeftoverError` (a subclass of `XfLockError`) if it
    retired the record but foreign entries kept it from removing `<lock>/held`. The handle is
    then released, so no note suggests `release_xflock(...)`. If the block raised, the
    note on its exception says that the lock is released and which entries remain.
- **Standard library only and pickling:** `import xflock` works without `_ctypes`.
  `ctypes` and the UTF-8 codec are loaded with the package and never inside a lock
  operation, because a fork during another thread’s import would hang the child at its
  next import. macOS `libc.gethostuuid` declares explicit `argtypes` and `restype`.
  All protocol errors (`LockTimeoutError`, `LockLostError`,
  `ForeignEntriesLeftoverError`, and `LockWrongProcessError`) inherit from
  `XfLockError(Exception)` (not `RuntimeError` or `OSError`) and implement `__reduce__` so
  attributes survive `multiprocessing` and `concurrent.futures`.
- **Network-mount dentry and Linux CIFS/SMB 3.0 resilience:**
  - On default-caching Linux NFSv3/v4.2 (`acdirmin` is 30 s), `_prepare_stage_dir()`,
    `_retire_lock()`, and `_try_commit_stage()` revalidate the parent directory
    (`os.listdir`) on transient `ENOENT`/`ESTALE`.
    This is skipped on a verified local filesystem. No path on Windows counts as one, so
    a contradiction between two answers costs a listing of the parent on a local drive
    too. Without contention, an acquire lists only `<lock>/`, once for its stage
    ([`XF-LAY-06`](xflock-spec.md#31-publish-acquire)), and a release lists nothing.
    On a Linux SMB mount, an acquire stops listing `<lock>/` once the marker
    `<lock>/.xflock` is there (below).
  - On Linux 7.0, NFSv4 directory delegations let a client keep a stale entry for the
    directory that the publish renames onto (`held`) after another mount of the same export
    on the same host replaced it, for as long as the delegation lasts.
    The stale entry reads as absent, empty, or `ESTALE` although the publish `rename`
    finds it taken. Listing the parent does not clear this.
    Setting the timestamp of the entry and of its parent does, so the library does that
    after such a contradiction.
  - On NFSv4.1 and 4.2, killing a process can make other processes that use locks on the
    same mount wait in the kernel. There were never two holders, and both kinds of wait
    came up with 0.2.0 too. `devtools/verify_network_fs.py` allows for them.
    - **Up to about 2 minutes, with the directory delegations of Linux 7.0.** The server
      grants a client a delegation on a directory while the process that caused the request
      is killed, and the client does not keep the delegation. When another client then
      renames in that directory, the server recalls the delegation, the first client answers
      `NFS4ERR_BADHANDLE` (`nfs4_callback_recall` in `fs/nfs/callback_proc.c`), and the
      server gives up after one more try (`nfsd4_cb_recall_done` in `fs/nfsd/nfs4state.c`).
      It answers the rename with `NFS4ERR_DELAY` until it revokes the delegation after the
      lease of 90 s. The client tries again with pauses of up to 15 s.
      Traces in CI show the failed recall at the start of each of the three waits whose
      start they cover. That the kill loses the delegation is an inference.
      The waits took 103 to 118.5 s and then ended by themselves. They came up 5 times in
      2,538 rounds of a test that kills several processes a second, and never in 1,044
      rounds with `directory_delegations=N`.
      Linux runs one cross-directory rename at a time on a mount (`s_vfs_rename_mutex`), so
      one such rename also holds up the users of other locks there.
    - **Up to about 15 s, also without delegations.** The client checks the session slot of
      an unfinished request. If the server still works on it, the client waits a fixed 15 s
      before it asks again (`NFS4_POLL_RETRY_MAX` in `fs/nfs/nfs4proc.c`). Kernel stacks
      show that pending check during many of these waits, but not all.
  - An error from the publish `rename` does not decide anything by its number.
    While the stage is in place, the lock is not acquired, and the next attempt follows after
    a sleep. On a Linux SMB mount, the rename can fail for a moment with `EACCES`, `ENOENT`,
    `EIO`, or `ENOTDIR` although nothing is wrong.
  - On Linux `cifs.ko` mounts (`SMB_SUPER_MAGIC`, `CIFS_SUPER_MAGIC`,
    `SMB2_SUPER_MAGIC`), `lstat` can say for a moment that `<lock>` or `<lock>/held` is
    not a directory.
    A symlink there fails at once, and a real regular file after about 2 s. If the timeout
    ends first, `acquire` raises `LockTimeoutError`, because the answer may be wrong.
  - A release on these mounts retries a refused retire rename for up to 60 s, and does not
    unlink the record in place.
  - The client can make up inode numbers (`noserverino`), and it switches to that by itself
    once it distrusts those of the server.
    No rule compares inode numbers, on any file system.
  - Samba renames a directory through a handle, not by name.
    If the process that serves a client is held up after it opened the stage, a holder can
    prune that stage and release in the meantime, and Samba 4.19 and 4.23 then move the
    removed, empty directory to the target of the rename and answer OK.
    After each publish, the library therefore sets the timestamp of its record in
    `<lock>/held`, which costs one more request, and stages again if the record is not
    there.
  - The Linux SMB client can leak a server handle when a process is killed while it opens
    a file: `smb2_handle_cancelled_mid()` looks up the tree ID in the reply header, which
    an asynchronous reply does not carry, so it never sends the close.
    The handle stays open until the share is unmounted.
    An in-place `unlink` of a record with such a handle stays pending inside `<lock>/held`
    and blocks the lock for good, while a rename succeeds once the server gives up on the
    handle (35 s on Samba).
    An open record can also refuse that rename (`EIO`).
  - On these mounts, a process that lists the directory that holds the record, or opens a
    record in it, can stall all processes that publish or release there, in
    uninterruptible sleep.
    That was first measured with the layout of xflock 0.2, in which that directory was
    `<lock>` itself: in a test on Linux 7.0 with two mounts, 5 of 2225 listings of a
    contended `<lock>` did that. An `lstat` before the listing, and a listing through a file
    descriptor, did not help. An open of a record stalled for more than 75 s, also with the
    mount option `nohandlecache`. Listings of the sibling directory of that layout, which
    stayed while stages were renamed out of it, caused no stall (12,657 listings in the
    same test). An older run stopped watching a stall after 20 s.
    In the CI runs of the network workflow on 2026-12-28 (Linux 7.0, Samba 4.23.6), every
    such stall ended after 5 to 9 s. That is how long Samba lets a request wait for a lock
    that another request holds before it tries again: `g_lock_lock_send()` in
    `source3/lib/g_lock.c` sets the end of the wait to 5 s plus `generate_random() % 5` s.
    So on these mounts `_inspect_lock_path()` uses `lstat`, and only on `<lock>/held` and on
    records whose token the caller has. It also sets the timestamp of such a record, because
    `lstat` can show a record for a second after another mount moved it away.
    It lists `<lock>`, which stays while `held` comes and goes in it, when it prunes, to
    refresh a stale cached view after an error, and, only until the marker exists (below),
    for each new stage and when `inspect_xflock()` finds no `<lock>/held`. The SMB jobs of
    the network workflow cover that.
  - **Why the marker `<lock>/.xflock` exists
    ([`XF-LAY-07`](xflock-spec.md#1-on-disk-layout-paths-and-naming-grammar)):** A listing
    of `<lock>` itself can stall publishes in it too. Without the marker, each new stage
    lists `<lock>` once to find a record of xflock 0.2 or earlier
    ([`XF-LAY-06`](xflock-spec.md#31-publish-acquire)). In the same CI runs, with 4
    contending processes for 90 s and no other program looking, 6 to 12 runs of each variant:

    | Variant | Stalls per run | Holds per second |
    | --- | --- | --- |
    | xflock 0.2 (record in `<lock>`, stages in the sibling directory) | 0 | 162–241 |
    | One directory per lock, a listing of `<lock>` for each stage | 5–9 | 71–135 |
    | One directory per lock, with the marker | 0 | 164–200 |

    The longest acquire took 0.4 s with the marker, and 1.1 s with xflock 0.2.
    With one other process that lists `<parent>` as fast as it can, the variant with the
    marker made 126–192 holds per second, and xflock 0.2 made 8–10. With one listing of
    `<lock>` per second, it had 3 stalls in 6 runs of 90 s. So a program that
    lists `<lock>` itself (`ls`, a file manager, a backup) can still cause such a stall,
    and one that lists `<parent>` rarely does.
    A process still lists `<lock>` when it prunes, so a program that locks once and exits
    does that each time, as with xflock 0.2 in the sibling directory. With 4 such programs
    at a time, 36 holds per second, that caused no stall in 3 runs of 90 s, so pruning needs
    no rule of its own there.
    The marker is made only after a listing that found no old record, while the own stage
    keeps `<lock>` non-empty, and nothing removes it. xflock 0.2 and earlier publish only
    onto an absent or empty `<lock>`, so once the marker is there they cannot publish any
    more, and the listing has nothing left to find. On a Linux SMB mount, `rmdir <lock>`
    therefore fails until someone deletes `<lock>/.xflock`.
  - The publish needs no `rmdir` of an empty `<lock>/held` there: if the server refuses
    the rename because `held` exists, `cifs_rename2()` removes an empty directory itself
    and repeats the rename (Linux 4.18 to 7.0).

### Verification Boundary

Results dated before 2026-12-28 were measured with the layout of xflock 0.2, before the
record moved into `<lock>/held/`. The workflows below run the same checks on the current
layout.

- **Local OS CI (`ci.yml`):** Linux (ext4; Python 3.11–3.15), macOS (APFS), and Windows
  (NTFS). [`python/tests/test_xflock.py`](../python/tests/test_xflock.py) runs
  multi-thread and multi-process counter oracles, real dead-owner reclaim, real Linux
  PID namespaces via `unshare` (`XFLOCK_REQUIRE_NAMESPACE_TESTS=1`), independent
  machine-ID cross-checks (`/etc/machine-id`, `ioreg`, `reg query`), fork-into-new-PID-1
  ownership checks, and deterministic fault-injection replays (lost NFSv3 `RENAME`,
  `ESTALE`, stale directory views, one wrong answer at each release step, a lock
  directory deleted by hand, empty-`held/` races, Linux SMB `EIO`/`ENOTDIR`, NFS
  close-time flush errors, post-commit interrupts).
  Time namespaces are tested with synthetic values only.
- **Live-executed network-filesystem CI (`verify-network-fs.yml`):** Runs on PRs
  touching lock or harness files, on a weekly schedule, and as a pre-release gate in
  `release.yml` without slowing down everyday `ci.yml` runs.
  On Ubuntu 26.04 against the real Linux kernel `nfsd` and Samba,
  [`devtools/netfs/loopback.sh`](../devtools/netfs/loopback.sh) (driving
  [`devtools/verify_network_fs.py`](../devtools/verify_network_fs.py)) verifies five live
  network mounts in both Python-only and simultaneous 3-language mixed
  (`XFLOCK_IMPL=mixed`: Python, Rust, and TypeScript) modes:
  - **Default-option NFSv4.2** across two distinct NFS clients (the second mount runs in
    its own network namespace with a distinct hostname, using default `acdirmin`/`acregmin`
    rather than `noac`): negative broken-lock probe, multi-process `CLOCK_MONOTONIC`
    overlap oracle (`0` overlaps), `SIGKILL` crash-recovery stress (`0` overlaps),
    non-local Q3 / foreign-sibling Q5 / operator-release invariants, and the targeted lock
    pytest suite (Python) on live NFSv4.2.
  - **Default-option NFSv4.1** (the protocol version used by AWS EFS, Azure Files, and GCP
    Filestore) across two distinct NFS clients: overlap oracle (`0` overlaps), `SIGKILL`
    stress (`0` overlaps), and invariants. This tests NFSv4.1 against Linux `nfsd`, not
    those managed services.
  - **Stale-cache search** on NFSv4.2, NFSv4.1, and NFSv3
    ([`devtools/netfs/stale_cache_fuzz.py`](../devtools/netfs/stale_cache_fuzz.py),
    Python): one lock operation at a time through either mount, with process deaths at each
    stage, for 60 s each (39,697 steps on 2026-12-23 with the xflock 0.2 layout, none
    stalled).
  - **Default-option NFSv3** across two distinct NFS clients: overlap oracle (`0`
    overlaps), `SIGKILL` stress (`0` overlaps), and invariants.
  - **Default-option SMB 3.0** across two independent client sessions (`nosharesock`,
    `vers=3.0`, `cache=strict`, `actimeo=1`, `closetimeo=1`): overlap oracle (`0`
    overlaps), `SIGKILL` stress in which the harness releases the lock of each killed
    holder by its token (`0` overlaps), SMB client-bug probes (`smb_client_bugs.py`,
    Python), and invariants.
  - **SMB 3.0 with `noserverino`** (synthetic client-side inode numbers): overlap oracle
    (`0` overlaps), the same `SIGKILL` stress (`0` overlaps), and invariants.
- **Local disk formats (`verify-network-fs.yml`, `devtools/netfs/loopback.sh disks`):**
  btrfs, xfs, vfat, exfat, tmpfs, and overlayfs on Linux each pass the overlap oracle
  and `SIGKILL` stress with `0` overlaps in both Python-only and 3-language
  `XFLOCK_IMPL=mixed` runs.
  The lock pytest suite also passes on all but vfat and exfat, which lack the symlinks,
  modes, and FIFOs the suite needs.
  vfat, exfat, and overlayfs are excluded from the verified-local allow-list, so a lock
  whose holder died in an earlier boot requires operator release there.
- **Separate machines (`devtools/netfs/multihost_lab.py`):** Wired into the `multi-host`
  job of `verify-network-fs.yml` (runs weekly, on demand, and before releases; verified
  manually on 2026-12-23, with the xflock 0.2 layout, on Linux 7.0 virtual machines with
  Python and the independent TCP witness). An NFS server and two clients passed all scenarios: contention with process
  deaths on NFSv4.2, NFSv4.1, and NFSv3; live and dead remote holders; client power loss;
  server restart; network partition; and cold-booted clones on NFSv4.2 (plus `9p`
  passthrough regression checks verifying fail-closed `mountinfo` classification; `9p`
  itself is unsupported). Clones restored from one memory snapshot still need
  unique machine IDs; see
  [Fail-Closed Local Scope and Intentional Omissions](xflock-reference.md#fail-closed-local-scope-and-intentional-omissions).
- **Manual btrfs and xfs pass (2026-12-23, xflock 0.2 layout, kernel 6.18; not CI):** On loop mounts of
  each, the lock pytest suite passed (260 passed, 6 skipped) and `verify_network_fs.py`
  found `0` overlaps (btrfs 316 holds, 31 kills; xfs 343 holds, 31 kills).
- **Manual stale-cache search on real NFSv4.2 (2026-12-23, xflock 0.2 layout, Linux 7.0
  virtual machine; not CI):** Two mounts of one export on one host, one lock operation at a time, with
  process deaths at each stage.
  Without the stale-view recovery, acquire stalled within about ten operations; with it,
  1,869 operations completed.
- **Manual single-host Linux pass (2026-12-23, commit `06f24ee`, xflock 0.2 layout,
  kernel 6.18, x86_64, Python 3.13; not CI):** Run on one host; no cloud or multi-host network drive was
  available.
  - **ext4, tmpfs, and overlayfs:** `SIGKILL` contention with 8 processes and with 4
    processes × 4 threads, checked by both a non-blocking kernel `flock` witness and a
    `CLOCK_MONOTONIC` overlap oracle: 26,401 holds, 1,374 kills, `0` violations.
  - **ext4 power cut** (`EXT4_IOC_SHUTDOWN` without a journal flush, then remount): with
    `fsync=True`, no zero-byte or partial owner record in 80 locks; with `fsync=False`,
    all 40 locks cut 2.5 s after acquisition kept a zero-byte owner record.
- **Outside single-host CI:** Independent multi-host cloud and LAN mounts (such as AWS
  EFS, GCP Filestore, Azure Files, or multi-machine SMB servers) and non-Linux SMB
  clients (macOS/Windows clients writing AppleDouble `._*` sidecars on xattr-less
  shares) cannot be exercised on a single loopback runner; those environments rely on
  the protocol invariants in [`xflock-spec.md`](xflock-spec.md), fault-injection coverage, and external multi-host
  verification runs.

### Public Python API Surface (`xflock`)

- **Top-level `xflock` exports (17 symbols):** `xflock`, `acquire_xflock`,
  `release_xflock`, `inspect_xflock`, `is_valid_lock_name`, `XfLock`, `XfLockError`,
  `LockTimeoutError`, `LockLostError`, `ForeignEntriesLeftoverError`,
  `LockWrongProcessError`, `LockInfo`, `LockOwner`, `LockHolderState`, `LockStatus`,
  `LockOwnerLiveness`, `LockInvalidReason`.
- **`xflock.locking` module constants:**

```python
LOCK_OWNER_FILE_PREFIX: str = "owner-"
DEFAULT_LOCK_TIMEOUT_S: float = 30.0
DEFAULT_LOCK_POLL_INTERVAL_S: float = 0.05
```

- **Signatures and types:**

```python
LockHolderState = Literal["running", "contended", "unknown", "dead", "invalid"]
LockStatus = Literal["unlocked", "empty", "locked", "unlisted", "contended", "invalid"]
LockOwnerLiveness = Literal["running", "dead", "unknown"]
LockInvalidReason = Literal[
    "foreign_entries",
    "unsupported_format",
    "unreadable_record",
    "multiple_owners",
    "not_a_lock",
]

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

def inspect_xflock(lock_path: str | os.PathLike[str]) -> LockInfo: ...
def is_valid_lock_name(name: str) -> bool: ...

class XfLock:
    lock_path: Path
    token: str
    @property
    def released(self) -> bool: ...
    def release(self) -> bool: ...

class XfLockError(Exception):
    lock_path: Path

class LockTimeoutError(XfLockError):
    lock_path: Path
    holder_token: str | None
    holder_state: LockHolderState

class LockLostError(XfLockError):
    lock_path: Path
    token: str

class ForeignEntriesLeftoverError(XfLockError):
    lock_path: Path
    token: str
    entries: tuple[str, ...]

class LockWrongProcessError(XfLockError):
    lock_path: Path
    token: str
    owner_pid: int
    current_pid: int

@dataclass(frozen=True, slots=True)
class LockOwner:
    format: str
    token: str
    host: str | None
    pid: int
    machine_id: str | None
    boot_id: str | None
    pidns: str | None
    timens: str | None
    start: int | None

@dataclass(frozen=True, slots=True)
class LockInfo:
    lock_path: Path
    status: LockStatus
    holder_state: LockOwnerLiveness | None = None
    invalid_reason: LockInvalidReason | None = None
    owner: LockOwner | None = None
    record_token: str | None = None
    foreign_entries: tuple[str, ...] = ()
    detail: str | None = None
    @property
    def token(self) -> str | None: ...
```

* * *

## Implementing `xflock` in Rust

The Rust crate ([`rust/`](../rust/), Edition 2024, MSRV `1.85`) implements
[`xflock-spec.md`](xflock-spec.md) directly so Rust, Python, and TypeScript processes
share lock directories safely on Linux, macOS, Windows, NFS, and SMB.

### Four-Layer Acyclic Architecture and Zero Third-Party Runtime Crates

`rust/src/` mirrors Python’s four-layer acyclic module layout:

1. **`protocol.rs` (`#![forbid(unsafe_code)]`):** Wire constants, public types
   (`LockOptions`, `LockHolderState`, `LockStatus`, `LockOwnerLiveness`,
   `LockInvalidReason`, `LockOwner`, `LockInfo`, `LockError`, `WithLockError`), token and
   path/name validation (`is_valid_lock_name`), pure-Rust SHA-256 and HMAC-SHA256
   `machine_id` derivation, a small reader and writer for the flat owner record, Linux
   `/proc` and `mountinfo` parsers, and the two-stage pure Rule 6 liveness evaluator.
2. **`fs.rs` (scoped `#[expect(unsafe_code)]` FFI with `// SAFETY:` comments):**
   Narrow internal `FsOps` and `ClockOps` seams, OS CSPRNG, direct Unix and Win32
   filesystem primitives, `\\?\` verbatim long-path normalization, verified local-FS
   gates, Linux SMB anomaly detection, and stale-cache timestamp refresh.
3. **`liveness.rs` (scoped `#[expect(unsafe_code)]` FFI):** `ForkSafe<T>` and
   `ReentrantLock` synchronization primitives, `pthread_atfork` fork-generation
   tracking, live host/machine-ID/boot-ID reads, and lazy OS process probes.
4. **`locking.rs` (`#![forbid(unsafe_code)]`) and `lib.rs`:** Platform-neutral Rules 1–6
   state machine, non-generic public `XfLock` handle, `with_xflock`, `acquire_xflock`,
   `release_xflock`, and read-only `inspect_xflock`.

The only runtime dependencies are `libc` on Unix and a narrow feature set of
`windows-sys` on Windows—zero other runtime crates.

### Critical Rust Standard-Library and Windows Syscall Traps

Audited against Rust’s `library/std/src/sys/fs/{windows,unix}.rs`, four OS defaults
diverge silently from `xflock` requirements and are bypassed in `rust/src/fs.rs`:

1. **Non-replacing directory renames on Windows (`MoveFileExW(..., 0)`):** Rust’s
   `std::fs::rename` calls `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` and, on
   `ERROR_ACCESS_DENIED`, falls back to `SetFileInformationByHandle(FileRenameInfoEx)`
   with `FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS`. That
   fallback can silently overwrite an existing directory symlink or NTFS junction at
   `<lock>/held`. `rust/src/fs.rs` calls Win32 `MoveFileExW(src, dst, 0)` directly on
   `\\?\` verbatim paths for directory publish (`stage -> held`) and cleanup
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
  `<lock>/stage-<token>/owner-<token>.json` never hits legacy `MAX_PATH` (260).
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
- **Async runtimes:** When integrating with `tokio` or another async runtime, do not
  sleep inside `spawn_blocking` across the retry loop (which risks blocking-pool
  starvation under contention); run short single-attempt steps and sleep on the async
  timer between polls.

See [`rust/README.md`](../rust/README.md) for the Rust public API and usage examples.

* * *

## Implementing `xflock` in TypeScript

The TypeScript package ([`typescript/`](../typescript/), ESM with `.d.mts`
declarations, `engines.node >= 20`, zero runtime dependencies) implements
[`xflock-spec.md`](xflock-spec.md) using Node.js built-ins only.

### Four-Layer Architecture and Owner Records

`typescript/src/` mirrors the same four-layer acyclic layout (`protocol.ts` → `fs.ts` →
`liveness.ts` → `locking.ts`, re-exported from `index.ts`) over an internal
`RuntimeOps` (`FsOps` and `ClockOps`) injection seam.
The seam supplies raw facts: system calls, the output of a system utility, and clocks.
Everything that decides, such as the parsers and the liveness rules, is above it and runs
in the tests as it runs in production.

- **Owner records (`protocol.ts`):** One regular expression checks the grammar of the
  record, `JSON.parse()` reads it, and one check per member follows. Every integer of a record is below 2^53, so a JavaScript number holds it
  exactly.

### Shared Generator Step Machine, Aborts, and What Blocks the Thread

- **Single step machine for sync and async APIs (`locking.ts`):** Both synchronous
  (`withXflockSync`, `acquireXflockSync`, `releaseXflockSync`, `inspectXflockSync`) and
  asynchronous (`withXflock`, `acquireXflock`, `releaseXflock`, `inspectXflock`) entry
  points execute one shared generator (`StepGen<T>`) yielding `{ sleepMs }` effects,
  eliminating drift between sync and async protocol state machines. All protocol error
  classes extend `XfLockError`.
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
  `/etc/machine-id`).
  Node `fs.constants` lacks `O_PATH` (falls back to `O_RDONLY | O_NONBLOCK`).
- **macOS:** Uses live `/usr/sbin/ioreg` (`IOPlatformUUID`), `/usr/sbin/sysctl`
  (`kern.bootsessionuuid`, `kern.boottime`), `/bin/df -P -l --` cross-checked with
  `/sbin/mount` for verified local-FS checks, and `/bin/ps` for zombie detection and
  process start time. Each utility starts a process, so a waiting acquire probes the same
  holder at most once per second. libuv routes `fs.fsyncSync` through `fcntl(F_FULLFSYNC)`
  (~10–40 ms per call) and `fs.lutimesSync` passes explicit client timestamps rather
  than `UTIME_NOW`.
- **Windows (limited):** Each acquire reads `MachineGuid` once with
  `%SystemRoot%\System32\reg.exe` (`/reg:64`).
  Pure Node cannot call the Win32 handle APIs, so:
  - Every holder is `"unknown"`, and a dead one is never reclaimed.
    Probes return at once, without a subprocess and without `process.kill(pid, 0)`
    (`XF-LIV-06`).
  - Owner records have a `start` of `null`. Python and Rust reclaim the lock of a dead
    TypeScript holder by its PID.
  - `fs.Stats` does not show reparse points that Node.js does not report as symbolic
    links.
  - `fs.renameSync` calls `MoveFileExW`, so two concurrent releases of one token can both
    return `true`.
    It also passes the flag that replaces the target, so a file or link that appears at
    `<lock>/held` between the check and the rename is replaced by the lock.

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
