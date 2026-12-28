"""
Zero-dependency, cross-platform advisory directory mutex (`xflock`).

Designed for everyday lower-bandwidth cross-process file locking in CLIs, developer tools,
and coding-agent apps, where local disks (including inside VMs and containers) and
network-backed mounts (SMB, FAT/exFAT, default-option NFSv3/v4) routinely sit behind
ordinary user paths. For hot local state, prefer SQLite (WAL mode), another transactional
database, or a single-writer daemon; for dedicated host-local regular files, kernel
advisory locks (`filelock.FileLock`) are faster.

`xflock()` (or `acquire_xflock()` with `XfLock.release()`) holds an exclusive
lock at a directory path without OS advisory locks (`flock`/`fcntl`/`LockFileEx`).
The lock path is a directory that stays for good once it is used. Acquirers stage
`<lock>/stage-<token>/owner-<token>.json`, flush it by default (`fsync=True`), and publish it
to `<lock>/held` in one atomic `os.rename()`. Releases and dead-owner reclaims retire only
`owner-<token>.json` into `<lock>/retire-<attempt_id>.json` (or unlink it in place if the disk
is too full for that rename), remove `<lock>/held` when empty, and unlink the
receipt—eliminating ABA races by construction with zero tombstones or hazard guards.

Locks held by a process proven dead on this machine (host name and keyed machine ID) and
in this PID namespace (in this boot, or—on verified local filesystems on macOS and Linux's
initial PID namespace when the token predates this boot—in an earlier boot) are reclaimed
when `reclaim_dead=True`; anything live, remote, or ambiguous fails closed. Pass
`reclaim_dead=False` for Git-style operator-only mode, which is the only mode on a Linux SMB
mount.

Contract in brief (full specification in the reference below):

- Every process sharing a lock runs as the same user, or shares a group with umask `002`
  on a setgid, non-sticky parent directory (or an equivalent POSIX/NFSv4 ACL).
- Machines sharing a lock directory have unique machine IDs (`/etc/machine-id`, the macOS
  hardware UUID, or the Windows `MachineGuid`; only a keyed hash is recorded), or pass
  `reclaim_dead=False`, which acts on no liveness inference. Cold-booted Linux and macOS
  VM/container clones with distinct kernel `boot_id` UUIDs fail closed on shared mounts
  (including `9p`); Windows VMs (which lack a kernel boot UUID) and live
  RAM-snapshot-cloned VMs or `CRIU` restores sharing a mount under the same `boot_id`
  require unique machine IDs (or hostnames) or `reclaim_dead=False`. Hostname and machine
  ID are read live on each acquire/reclaim probe so processes running before a snapshot
  pick up rotated identities immediately.
- `fsync` defaults to `True` so a power cut on delayed-allocation filesystems (such as
  ext4) leaves a complete, reboot-recoverable owner record rather than a zero-length
  wedge (~1–2 ms on local SSDs); pass `fsync=False` to opt out in fast try-lock loops.
- The lock belongs to the acquiring process: it is not reentrant, and a forked child
  neither holds nor releases it (even across PID-1 collisions in nested PID namespaces).
- The parent directory must exist unless `make_parents=True`.
- The library exclusively owns `lock_path` and everything in it; never create, edit, or
  delete entries there by hand. Operators release a stuck lock with
  `release_xflock(lock_path, token=...)`. When no process uses the lock, `lock_path` may be
  deleted. On a Linux SMB mount, it keeps an empty `.xflock` file, which saves each acquire a
  listing of `lock_path`; delete that file first.
- Not for FUSE mounts of any kind in `v0.1` (`gcsfuse`, `s3fs`, `rclone mount`, `sshfs`,
  `virtiofs` host-folder shares, or rootless container `fuse-overlayfs`). On Linux, acquire
  refuses `FUSE_SUPER_MAGIC` (`0x65735546`) mounts with `ENOTSUP`; macOS FUSE mounts remain
  unsupported without automatic runtime refusal.

Design rationale, the `xflock` specification, semantics and limits, and the
verification boundary:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md
"""

from __future__ import annotations

import contextlib
import errno
import functools
import logging
import math
import os
import secrets
import stat
import sys
import threading
import time
from collections.abc import Callable, Collection, Generator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, TypeVar

import xflock._fs as _fs
import xflock._liveness as _liveness
import xflock._protocol as _protocol
from xflock._protocol import (
    DEFAULT_LOCK_POLL_INTERVAL_S,
    DEFAULT_LOCK_TIMEOUT_S,
    LOCK_OWNER_FILE_PREFIX,
    ForeignEntriesLeftoverError,
    LockHolderState,
    LockInfo,
    LockInvalidReason,
    LockLostError,
    LockOwner,
    LockOwnerLiveness,
    LockStatus,
    LockTimeoutError,
    LockWrongProcessError,
    XfLockError,
    is_valid_lock_name,
)

__all__ = (
    "DEFAULT_LOCK_TIMEOUT_S",
    "DEFAULT_LOCK_POLL_INTERVAL_S",
    "LOCK_OWNER_FILE_PREFIX",
    "ForeignEntriesLeftoverError",
    "LockHolderState",
    "LockInfo",
    "LockInvalidReason",
    "LockLostError",
    "LockOwner",
    "LockOwnerLiveness",
    "LockStatus",
    "LockTimeoutError",
    "LockWrongProcessError",
    "XfLock",
    "XfLockError",
    "acquire_xflock",
    "inspect_xflock",
    "is_valid_lock_name",
    "release_xflock",
    "xflock",
)

log = logging.getLogger(__name__)

_T = TypeVar("_T")

_MAX_PRUNE_CANDIDATES_PER_ACQUIRE = 64
_MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER = 4
_MAX_PRUNE_SCAN_MULTIPLIER = 16
_MAX_LAST_PRUNE_ENTRIES = 4096
_LOCK_DIR_MODE = 0o775
# On Linux SMB only: an empty file in `<lock>` that says a listing found no record of xflock 0.2
# or earlier there, and that keeps those versions out for good (see `_vet_lock_dir`).
_SMB_MARKER = ".xflock"
# How often a waiter refreshes its stage, and how often one process prunes the entries of a lock.
_REFRESH_INTERVAL_S = _protocol._ENTRY_RETENTION_S / 4.0

# How often release looks again, each time with a refreshed view, before it reports a loss.
_LOSS_RECHECKS = 2

# On Linux SMB, killing a process while it opens a file can leave the file open on the server.
# Such a leaked handle blocks the rename that releases the lock until the server gives up on
# it (35 s on Samba). The slowest release measured with such a handle took 43 s.
_SMB_LEAKED_HANDLE_WAIT_S = 60.0
# Windows refuses to open an entry that is being deleted, for a moment.
_WIN_DELETE_PENDING_S = 0.05
_INSPECT_TRANSITION_RETRIES = 4

_SPACE_EXHAUSTED_ERRNOS: frozenset[int] = frozenset(
    e for e in (errno.ENOSPC, getattr(errno, "EDQUOT", None)) if e is not None
)
# What a publish rename answers while somebody holds the lock.
_CONTENTION_ERRNOS: frozenset[int] = frozenset({errno.ENOTEMPTY, errno.EEXIST})
_ACCESS_SUPPORTS_EFFECTIVE_IDS: bool = os.access in os.supports_effective_ids
_EMPTY_NAMES: frozenset[str] = frozenset()

# Per-path release serialization locks and prune throttle state.
# Reentrant locks ensure signal handlers on the same thread never deadlock, and rotating
# `_liveness._fork_generation` in forked children prevents inherited handles from releasing
# the parent's lock even when a PID-1 process forks into a new PID namespace (child PID == 1).
_release_locks_pid: int = os.getpid()
_release_locks_guard = threading.RLock()
_RELEASE_LOCKS: dict[str, tuple[threading.RLock, int]] = {}
_last_prune_pid: int = os.getpid()
_last_prune_guard = threading.RLock()
_LAST_PRUNE_MONO: dict[tuple[str, object, int], float] = {}


def _after_fork_in_child() -> None:
    """
    Rotate `_liveness._fork_generation` and reset process-local caches and locks in a forked child.

    Rotating `_fork_generation` invalidates inherited `XfLock` handles even under
    numeric PID collisions (PID 1 forking into a nested PID namespace). Fresh release
    and prune locks ensure a lock held by another thread at `fork()` time never deadlocks
    in the child, and clearing `_self_identity_cache` forces the child to recompute its
    own PID, namespace, and start-time identity.
    """
    global _release_locks_guard, _release_locks_pid
    global _last_prune_guard, _last_prune_pid
    _liveness._on_fork_in_child()
    _release_locks_guard = threading.RLock()
    _RELEASE_LOCKS.clear()
    _release_locks_pid = os.getpid()
    _last_prune_guard = threading.RLock()
    _LAST_PRUNE_MONO.clear()
    _last_prune_pid = os.getpid()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


#
# ---- Handle ----


@dataclass(frozen=True)
class XfLock:
    """
    Handle returned by `acquire_xflock()` for split acquire/release lock flows,
    bound to the acquisition's `token` and the acquiring process.

    Public attributes are `lock_path`, `token`, and `released`. A forked child neither
    holds nor releases its parent's lock, even when a PID-1 process forks into a nested
    PID namespace whose child also has PID 1. For deliberate cross-process operator
    recovery, call `release_xflock(lock_path, token=...)`.
    """

    lock_path: Path
    token: str
    _owner_pid: int = field(default_factory=os.getpid, repr=False, compare=False)
    _fork_generation: object = field(
        default_factory=lambda: _liveness._fork_generation, init=False, repr=False, compare=False
    )
    _lock: threading.RLock = field(
        default_factory=threading.RLock, init=False, repr=False, compare=False
    )
    _released: bool = field(default=False, init=False, repr=False, compare=False)

    def _is_acquiring_process(self) -> bool:
        return (
            os.getpid() == self._owner_pid and self._fork_generation is _liveness._fork_generation
        )

    @property
    def released(self) -> bool:
        """`True` once this handle has released its acquisition."""
        return self._released

    def release(self) -> bool:
        """
        Release this acquisition if `lock_path` still holds it.

        Inside `with xflock(...)`, an early or signal-handler `release()` ends the
        critical section cleanly and prevents a duplicate release or spurious
        `LockLostError` on `with`-block exit.

        Returns:
            `True` if this call released the lock; `False` if the lock was no longer
            held by this acquisition. Repeated wrong answers from a network filesystem can
            also cause `False`: the lock may then still be held, and calling `release()`
            again is safe.

        Raises:
            LockWrongProcessError: If called from a process other than the acquiring process
                (for example, a forked child).
            ForeignEntriesLeftoverError: If the lock was released, but foreign entries kept
                `lock_path` from being removed.
            OSError: On other filesystem errors; the lock may still be held and retrying
                `release()` is safe.
        """
        if not self._is_acquiring_process():
            current_pid = os.getpid()
            raise LockWrongProcessError(
                f"refusing to release lock {self.lock_path} from pid {current_pid}: it was "
                f"acquired by pid {self._owner_pid}, and a forked child never owns its parent's "
                f"lock (use release_xflock(lock_path, token=...) for a deliberate "
                f"cross-process release)",
                lock_path=self.lock_path,
                token=self.token,
                owner_pid=self._owner_pid,
                current_pid=current_pid,
            )
        with self._lock:
            if self._released:
                return False
            try:
                released = _release_checked(_protocol._held_dir(self.lock_path), token=self.token)
            except ForeignEntriesLeftoverError:
                # Ownership was retired cleanly; only directory removal was blocked by foreign files.
                object.__setattr__(self, "_released", True)
                raise
            if released:
                object.__setattr__(self, "_released", True)
            return released

    def _release_for_context_exit(self) -> bool:
        """
        Release at the exit of a context manager.

        Returns `True` if this handle (including an earlier or reentrant signal-handler
        `release()` call) released the lock, and `False` only if the lock was lost
        externally.
        """
        if not self._is_acquiring_process():
            return True
        # `release()` returns `False` too if this handle has already released the lock, even if a
        # signal handler did so during the call.
        return self.release() or self._released


def _poll_jitter() -> float:
    """Return a uniform jitter multiplier in `[0.5, 1.5]` without mutating global `random` state."""
    return 0.5 + secrets.randbelow(1001) / 1000.0


#
# ---- `<lock>/` and Directory Helpers ----
#
# `<lock>` is the path of the caller. Internally, `path` (or `held`) is `<lock>/held`, which
# exists with the record in it while the lock is held, and `held.parent` is `<lock>`, which holds
# the `stage-`, `retire-` and `clean-` entries.


def _is_missing_error(exc: OSError) -> bool:
    return isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE


def _not_a_lock_dir(lock_dir: Path, *, symlink: bool) -> NotADirectoryError:
    what = "a symlink or reparse point" if symlink else "not a directory"
    return NotADirectoryError(errno.ENOTDIR, f"lock path is {what}", str(lock_dir))


def _mkdir_lock_dir(lock_dir: Path) -> None:
    """
    `mkdir(<lock>)`, failing with `FileExistsError` also when it is refused for a `<lock>` that
    exists. A system can answer a permission error before `EEXIST`, as Windows does for a
    `<lock>` that an administrator made in a directory that this process cannot write.
    """
    try:
        _fs._retry_eintr(os.mkdir, lock_dir, _LOCK_DIR_MODE)
    except PermissionError as exc:
        if not os.path.lexists(lock_dir):
            raise
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(lock_dir)) from exc


def _refuse_lock_dir_that_is_not_one(lock_dir: Path, *, deadline: float = math.inf) -> None:
    """
    Raise `NotADirectoryError` if `<lock>` is a symlink, a reparse point or no directory.
    An absent `<lock>`, or another error, is left to the steps that follow.
    """
    try:
        st = _fs._lstat_dir_or_recheck_smb(lock_dir, deadline=deadline)
    except NotADirectoryError:
        raise _not_a_lock_dir(lock_dir, symlink=False) from None
    if _fs._is_symlink_or_reparse_point(st):
        raise _not_a_lock_dir(lock_dir, symlink=True)


def _ensure_lock_dir(held: Path, *, deadline: float = math.inf) -> Path:
    """
    Create `<lock>` (the parent of `held`) if it is missing, refusing symlinks and non-dirs.

    Nothing in xflock removes it again. A directory that disappears while others use it would
    make every step in it fail in ways that differ between file systems.
    """
    lock_dir = held.parent
    try:
        _fs._retry_win_permission(functools.partial(_mkdir_lock_dir, lock_dir))
        return lock_dir
    except FileExistsError:
        pass
    _refuse_lock_dir_that_is_not_one(lock_dir, deadline=deadline)
    return lock_dir


def _refuse_fuse_mount(directory: Path) -> None:
    if _fs._is_linux_fuse_mount(directory):
        raise OSError(
            errno.ENOTSUP,
            "this directory is on a FUSE mount, and xflock does not support FUSE file systems",
            str(directory),
        )


def _try_rmdir_empty_lock(path: Path, *, retry_win_deadline: float | None = None) -> bool:
    """Remove an unlocked empty lock directory after verifying it is not a symlink/reparse point."""
    try:
        st = _fs._retry_eintr(os.lstat, path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
        return False
    try:
        if sys.platform == "win32" and retry_win_deadline is not None:
            _fs._retry_win_permission(
                functools.partial(os.rmdir, path), deadline=retry_win_deadline
            )
        else:
            _fs._retry_eintr(os.rmdir, path)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _create_empty_exclusive_file(path: Path) -> None:
    _fs._close(_fs._retry_eintr(os.open, path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o664))


def _probe_fs_now(held: Path) -> float:
    """Measure filesystem clock by creating and removing an ephemeral `<lock>/retire-<id>.json`."""
    probe = held.parent / f"retire-{_protocol._new_lock_token()}.json"
    try:
        _fs._retry_win_permission(functools.partial(_create_empty_exclusive_file, probe))
        return _fs._retry_eintr(os.lstat, probe).st_mtime
    except OSError:
        return time.time()
    finally:
        with contextlib.suppress(OSError):
            _fs._retry_eintr(os.unlink, probe)


@contextlib.contextmanager
def _serialize_in_process_release(lock_path: Path) -> Generator[None, None, None]:
    global _release_locks_guard, _release_locks_pid
    pid = os.getpid()
    if _release_locks_pid != pid:
        # Guard against native C `fork()` calls that bypass Python's `register_at_fork`.
        _release_locks_guard = threading.RLock()
        _RELEASE_LOCKS.clear()
        _release_locks_pid = pid
    guard_lock = _release_locks_guard
    key = os.path.normcase(os.path.join(os.path.realpath(lock_path.parent), lock_path.name))
    with guard_lock:
        entry = _RELEASE_LOCKS.get(key)
        if entry is None:
            guard = threading.RLock()
            _RELEASE_LOCKS[key] = (guard, 1)
        else:
            guard, count = entry
            _RELEASE_LOCKS[key] = (guard, count + 1)
    try:
        with guard:
            yield
    finally:
        with guard_lock:
            entry = _RELEASE_LOCKS.get(key)
            if entry is not None and entry[0] is guard:
                if entry[1] <= 1:
                    del _RELEASE_LOCKS[key]
                else:
                    _RELEASE_LOCKS[key] = (guard, entry[1] - 1)


def _find_single_owner_file_name(entries: list[str], expected_owner_file: str | None) -> str | None:
    if len(entries) != 1:
        return None
    name = entries[0]
    if expected_owner_file is not None:
        return name if name == expected_owner_file else None
    return name if _protocol._OWNER_FILE_RE.fullmatch(name) is not None else None


def _remove_flat_dir(detached: Path, *, owner_file: str | None = None) -> None:
    """Remove a staged/detached directory holding at most one regular `owner-<token>.json`."""
    expected_name = owner_file
    if (
        expected_name is None
        and (m := _protocol._STAGE_ENTRY_RE.fullmatch(detached.name)) is not None
    ):
        expected_name = _protocol._owner_filename(m.group(1))
    try:
        st = _fs._retry_eintr(os.lstat, detached)
    except FileNotFoundError:
        return
    if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(f"refusing to remove non-directory: {detached}")
    target_name = expected_name
    if target_name is None:
        with contextlib.suppress(FileNotFoundError):
            target_name = _find_single_owner_file_name(_fs._retry_eintr(os.listdir, detached), None)
    if target_name is not None:
        file_path = detached / target_name
        with contextlib.suppress(FileNotFoundError):
            fst = _fs._retry_eintr(os.lstat, file_path)
            if _fs._is_symlink_or_reparse_point(fst) or not stat.S_ISREG(fst.st_mode):
                raise OSError(f"refusing to remove non-regular {target_name!r} in {detached}")
            _fs._retry_win_permission(functools.partial(os.unlink, file_path))
    with contextlib.suppress(FileNotFoundError):
        _fs._retry_win_permission(functools.partial(os.rmdir, detached))


#
# ---- Pruning of `<lock>` Entries (Rule 5: `stage-<tok>/`, `retire-<id>.json`, `clean-<id>/`) ----


_EntryVerdict = Literal["empty", "abandoned", "valid", "skip"]


def _verify_entry_dir(
    dir_path: Path,
    *,
    kind: Literal["stage", "clean"],
    suffix_token: str | None,
) -> tuple[_EntryVerdict, str | None]:
    try:
        st = _fs._retry_eintr(os.lstat, dir_path)
    except OSError:
        return "skip", None
    if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
        return "skip", None
    try:
        entries = _fs._retry_eintr(os.listdir, dir_path)
    except OSError:
        return "skip", None
    if not entries:
        return "empty", None
    if len(entries) != 1:
        return "skip", None
    entry = entries[0]
    m = _protocol._OWNER_FILE_RE.fullmatch(entry)
    if m is None:
        return "skip", None
    file_token = m.group(1)
    if kind == "stage" and (suffix_token is None or file_token != suffix_token):
        return "skip", None
    if kind == "clean" and suffix_token is not None and file_token != suffix_token:
        return "skip", None
    try:
        read_status, raw = _fs._read_regular_file(dir_path / entry, _protocol._MAX_OWNER_BYTES)
        if read_status != "ok" or raw is None:
            return "skip", None
    except OSError:
        return "skip", None
    if len(raw) == 0:
        return "abandoned", entry
    if _protocol._parse_owner_record(raw, filename_token=file_token) is None:
        return "skip", None
    return "valid", entry


def _remove_verified_cleanup_dir(cleanup_path: Path, *, suffix_token: str | None) -> bool:
    verdict, owner_entry = _verify_entry_dir(cleanup_path, kind="clean", suffix_token=suffix_token)
    if verdict == "skip":
        return False
    if verdict in {"valid", "abandoned"} and owner_entry is not None:
        file_path = cleanup_path / owner_entry
        with contextlib.suppress(FileNotFoundError):
            fst = _fs._retry_eintr(os.lstat, file_path)
            if _fs._is_symlink_or_reparse_point(fst) or not stat.S_ISREG(fst.st_mode):
                return False
            _fs._retry_win_permission(functools.partial(os.unlink, file_path))
    with contextlib.suppress(FileNotFoundError):
        _fs._retry_win_permission(functools.partial(os.rmdir, cleanup_path))
    return True


def _prune_verified_entry_dir(
    lock_dir: Path,
    entry_path: Path,
    *,
    kind: Literal["stage", "clean"],
    suffix_token: str | None,
    now_s: float,
) -> bool:
    try:
        st = _fs._retry_eintr(os.lstat, entry_path)
    except FileNotFoundError:
        return False
    if (
        _fs._is_symlink_or_reparse_point(st)
        or not stat.S_ISDIR(st.st_mode)
        or (now_s - st.st_mtime) <= _protocol._ENTRY_RETENTION_S
    ):
        return False
    verdict, _owner_entry = _verify_entry_dir(entry_path, kind=kind, suffix_token=suffix_token)
    if verdict == "skip":
        return False
    if verdict == "empty":
        with contextlib.suppress(FileNotFoundError):
            _fs._retry_win_permission(functools.partial(os.rmdir, entry_path))
            return True
        return False
    if kind == "clean":
        return _remove_verified_cleanup_dir(entry_path, suffix_token=None)
    # Detach expired `stage-<token>/` into `clean-<id>/` BEFORE unlinking `owner-<token>.json`
    # so a paused acquirer can never publish an emptied `stage-<token>/` into `<lock>/held`.
    cleanup_path = lock_dir / f"clean-{_protocol._new_lock_token()}"
    try:
        _fs._retry_win_permission(functools.partial(os.rename, entry_path, cleanup_path))
    except FileNotFoundError:
        return False
    _remove_verified_cleanup_dir(cleanup_path, suffix_token=suffix_token)
    return True


def _retire_receipt_age_s(st: os.stat_result, now_s: float) -> float:
    """Receipt age: `now_s - max(st_mtime, st_ctime)` on POSIX (`st_mtime` on Windows)."""
    ref = st.st_mtime if sys.platform == "win32" else max(st.st_mtime, st.st_ctime)
    return now_s - ref


def _prune_verified_retire_file(
    lock_dir: Path,
    name: str,
    *,
    now_s: float,
) -> bool:
    file_path = lock_dir / name
    try:
        st = _fs._retry_eintr(os.lstat, file_path)
    except OSError:
        return False
    if (
        _fs._is_symlink_or_reparse_point(st)
        or not stat.S_ISREG(st.st_mode)
        or st.st_size > _protocol._MAX_OWNER_BYTES
        or _retire_receipt_age_s(st, now_s) <= _protocol._ENTRY_RETENTION_S
    ):
        return False
    try:
        read_status, raw = _fs._read_regular_file(file_path, _protocol._MAX_OWNER_BYTES)
    except OSError:
        return False
    if read_status != "ok" or raw is None:
        return False
    if raw and _protocol._parse_owner_record(raw) is None:
        return False
    with contextlib.suppress(FileNotFoundError):
        _fs._retry_win_permission(functools.partial(os.unlink, file_path))
        return True
    return False


def _prune_expired_entries(
    held: Path,
    *,
    now_s: float | None = None,
    exclude_names: frozenset[str] = _EMPTY_NAMES,
    max_entries: int | None = _MAX_PRUNE_CANDIDATES_PER_ACQUIRE,
) -> bool:
    """
    Prune protocol entries of `<lock>/` (the parent of `held`) older than the retention of 1 h
    (Rule 5): `stage-<token>/` (detached via `clean-<id>/` first), `retire-<attempt_id>.json`
    (aged via `max(st_mtime, st_ctime)` on POSIX), and `clean-<id>/`. Every other name
    (including `held`, records of older versions, and NFS `.nfs*`) is ignored and never
    touched. Never infers liveness.

    Lists a bounded number of names without pre-statting the full directory and caps per-call
    work (`max_entries`, default 64 pruned entries) while advancing past unprunable entries so
    head-of-line leftovers cannot starve later expired entries.
    """
    lock_dir = held.parent
    try:
        st_lt = _fs._retry_eintr(os.lstat, lock_dir)
    except FileNotFoundError:
        return False
    except OSError:
        log.debug("Could not stat %s for expired lock entries", lock_dir)
        return False
    if _fs._is_symlink_or_reparse_point(st_lt) or not stat.S_ISDIR(st_lt.st_mode):
        log.debug("Refusing to scan non-directory %s for expired lock entries", lock_dir)
        return False

    pruned_any = False
    pruned_count = 0
    expired_attempts = 0
    max_expired_attempts = (
        None if max_entries is None else max_entries * _MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER
    )
    max_scanned = (
        None if max_entries is None else max(1024, max_entries * _MAX_PRUNE_SCAN_MULTIPLIER)
    )
    resolved_now: float | None = now_s

    try:
        for name in _fs._scan_dir_names(lock_dir, max_scanned):
            if max_entries is not None and pruned_count >= max_entries:
                break
            if max_expired_attempts is not None and expired_attempts >= max_expired_attempts:
                break
            if name in exclude_names:
                continue
            m_stage = _protocol._STAGE_ENTRY_RE.fullmatch(name)
            m_retire = None if m_stage else _protocol._RETIRE_ENTRY_RE.fullmatch(name)
            m_clean = None if (m_stage or m_retire) else _protocol._CLEAN_ENTRY_RE.fullmatch(name)
            if not (m_stage or m_retire or m_clean):
                continue
            entry_path = lock_dir / name
            try:
                est = _fs._retry_eintr(os.lstat, entry_path)
            except OSError:
                continue
            if _fs._is_symlink_or_reparse_point(est):
                continue
            if stat.S_ISDIR(est.st_mode) and (m_stage is not None or m_clean is not None):
                if resolved_now is None:
                    resolved_now = _probe_fs_now(held)
                if (resolved_now - est.st_mtime) <= _protocol._ENTRY_RETENTION_S:
                    continue
                expired_attempts += 1
                kind: Literal["stage", "clean"] = "stage" if m_stage is not None else "clean"
                suffix_tok = m_stage.group(1) if m_stage is not None else None
                with contextlib.suppress(OSError):
                    if _prune_verified_entry_dir(
                        lock_dir,
                        entry_path,
                        kind=kind,
                        suffix_token=suffix_tok,
                        now_s=resolved_now,
                    ):
                        pruned_any = True
                        pruned_count += 1
            elif m_retire is not None and stat.S_ISREG(est.st_mode):
                if resolved_now is None:
                    resolved_now = _probe_fs_now(held)
                if _retire_receipt_age_s(est, resolved_now) <= _protocol._ENTRY_RETENTION_S:
                    continue
                expired_attempts += 1
                with contextlib.suppress(OSError):
                    if _prune_verified_retire_file(
                        lock_dir,
                        name,
                        now_s=resolved_now,
                    ):
                        pruned_any = True
                        pruned_count += 1
    except OSError:
        log.debug("Could not scan %s for expired lock entries", lock_dir)
    return pruned_any


def _maybe_prune_expired_entries(state: _AcquireState) -> bool:
    """
    Throttle post-commit pruning to at most once per quarter of the retention per
    `(lock_path, fork_generation, pid)`, and skip pruning on `timeout == 0` try-locks.
    """
    global _last_prune_guard, _last_prune_pid
    if state.timeout == 0:
        return False
    pid = os.getpid()
    if _last_prune_pid != pid:
        # Guard against native C `fork()` bypassing `os.register_at_fork`.
        _last_prune_guard = threading.RLock()
        _LAST_PRUNE_MONO.clear()
        _last_prune_pid = pid
    guard = _last_prune_guard
    key = (os.path.normcase(os.fspath(state.path)), _liveness._fork_generation, pid)
    now_mono = time.monotonic()
    with guard:
        last = _LAST_PRUNE_MONO.get(key)
        if last is not None and (now_mono - last) < _REFRESH_INTERVAL_S:
            return False
        if len(_LAST_PRUNE_MONO) >= _MAX_LAST_PRUNE_ENTRIES:
            _LAST_PRUNE_MONO.clear()
        _LAST_PRUNE_MONO[key] = now_mono

    now_s: float | None = None
    with contextlib.suppress(OSError):
        now_s = _fs._retry_eintr(os.lstat, state.path).st_mtime
    try:
        return _prune_expired_entries(state.path, now_s=now_s)
    except BaseException:
        with guard:
            if _LAST_PRUNE_MONO.get(key) == now_mono:
                _LAST_PRUNE_MONO.pop(key, None)
        raise


#
# ---- Staging & Optional Durability (Rule 3.2) ----


class _StageVanishedError(Exception):
    """
    Raised by `_prepare_stage_dir()` when the stage or `<lock>` is missing, when the
    `MKDIR` of the stage was retransmitted (`EEXIST`), or on a transient SMB error. The caller
    stages again. Flush or `close()` failures never raise `_StageVanishedError`.
    """

    def __init__(self, error: OSError) -> None:
        super().__init__(str(error))
        self.error: OSError = error


def _prepare_stage_dir(
    held: Path, token: str, *, fsync: bool = True, deadline: float = math.inf
) -> tuple[Path, int]:
    """
    Stage `<lock>/stage-<token>/owner-<token>.json` to publish as `held`, making `<lock>`.

    Returns the stage, and the owner of the record as the file system reports it to `fstat`:
    the user that this process is on that file system, which an NFS server can map.
    """
    encoded = _protocol._serialize_owner_record(token, _liveness._build_owner_identity())
    owner_name = _protocol._owner_filename(token)
    lock_dir = held.parent
    candidate = lock_dir / f"stage-{token}"
    stage_dir: Path | None = None
    fd = -1
    try:
        for attempt in range(2):
            try:
                _ensure_lock_dir(held, deadline=deadline)
                _fs._retry_win_permission(functools.partial(os.mkdir, candidate, _LOCK_DIR_MODE))
                break
            except FileExistsError as exc:
                # Retransmitted NFS MKDIR whose first reply was lost; clean empty dir & restage.
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.rmdir, candidate)
                raise _StageVanishedError(exc) from exc
            except OSError as exc:
                if not (_is_missing_error(exc) or _fs._is_linux_smb_transient_error(exc, held)):
                    raise
                # Someone deleted `<lock>`, or this client has an old view of it.
                _fs._drop_stale_dir_cache(lock_dir.parent, lock_dir)
                if attempt > 0:
                    raise _StageVanishedError(exc) from exc
        stage_dir = candidate
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _fs._O_NOFOLLOW | _fs._O_CLOEXEC | _fs._O_BINARY
        )
        try:
            # Mode 0o664 (umask-masked) allows shared-group reclaimers under umask 002 to utime.
            fd = _fs._retry_eintr(os.open, stage_dir / owner_name, flags, 0o664)
        except (FileNotFoundError, FileExistsError) as exc:
            raise _StageVanishedError(exc) from exc
        written = 0
        while written < len(encoded):
            n = _fs._retry_eintr(os.write, fd, encoded[written:])
            if n <= 0:
                raise OSError("short write while staging lock owner record")
            written += n
        if fsync:
            _fs._fsync_if_supported(fd)
        record_uid = _fs._retry_eintr(os.fstat, fd).st_uid
        # Detach fd before closing it so NFS close-time flush errors are never double-closed.
        fd_to_close = fd
        fd = -1
        _fs._close(fd_to_close)
        if fsync and not _fs._fsync_dir_if_supported(stage_dir):
            raise _StageVanishedError(
                FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(stage_dir))
            )
        return stage_dir, record_uid
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                _fs._close(fd)
        if stage_dir is not None:
            with contextlib.suppress(OSError):
                _remove_flat_dir(stage_dir, owner_file=owner_name)
        raise


#
# ---- Lock Path Inspection (Rule 2) ----


def _retry_delete_pending(op: Callable[[], _T]) -> _T:
    return _fs._retry_win_permission(op, deadline=time.monotonic() + _WIN_DELETE_PENDING_S)


def _lstat_dir(
    path: Path, what: str, *, raise_on_error: bool, deadline: float
) -> os.stat_result | _protocol._LockInspection:
    """
    `lstat` of `path` if it is a real directory, otherwise the inspection that says what it is
    (`"absent"`, `"not_a_dir"`, or `"io_error"`). Lists nothing.
    """
    try:
        st = _retry_delete_pending(
            functools.partial(_fs._lstat_dir_or_recheck_smb, path, deadline=deadline)
        )
    except FileNotFoundError:
        return _protocol._LockInspection("absent")
    except NotADirectoryError:
        return _protocol._LockInspection("not_a_dir", detail=f"{what} is not a directory: {path}")
    except OSError as exc:
        if exc.errno in _fs._NOFOLLOW_ERRNOS:
            return _protocol._LockInspection("not_a_dir", detail=f"{what} is a symlink: {path}")
        if raise_on_error:
            raise
        if exc.errno == errno.ESTALE:
            return _protocol._LockInspection("absent")
        return _protocol._LockInspection("io_error", detail=str(exc))
    if _fs._is_symlink_or_reparse_point(st):
        return _protocol._LockInspection(
            "not_a_dir", detail=f"{what} is a symlink or reparse point: {path}"
        )
    return st


def _lstat_lock_dir(
    held: Path, *, raise_on_error: bool, deadline: float
) -> os.stat_result | _protocol._LockInspection:
    """
    `_lstat_dir()` of `held`. If it is absent or no directory, `<lock>` may be the reason (a
    link, or a file), and then the inspection says so.
    """
    got = _lstat_dir(
        held, "held directory of the lock", raise_on_error=raise_on_error, deadline=deadline
    )
    if isinstance(got, _protocol._LockInspection) and got.kind in {"absent", "not_a_dir"}:
        outer = _lstat_dir(held.parent, "lock path", raise_on_error=False, deadline=deadline)
        if isinstance(outer, _protocol._LockInspection) and outer.kind == "not_a_dir":
            return outer
    return got


def _is_record_in_place(lock_path: Path, owner_name: str) -> bool:
    """
    Whether `lstat` shows a real directory at `lock_path` (`<lock>/held`) and a regular file
    `owner_name` in it.
    The name carries the token, so nothing needs to be listed or read to know the holder.
    """
    try:
        st = _fs._retry_eintr(os.lstat, lock_path)
        if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
            return False
        st = _fs._retry_eintr(os.lstat, lock_path / owner_name)
        return stat.S_ISREG(st.st_mode) and not _fs._is_symlink_or_reparse_point(st)
    except OSError:
        return False


def _inspect_lock_path(
    lock_path: Path,
    *,
    raise_on_error: bool = False,
    tokens: Collection[str] = (),
    deadline: float = math.inf,
) -> _protocol._LockInspection:
    """
    Inspect `lock_path` (`<lock>/held`) into `"absent"`, `"not_a_dir"`, `"empty"`, `"valid"`,
    `"unlisted"`, `"unexpected"`, or `"io_error"`. `deadline` limits the recheck of a path that
    is not a directory (Linux SMB).

    `tokens` are those whose records the caller looks for. Their names are enough, so these
    records are not opened, and may be damaged. A release sets `raise_on_error`: it gets an I/O
    error as such, and `"absent"` if only the record of another holder is there.

    Unified path-based implementation across POSIX, macOS, and Windows: refuses symlinks
    and reparse points via `os.lstat`, reads `owner-<token>.json` through `_read_regular_file`
    (`O_NOFOLLOW | O_NONBLOCK` on POSIX, `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT` on
    Windows), and retries bounded in-flight transitions and Windows `STATUS_DELETE_PENDING`.
    Operational `OSError`s (`EMFILE`, `EIO`, `EACCES`, `ETIMEDOUT`, etc.) produce `"io_error"`
    so callers report `holder_state="unknown"` rather than advising deletion of a healthy lock.
    """
    got = _lstat_lock_dir(lock_path, raise_on_error=raise_on_error, deadline=deadline)
    if isinstance(got, _protocol._LockInspection):
        return got
    mtime = got.st_mtime

    def _bad(detail: str) -> _protocol._LockInspection:
        return _protocol._LockInspection("unexpected", mtime, detail=detail)

    def _failed(exc: OSError) -> _protocol._LockInspection:
        """What an error from inside `<lock>/held` means, which may be gone by now."""
        now = _lstat_lock_dir(lock_path, raise_on_error=raise_on_error, deadline=deadline)
        if isinstance(now, _protocol._LockInspection):
            return now
        if raise_on_error:
            raise exc
        return _protocol._LockInspection("io_error", mtime, detail=str(exc))

    wanted = list(map(_protocol._owner_filename, tokens))
    if not _fs._may_look_into(lock_path):
        # If one process lists `held`, or opens a record in it, while others publish or release,
        # the kernel of this client can block them all for good (XF-INS-05). So only look for
        # records whose names are known. `lstat` can still show one that is gone, while setting
        # its timestamp asks the server.
        for entry in wanted:
            try:
                st = _fs._retry_eintr(os.lstat, lock_path / entry)
            except OSError as exc:
                if _is_missing_error(exc):
                    continue
                return _failed(exc)
            if stat.S_ISREG(st.st_mode) and _fs._touch_owner_file_best_effort(lock_path, entry):
                return _protocol._LockInspection("valid", mtime, owner_file=entry)
        return _protocol._LockInspection("unlisted", mtime)

    for attempt in range(_INSPECT_TRANSITION_RETRIES):
        try:
            entries = _retry_delete_pending(functools.partial(os.listdir, lock_path))
        except FileNotFoundError:
            return _protocol._LockInspection("absent")
        except OSError as exc:
            if exc.errno == errno.ESTALE and attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                continue  # Another directory is there now.
            return _failed(exc)
        if not entries:
            return _protocol._LockInspection("empty", mtime)
        # A holder may release its lock although foreign entries are in it.
        entry = next((name for name in wanted if name in entries), entries[0])
        if entry not in wanted:
            if raise_on_error and wanted and any(map(_protocol._OWNER_FILE_RE.fullmatch, entries)):
                return _protocol._LockInspection("absent")
            if len(entries) > 1:
                return _bad(f"the held directory contains {len(entries)} entries")
        m = _protocol._OWNER_FILE_RE.fullmatch(entry)
        if m is None:
            return _bad(f"unexpected entry {entry!r} in the held directory")

        try:
            if entry in wanted:
                st = _retry_delete_pending(functools.partial(os.lstat, lock_path / entry))
                if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISREG(st.st_mode):
                    return _bad(f"unreadable {entry}")
                return _protocol._LockInspection("valid", mtime, owner_file=entry)
            _, raw = _retry_delete_pending(
                functools.partial(
                    _fs._read_regular_file, lock_path / entry, _protocol._MAX_OWNER_BYTES
                )
            )
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue  # The listing is out of date.
                if _try_rmdir_empty_lock(lock_path):
                    return _protocol._LockInspection("absent")
            elif exc.errno in _fs._NOFOLLOW_OR_NONREG_ERRNOS:
                return _bad(f"unreadable {entry}")
            return _failed(exc)
        # What is no regular file, or too large, is as unreadable as an empty file.
        info, parse_detail = _protocol._parse_owner_record_with_detail(
            raw or b"", filename=entry, filename_token=m.group(1)
        )
        if info is None:
            return _bad(parse_detail)
        return _protocol._LockInspection("valid", mtime, info=info, owner_file=entry)
    raise AssertionError("unreachable")  # pragma: no cover


#
# ---- Cross-User Helpers & Timeout Diagnostics ----


def _with_cross_user_hint(exc: OSError, action: str) -> PermissionError:
    return PermissionError(
        exc.errno, f"{exc.strerror or exc} ({action}; {_protocol._CROSS_USER_HINT})", exc.filename
    )


def _is_transient_denial(exc: OSError) -> bool:
    return isinstance(exc, PermissionError) or exc.errno == errno.EBUSY


_TimeoutVerdict = Literal[
    "self", "running", "unverified", "unknown", "dead", "contended", "invalid", "io_error"
]
_HOLDER_STATES: dict[_TimeoutVerdict, LockHolderState] = {
    "self": "running",
    "running": "running",
    "unverified": "unknown",
    "unknown": "unknown",
    "dead": "dead",
    "contended": "contended",
    "invalid": "invalid",
    "io_error": "unknown",
}


def _judge_holder_at_timeout(insp: _protocol._LockInspection, lock_path: Path) -> _TimeoutVerdict:
    if insp.kind == "io_error":
        return "io_error"
    if insp.kind in {"unexpected", "not_a_dir"}:
        return "invalid"
    if (owner := insp.info) is None:
        return "contended"
    verdict = _liveness._probe_owner_liveness_verdict(owner, lock_path=lock_path, token=insp.token)
    if verdict == "verified":
        return "self" if owner["pid"] == os.getpid() else "running"
    if verdict == "dead":
        return "dead"
    if verdict == "unverified":
        return "unverified"
    return "unknown"


def _format_timeout_message(
    lock_path: Path,
    timeout: float,
    insp: _protocol._LockInspection,
    now_s: float,
    *,
    verdict: _TimeoutVerdict,
    reclaim_dead: bool = True,
    last_denied: OSError | None = None,
    stage_error: OSError | None = None,
) -> str:
    if verdict == "io_error":
        detail = f"could not inspect lock path: {insp.detail or 'I/O error'}"
        action = (
            "the holder state is unknown because reading the lock path failed (do not delete "
            "the lock without verifying no process holds it): check filesystem health, "
            "permissions, or open-file limits, then retry"
        )
    elif verdict == "invalid":
        detail = insp.detail or "unexpected lock path state"
        if detail.startswith(_protocol._UNSUPPORTED_FORMAT_DETAIL):
            action = (
                "a newer version of xflock holds this lock: do not remove it; upgrade "
                "xflock in this program"
            )
        else:
            action = (
                f"this is not a valid xflock lock: check that this is the path "
                f"you meant to lock, and look at what it contains before you change anything, "
                f"because it may be other data or a lock in use "
                f"(see Operator Recovery in {_protocol._REFERENCE_URL})"
            )
    elif verdict != "contended" and insp.token is not None:
        owner = insp.info or {}
        detail = (
            f"held by pid={owner['pid']} host={owner['host'] or '?'!r} token={insp.token} "
            f"age={max(0.0, now_s - insp.mtime):.1f}s"
        )
        release = f"release_xflock({str(lock_path)!r}, token={insp.token!r})"
        if verdict == "self":
            action = (
                "this process holds the lock, and the lock is not reentrant: acquiring it "
                "again cannot succeed until this process releases it"
            )
        elif verdict == "running":
            action = (
                "the holder is running on this machine (a live process has its PID and start "
                "time), so the lock is in use: wait for it, or pass a longer timeout"
            )
        elif verdict == "dead" and not reclaim_dead:
            action = (
                f"the holder is not running, but its lock was not reclaimed (reclaim_dead=False): "
                f"once you have confirmed that, release the lock with {release}"
            )
        elif verdict == "dead":
            action = (
                f"the holder is not running, but its lock was not reclaimed before the timeout "
                f"({_protocol._CROSS_USER_HINT}): "
                f"retry, or once you have confirmed that, release the lock with {release}"
            )
        elif verdict == "unverified":
            whose = " (this process)" if owner.get("pid") == os.getpid() else ""
            action = (
                f"a process with the holder's PID{whose} exists on this machine, but its start "
                f"time could not be checked against the record, so this process cannot prove "
                f"that the holder has exited: if the holder is no longer running, "
                f"release the lock with {release}"
            )
        else:
            action = (
                f"this process cannot prove that the holder has exited (it may run on "
                f"another host, in another container or PID namespace, or in an earlier "
                f"boot): if that process is no longer running, release the lock with {release}"
            )
    elif stage_error is not None:
        detail = f"could not prepare the lock in {lock_path}: {stage_error}"
        action = (
            "something may have removed that directory, or this machine may see an outdated "
            "copy of it on a network drive: retry, or pass a longer timeout"
        )
    else:
        detail = "contended by another process"
        action = "retry, or pass a longer timeout"
        if insp.kind == "unlisted":
            action += (
                f"; xflock does not look for the holder on a Linux SMB mount, but the held "
                f"directory of the lock shows it (see Operator Recovery in "
                f"{_protocol._REFERENCE_URL})"
            )
    message = f"could not acquire lock {lock_path} within {timeout:g}s ({detail}); {action}"
    if last_denied is not None:
        message += f"; the last attempt to publish the lock was refused with {last_denied}"
    return message


#
# ---- Unified Retirement Protocol (Rule 4) ----


def _check_release_inspection(path: Path, insp: _protocol._LockInspection, *, token: str) -> bool:
    if insp.kind in {"absent", "empty"}:
        # An empty directory at `path` (`<lock>/held`) means `owner-<token>.json` was already
        # retired: report False (`LockLostError`), never `OSError`.
        return False
    if insp.kind == "not_a_dir":
        raise NotADirectoryError(f"refusing to release lock {path.parent}: {insp.detail}")
    if insp.kind in {"unexpected", "io_error"}:
        raise OSError(f"refusing to release lock {path.parent}: {insp.detail}")
    return insp.token == token


def _verify_retire_receipt(lock_dir: Path, retire_name: str, *, token: str) -> bool:
    """Return `True` if `<lock>/<retire_name>` is our lost-reply retirement receipt."""
    for attempt in range(3):
        try:
            st_lt = _fs._lstat_dir_or_recheck_smb(lock_dir)
        except OSError as exc:
            if _fs._is_linux_smb_transient_error(exc, lock_dir) and attempt < 2:
                _fs._revalidate_parent_dir(lock_dir.parent)
                time.sleep(_fs._WIN_RETRY_POLL_S)
                continue
            return False
        if _fs._is_symlink_or_reparse_point(st_lt):
            return False
        try:
            read_status, raw = _fs._read_regular_file(
                lock_dir / retire_name, _protocol._MAX_OWNER_BYTES
            )
        except OSError as exc:
            if _fs._is_linux_smb_transient_error(exc, lock_dir) and attempt < 2:
                _fs._revalidate_parent_dir(lock_dir)
                time.sleep(_fs._WIN_RETRY_POLL_S)
                continue
            return False
        if read_status != "ok" or raw is None:
            return False
        info = _protocol._parse_owner_record(raw)
        return info is not None and info.get("token") == token
    return False


def _unlink_retire_receipt(lock_dir: Path, retire_name: str) -> None:
    """Best-effort unlink of `retire-<attempt_id>.json` inside `<lock>/`."""
    with contextlib.suppress(FileNotFoundError, OSError):
        _fs._retry_win_permission(functools.partial(os.unlink, lock_dir / retire_name))


def _finalize_lock_dir_after_retire(
    path: Path, *, token: str, owner_name: str, effective_deadline: float
) -> None:
    """
    Remove `path` (`<lock>/held`) after retiring `owner-<token>.json`, raising
    `ForeignEntriesLeftoverError` if it cannot be removed solely because unexpected foreign
    entries remain inside it. `<lock>` itself stays.

    A release that finds `held` not empty lists it only where `_fs._may_look_into` allows it
    (XF-INS-05). On Linux SMB, it is usually the lock of a successor by then, but foreign entries
    are not reported there.
    """
    try:
        if sys.platform == "win32":
            _fs._retry_win_permission(
                functools.partial(os.rmdir, path),
                deadline=min(effective_deadline, time.monotonic() + 0.1),
            )
        else:
            _fs._retry_eintr(os.rmdir, path)
        return
    except FileNotFoundError:
        return
    except OSError as exc:
        is_not_empty = (
            exc.errno in {errno.ENOTEMPTY, errno.EEXIST}
            or getattr(exc, "winerror", None) == _fs._WIN_ERROR_DIR_NOT_EMPTY
        )
        if not is_not_empty or not _fs._may_look_into(path):
            return
        try:
            entries = _fs._retry_eintr(os.listdir, path)
        except OSError:
            return
        if not entries:
            with contextlib.suppress(OSError):
                _fs._retry_eintr(os.rmdir, path)
            return
        if any(_protocol._OWNER_FILE_RE.fullmatch(name) is not None for name in entries):
            # A successor legitimately acquired the lock right after our retirement.
            return
        shown = sorted(_protocol._sanitize_display_name(n) for n in entries)
        listed = ", ".join(repr(n) for n in shown[:10])
        if len(shown) > 10:
            listed += f" (+{len(shown) - 10} more)"
        raise ForeignEntriesLeftoverError(
            f"released lock {path.parent} (retired {owner_name}), but could not remove {path} "
            f"because unexpected foreign entries remain: {listed}",
            lock_path=path.parent,
            token=token,
            entries=shown,
        ) from exc


def _retire_lock(
    path: Path,
    *,
    token: str,
    retry_deadline: float | None = None,
) -> bool:
    """
    Unified retirement protocol (Rule 4) for `XfLock.release()`, `release_xflock()`,
    and dead-owner reclaim.

    Moves `<lock>/held/owner-<token>.json` (`path` is `<lock>/held`) to
    `<lock>/retire-<attempt_id>.json`, removes `<lock>/held` when empty, unlinks the receipt,
    and returns `True` iff this caller won. Token-named paths eliminate ABA races across
    remounts and inode reloads without `(st_dev, st_ino)` release binding. On a full disk,
    where the rename can need space (XFS, btrfs), it unlinks the record in place instead.
    """
    with _serialize_in_process_release(path):
        now_mono = time.monotonic()
        cap = now_mono + _fs._WIN_RETRY_S
        effective_deadline = cap if retry_deadline is None else min(cap, retry_deadline)
        owner_name = _protocol._owner_filename(token)
        attempt_id = _protocol._new_lock_token()
        retire_name = f"retire-{attempt_id}.json"
        lock_dir = path.parent
        # Before anything changes: through a link at `<lock>`, `lstat` would find the record in
        # the target, and the release would touch it.
        try:
            _refuse_lock_dir_that_is_not_one(lock_dir)
        except NotADirectoryError:
            raise
        except OSError:
            pass  # Missing, or unreadable: the inspection below gives the answer.
        missing_retries = 0
        look = False  # Whether to inspect `held` although `lstat` shows the record in place.
        smb_rename_eio_retries = 0
        rename_tried = False  # It may have run on the server even if it reported an error.
        in_place = False
        touched = False
        loss_rechecks = 0

        def confirm_loss() -> bool:
            """
            Return `False` the first `_LOSS_RECHECKS` times, after refreshing this client's view,
            so that stale or transient answers about `<lock>` are checked again before release
            reports a loss.
            """
            nonlocal loss_rechecks
            if loss_rechecks >= _LOSS_RECHECKS:
                return True
            loss_rechecks += 1
            _fs._drop_stale_dir_cache(lock_dir, path)
            return False

        def has_receipt() -> bool:
            """Whether a retire rename of this release ran although it reported an error."""
            if not rename_tried:
                return False
            _fs._revalidate_parent_dir(lock_dir)
            return _verify_retire_receipt(lock_dir, retire_name, token=token)

        while True:
            if look or not _is_record_in_place(path, owner_name):
                look = False
                try:
                    insp = _fs._retry_win_permission(
                        functools.partial(
                            _inspect_lock_path, path, raise_on_error=True, tokens=(token,)
                        ),
                        deadline=effective_deadline,
                    )
                except OSError as exc:
                    if (
                        _fs._is_linux_smb_transient_error(exc, path)
                        and (remaining := effective_deadline - time.monotonic()) > 0
                    ):
                        _fs._revalidate_parent_dir(lock_dir)
                        time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                        continue
                    raise
                if not _check_release_inspection(path, insp, token=token):
                    if has_receipt():
                        break
                    if not confirm_loss():
                        continue
                    log.debug(
                        "Retire inspection returned False for %s token=%s: kind=%s token_seen=%s",
                        path,
                        token,
                        insp.kind,
                        insp.token,
                    )
                    return False

            if not touched:
                _fs._touch_owner_file_best_effort(path, owner_name)
                touched = True
            try:
                if in_place:
                    _fs._retry_win_permission(
                        functools.partial(os.unlink, path / owner_name),
                        deadline=effective_deadline,
                    )
                else:
                    rename_tried = True
                    _fs._rename_file_exclusive_on_win32(path / owner_name, lock_dir / retire_name)
                break
            except OSError as exc:
                # No errno proves that the rename did not run, but this attempt's receipt
                # proves that it did, so look for that before anything else. A failed rename
                # also makes an NFS client cache our owner file as missing, so refresh
                # `<lock>` and `held` before looking.
                _fs._drop_stale_dir_cache(lock_dir.parent, lock_dir, path)
                if rename_tried and _verify_retire_receipt(lock_dir, retire_name, token=token):
                    break
                if exc.errno in _SPACE_EXHAUSTED_ERRNOS and not in_place:
                    in_place = True
                    continue
                is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
                is_smb_enotdir = isinstance(
                    exc, NotADirectoryError
                ) and _fs._is_linux_smb_filesystem(path)
                if _is_transient_denial(exc) or is_smb_eio or is_smb_enotdir:
                    if is_smb_eio or is_smb_enotdir:
                        _fs._revalidate_parent_dir(lock_dir)
                        if _verify_retire_receipt(lock_dir, retire_name, token=token):
                            break
                    if is_smb_eio:
                        # Do not unlink the record in place here. If a handle to it leaked,
                        # the delete stays pending inside `<lock>` and nobody can remove
                        # that directory. The rename works once the server gives up on
                        # the handle, so keep trying.
                        if smb_rename_eio_retries == 0:
                            effective_deadline = now_mono + _SMB_LEAKED_HANDLE_WAIT_S
                            if retry_deadline is not None:
                                effective_deadline = min(effective_deadline, retry_deadline)
                        smb_rename_eio_retries += 1
                        _fs._revalidate_parent_dir(lock_dir)
                    elif is_smb_enotdir:
                        _fs._revalidate_parent_dir(lock_dir)
                    if (remaining := effective_deadline - time.monotonic()) <= 0:
                        raise
                    # Back off to 0.25 s while a refusal on SMB lasts.
                    pause = _fs._WIN_RETRY_POLL_S * min(max(smb_rename_eio_retries, 1), 25)
                    time.sleep(min(pause, remaining))
                    continue
                # macOS answers EINVAL when two processes rename the same record at once.
                if (
                    _is_missing_error(exc)
                    or exc.errno == errno.EINVAL
                    or (sys.platform == "win32" and isinstance(exc, FileExistsError))
                ):
                    # The record is gone, or the view of this client is old. `lstat` can answer
                    # from that view, so inspect `held` before the next attempt.
                    missing_retries += 1
                    if missing_retries > _LOSS_RECHECKS and time.monotonic() >= effective_deadline:
                        raise
                    look = True
                    time.sleep(_fs._WIN_RETRY_POLL_S)
                    continue
                raise

        leftover_error: ForeignEntriesLeftoverError | None = None
        try:
            _finalize_lock_dir_after_retire(
                path, token=token, owner_name=owner_name, effective_deadline=effective_deadline
            )
        except ForeignEntriesLeftoverError as exc:
            leftover_error = exc

        _unlink_retire_receipt(lock_dir, retire_name)
        if leftover_error is not None:
            raise leftover_error
        return True


def _release_checked(path: Path, *, token: str, retry_deadline: float | None = None) -> bool:
    """`_retire_lock()` with the cross-user hint attached to POSIX `PermissionError`."""
    try:
        return _retire_lock(path, token=token, retry_deadline=retry_deadline)
    except PermissionError as exc:
        if sys.platform == "win32":
            raise
        raise _with_cross_user_hint(exc, f"cannot release lock {path.parent}") from exc


def _reclaim_dead_lock(
    lock_path: Path, inspection: _protocol._LockInspection, *, deadline: float | None = None
) -> bool:
    """
    Retire the record of a verified dead holder via unified retirement (Rule 4). Returns whether
    the record is gone, no matter which waiter retired it.
    """
    if (token := inspection.token) is None:
        return False
    try:
        _retire_lock(lock_path, token=token, retry_deadline=deadline)
    except (OSError, ForeignEntriesLeftoverError) as exc:
        log.debug("Could not retire dead lock %s (token=%s): %s", lock_path, token, exc)
        return False
    return True


#
# ---- Acquisition Helpers & Public Entry Points ----


_ROLLBACK_ATTEMPTS = 3
_ROLLBACK_POLL_S = 0.01


@dataclass
class _AcquireState:
    path: Path  # `<lock>/held`
    timeout: float
    poll_interval: float
    reclaim_dead: bool
    fsync: bool
    deadline: float
    token: str = ""
    stage_dir: Path | None = None
    stage_consumed: bool = False
    # False means that a failed acquire asks its stage directory whether the rename ran.
    rename_attempted: bool = False
    # Tokens of abandoned stages that may have been published although their rename failed.
    unsettled_tokens: list[str] = field(default_factory=list)
    post_deadline_reclaim_retries: int = 0
    post_deadline_empty_retries: int = 0
    last_refresh_mono: float = field(default_factory=time.monotonic)
    last_denied: OSError | None = None
    stage_error: OSError | None = None
    retried_after_absent: bool = False
    retried_after_empty: bool = False
    restage_retries: int = 0

    @property
    def lock_dir(self) -> Path:
        """`<lock>`, the path of the caller."""
        return self.path.parent


def _stage_for_acquire(state: _AcquireState) -> tuple[str, Path] | None:
    stage_token = _protocol._new_lock_token()
    try:
        try:
            stage_dir, record_uid = _prepare_stage_dir(
                state.path, stage_token, fsync=state.fsync, deadline=state.deadline
            )
        except PermissionError as exc:
            if sys.platform == "win32":
                raise
            raise _with_cross_user_hint(exc, f"cannot stage lock {state.lock_dir}") from exc
        try:
            _vet_lock_dir(state.lock_dir, record_uid)
        except BaseException:
            with contextlib.suppress(OSError):
                _remove_flat_dir(stage_dir, owner_file=_protocol._owner_filename(stage_token))
            raise
    except _StageVanishedError as vanished:
        # Only the parent directory of the caller is required. `<lock>` is made again.
        if not _fs._is_dir(state.lock_dir.parent):
            raise vanished.error from None
        state.stage_error = vanished.error
        return None
    state.stage_error = None
    return stage_token, stage_dir


def _vet_lock_dir(lock_dir: Path, record_uid: int) -> None:
    """
    Check `<lock>` once for each new stage, before its first publish: refuse a `<lock>` that
    someone else made in a sticky directory, and a lock of xflock 0.2 or earlier.

    `<lock>` that is missing or stale raises `_StageVanishedError`, to stage again.
    """
    # Those versions publish their record in `<lock>` itself, and only onto an absent or empty
    # `<lock>`. The new stage keeps `<lock>` non-empty from before the listing until `held`
    # exists, so one listing per stage is enough. On Linux SMB, where `held` is not listed
    # (XF-INS-05), a listing of `<lock>` while another client changes it can stall that client
    # for 5 to 9 s (Samba `source3/lib/g_lock.c`). There, the marker `<lock>/.xflock`, made
    # after a clean listing, keeps `<lock>` non-empty for good, so later stages need no listing.
    # The test is that of XF-INS-05 for `held`, which looks at the mount of `<lock>` (that can be
    # a mount point), and counts a file system that `statfs` cannot name as SMB: the marker is
    # sound anywhere, and a wrong guess costs one small file.
    marker = None if _fs._may_look_into(_protocol._held_dir(lock_dir)) else lock_dir / _SMB_MARKER
    try:
        _refuse_foreign_dir_in_sticky_parent(lock_dir, record_uid)
        if marker is not None and _entry_exists(marker):
            return
        names = _fs._retry_eintr(os.listdir, lock_dir)
    except OSError as exc:
        if _is_missing_error(exc) or _fs._is_linux_smb_transient_error(exc, lock_dir):
            raise _StageVanishedError(exc) from exc
        raise
    found = sorted(name for name in names if _protocol._OWNER_FILE_RE.fullmatch(name))
    if found:
        raise XfLockError(
            _protocol._old_version_lock_message(lock_dir, found[0]), lock_path=lock_dir
        )
    if marker is not None:
        # Best effort: if it is not made, the next stage lists `<lock>` again.
        with contextlib.suppress(OSError):
            _create_empty_exclusive_file(marker)


def _entry_exists(path: Path) -> bool:
    """Whether `lstat` finds an entry, of any type, at `path`. Errors other than `ENOENT` raise."""
    try:
        _fs._retry_eintr(os.lstat, path)
    except FileNotFoundError:
        return False
    return True


def _refuse_foreign_dir_in_sticky_parent(lock_dir: Path, record_uid: int) -> None:
    """
    In a sticky directory, use a `<lock>` that someone else made only if the owner of that sticky
    directory made it: the rule of the kernel's `fs.protected_regular`. Otherwise its owner could
    change the lock under this process, as anyone can make that directory in `/tmp` first.

    `record_uid` is the owner of the record that this process has just written. It is not
    `geteuid()`, as an NFS server can map users, such as `root` to `nobody`.
    """
    if sys.platform == "win32":
        return
    # Follow a link: the parent can be one, such as `/tmp` on macOS.
    parent_st = _fs._retry_eintr(os.stat, lock_dir.parent)
    # A sticky directory that only a group can write, such as a team's `1770` directory, holds
    # no strangers' entries.
    if not (parent_st.st_mode & stat.S_ISVTX and parent_st.st_mode & stat.S_IWOTH):
        return
    owner = _fs._retry_eintr(os.lstat, lock_dir).st_uid
    if owner not in {record_uid, parent_st.st_uid}:
        raise PermissionError(
            errno.EPERM,
            f"refusing to use lock directory {lock_dir}: it belongs to another user, and "
            f"{lock_dir.parent} has the sticky bit: use a directory that only the programs that "
            f"share this lock can write, or let the owner of {lock_dir.parent} create {lock_dir}",
        )


def _abandon_vanished_stage(state: _AcquireState) -> None:
    """
    Give up a stage that is gone. It may have become `held`: a rename can run on the server
    and still report `ENOENT`, and one wrong "absent" about `held` then hides that. So its
    token is kept, to adopt `held` if it turns up there, or to release it on failure.
    """
    state.unsettled_tokens.append(state.token)
    state.rename_attempted = False
    state.stage_dir = None


def _ensure_fresh_stage(state: _AcquireState) -> bool:
    if state.stage_dir is None:
        staged = _stage_for_acquire(state)
        if staged is None:
            return False
        state.token, state.stage_dir = staged
        state.last_refresh_mono = time.monotonic()
        return True
    if (time.monotonic() - state.last_refresh_mono) >= _REFRESH_INTERVAL_S:
        if not _fs._touch_dir_nofollow(state.stage_dir):
            _abandon_vanished_stage(state)
            return False
        state.last_refresh_mono = time.monotonic()
    return True


def _build_timeout_error(state: _AcquireState, insp: _protocol._LockInspection) -> LockTimeoutError:
    verdict = _judge_holder_at_timeout(insp, state.path)
    return LockTimeoutError(
        _format_timeout_message(
            state.lock_dir,
            state.timeout,
            insp,
            time.time(),
            verdict=verdict,
            reclaim_dead=state.reclaim_dead,
            last_denied=state.last_denied,
            stage_error=state.stage_error,
        ),
        lock_path=state.lock_dir,
        holder_token=insp.token if insp.kind == "valid" else None,
        holder_state=_HOLDER_STATES[verdict],
    )


def _finish_acquisition(state: _AcquireState) -> XfLock:
    """
    Complete post-commit handoff while keeping `state.rename_attempted = True` armed so any
    exception or interrupt before `acquire_xflock()` returns enters outer rollback.
    """
    state.stage_consumed = True
    lease = XfLock(lock_path=state.lock_dir, token=state.token)
    _fs._touch_dir_nofollow(state.path)
    _maybe_prune_expired_entries(state)
    return lease


def _stage_is_still_staged(state: _AcquireState) -> bool:
    """
    Whether `stage-<token>` is still in `<lock>`, which proves that no rename has published it.

    Both calls set a timestamp, so that a network client asks the server instead of its cache:
    the change to `<lock>` makes an NFS client look the stage up again, and an SMB client sends
    the change to the stage by path. If one of them fails, nothing is proven.
    """
    return (
        state.stage_dir is not None
        and _fs._touch_dir_nofollow(state.lock_dir)
        and _fs._touch_dir_nofollow(state.stage_dir)
    )


def _rollback_failed_acquire(state: _AcquireState, exc: BaseException) -> None:
    """Release `<lock>` if it holds, or may hold, a token of this call."""
    # All attempts share one limit, so that a refused rename on SMB cannot delay the caller's
    # exception by several times 60 s.
    give_up_at = time.monotonic() + _SMB_LEAKED_HANDLE_WAIT_S
    # A publish rename can run and still report contention or a denial, and the inspection that
    # follows can fail. Only a stage that is still in place proves that it did not run.
    if state.token and (
        state.rename_attempted
        or (state.stage_dir is not None and not _stage_is_still_staged(state))
    ):
        if _rollback_token(state.path, state.token, exc, give_up_at=give_up_at):
            return
    if (token := _find_unsettled_token(state)) is not None:
        _rollback_token(state.path, token, exc, give_up_at=give_up_at)


def _find_unsettled_token(state: _AcquireState) -> str | None:
    """
    The unsettled token that `held` holds, or `None`. Checks each unsettled token by `lstat`
    first so neither listing `held` nor reading its record is needed. Only if `lstat` itself
    cannot confirm presence or absence does it fall back to `_inspect_lock_path` (and, if `held`
    remains unreadable, the latest unsettled token so the release attempt reports the problem).
    """
    if not state.unsettled_tokens:
        return None
    ambiguous = False
    for attempt in range(1 + _LOSS_RECHECKS):
        if attempt > 0:
            _fs._drop_stale_dir_cache(state.lock_dir, state.path)
        ambiguous = False
        try:
            st = _fs._retry_eintr(os.lstat, state.path)
        except FileNotFoundError:
            continue
        except NotADirectoryError:
            if _fs._is_linux_smb_filesystem(state.path):
                ambiguous = True
            continue
        except OSError:
            ambiguous = True
            continue
        if _fs._is_symlink_or_reparse_point(st):
            continue
        if not stat.S_ISDIR(st.st_mode):
            if _fs._is_linux_smb_filesystem(state.path):
                ambiguous = True
            continue
        for tok in reversed(state.unsettled_tokens):
            try:
                rec_st = _fs._retry_eintr(os.lstat, state.path / _protocol._owner_filename(tok))
            except FileNotFoundError:
                continue
            except OSError:
                ambiguous = True
                continue
            if stat.S_ISREG(rec_st.st_mode) and not _fs._is_symlink_or_reparse_point(rec_st):
                return tok
    if not ambiguous:
        return None
    insp = _inspect_lock_path(state.path, tokens=state.unsettled_tokens)
    if insp.token in state.unsettled_tokens:
        return insp.token
    if insp.kind not in {"unexpected", "io_error"}:
        return None
    return state.unsettled_tokens[-1]


def _rollback_token(path: Path, token: str, exc: BaseException, *, give_up_at: float) -> bool:
    """
    Release `token` if `path` (`<lock>/held`) holds it. Returns whether it did. Foreign entries
    that keep `held` until someone removes them are named in a note on `exc`.
    """
    cleanup_error: OSError | None = None
    for attempt in range(_ROLLBACK_ATTEMPTS):
        try:
            return _release_checked(path, token=token, retry_deadline=give_up_at)
        except ForeignEntriesLeftoverError as leftover:
            exc.add_note(str(leftover))
            return True
        except OSError as release_exc:
            cleanup_error = release_exc
            if attempt + 1 < _ROLLBACK_ATTEMPTS:
                time.sleep(_ROLLBACK_POLL_S)
    note = (
        f"lock {path.parent} may still hold this process's record (token={token}): "
        f"other processes wait until this process exits, or until "
        f"release_xflock({str(path.parent)!r}, token={token!r}) releases it"
    )
    log.warning("Could not undo a failed acquisition: %s (%s)", note, cleanup_error)
    exc.add_note(note)
    return False


def _inspect_as_waiter(state: _AcquireState) -> _protocol._LockInspection:
    return _inspect_lock_path(state.path, tokens=state.unsettled_tokens, deadline=state.deadline)


def _is_own_committed_inspection(state: _AcquireState, insp: _protocol._LockInspection) -> bool:
    """Whether `held` holds a record of this call. Adopts an unsettled earlier one."""
    if insp.kind != "valid" or insp.token is None:
        return False
    if insp.token == state.token:
        state.rename_attempted = True
        return True
    if insp.token not in state.unsettled_tokens:
        return False
    if state.stage_dir is not None:
        with contextlib.suppress(OSError):
            _remove_flat_dir(state.stage_dir, owner_file=_protocol._owner_filename(state.token))
    state.unsettled_tokens.remove(insp.token)
    state.token = insp.token
    state.rename_attempted = True
    return True


def _try_commit_stage(state: _AcquireState) -> Literal["committed", "contended", "restage"]:
    """
    Run one atomic `os.rename(stage_dir, <lock>/held)` and classify its outcome.

    Whatever error it reports, this call does not hold the lock while its stage is in place, and it
    waits until the deadline of the caller. (If the rename ran after all, the next attempt finds
    the stage gone.) Raises at once if waiting cannot help: `<parent>` is missing, this user may
    not write `<lock>`, or the disk is full.
    """
    assert state.stage_dir is not None
    owner_name = _protocol._owner_filename(state.token)
    try:
        state.rename_attempted = True
        _fs._retry_eintr(os.rename, state.stage_dir, state.path)
    except OSError as exc:
        if not isinstance(exc, FileNotFoundError) or _stage_is_still_staged(state):
            state.rename_attempted = False
            if exc.errno in _SPACE_EXHAUSTED_ERRNOS:
                raise
            state.last_denied = None if exc.errno in _CONTENTION_ERRNOS else exc
            if isinstance(exc, PermissionError) and sys.platform != "win32":
                denied = _with_cross_user_hint(exc, f"cannot publish lock {state.lock_dir}")
                if not _fs._retry_eintr(
                    os.access,
                    state.lock_dir,
                    os.W_OK | os.X_OK,
                    effective_ids=_ACCESS_SUPPORTS_EFFECTIVE_IDS,
                ):
                    raise denied from exc
                state.last_denied = denied
            return "contended"
        # The stage is gone. A pruner took it, or the rename ran and its reply was lost.
        _fs._drop_stale_dir_cache(state.lock_dir, state.path)
        if not _fs._is_dir(state.lock_dir.parent):
            raise  # The rename may have run, so the outer cleanup checks.
        if not _is_record_in_place(state.path, owner_name):
            _abandon_vanished_stage(state)
            return "restage"
    # A server can hold this rename back while a holder prunes the stage and releases. Samba then
    # moves the emptied directory to `held` and reports success. Setting the timestamp of the
    # record asks the server instead of a cache.
    if not _fs._touch_owner_file_best_effort(state.path, owner_name):
        _try_rmdir_empty_lock(state.path)
        _abandon_vanished_stage(state)
        return "restage"
    return "committed"


def _handle_contention(
    state: _AcquireState,
) -> tuple[Literal["committed", "retry_now", "sleep"], _protocol._LockInspection]:
    """Handle one contention cycle after `os.rename()` did not commit."""
    state.restage_retries = 0
    insp = _inspect_as_waiter(state)

    if _is_own_committed_inspection(state, insp):
        # Lost-reply `EEXIST`/`ENOTEMPTY`: our staged rename already committed at `state.path`.
        return "committed", insp

    if insp.kind == "not_a_dir":
        raise NotADirectoryError(insp.detail)

    if insp.kind == "absent":
        state.retried_after_empty = False
        if time.monotonic() >= state.deadline:
            raise _build_timeout_error(state, insp) from None
        if not state.retried_after_absent:
            state.retried_after_absent = True
            return "retry_now", insp
        # `rename` found a lock twice in a row that inspection cannot see.
        _fs._drop_stale_dir_cache(state.lock_dir, state.path)
        return "sleep", insp

    state.retried_after_absent = False

    if insp.kind == "empty":
        # Guard #5 (platform-agnostic): remove unlocked empty `held`. Retry immediately
        # only when removal succeeded (at most once consecutively before sleeping, matching
        # the `"absent"` branch); sleep if `rmdir` failed (e.g. `EBUSY` mount point or
        # Windows open handle) instead of spinning at 100% CPU.
        removed = _try_rmdir_empty_lock(state.path)
        if not removed:
            state.retried_after_empty = False
            # `rename` and `rmdir` both found a lock whose record inspection cannot see.
            _fs._drop_stale_dir_cache(state.lock_dir, state.path)
            return "sleep", insp
        if time.monotonic() < state.deadline:
            if not state.retried_after_empty:
                state.retried_after_empty = True
                return "retry_now", insp
            return "sleep", insp
        if state.post_deadline_empty_retries < 1:
            state.post_deadline_empty_retries += 1
            return "retry_now", insp
        return "sleep", insp

    state.retried_after_empty = False

    if insp.kind == "io_error":
        log.debug("Could not inspect lock path %s: %s", state.lock_dir, insp.detail)
        _fs._drop_stale_dir_cache(state.lock_dir, state.path)
        return "sleep", insp

    if insp.kind == "unexpected":
        log.debug("Refusing to reclaim lock path %s: %s", state.lock_dir, insp.detail)
        return "sleep", insp

    if (
        state.reclaim_dead
        and insp.info is not None
        and _liveness._probe_owner_liveness(insp.info, lock_path=state.path, token=insp.token)
        is False
        and _reclaim_dead_lock(state.path, insp, deadline=state.deadline)
    ):
        if time.monotonic() < state.deadline:
            return "retry_now", insp
        if state.post_deadline_reclaim_retries < 1:
            state.post_deadline_reclaim_retries += 1
            return "retry_now", insp

    return "sleep", insp


def acquire_xflock(
    lock_path: str | os.PathLike[str],
    *,
    timeout: float = DEFAULT_LOCK_TIMEOUT_S,
    poll_interval: float = DEFAULT_LOCK_POLL_INTERVAL_S,
    reclaim_dead: bool = True,
    make_parents: bool = False,
    fsync: bool = True,
) -> XfLock:
    """
    Acquire an exclusive directory lock at `lock_path` and return a bound `XfLock`.

    Makes the directory `lock_path` if it is missing, stages
    `<lock_path>/stage-<token>/owner-<token>.json`, flushes it to storage by default
    (`fsync=True`), publishes it to `<lock_path>/held` in one atomic `os.rename()`, refreshes
    the mtime of `held` on commit, and periodically prunes expired entries of `lock_path`
    (skipped when `timeout=0`). The directory `lock_path` stays for good. The lock is not
    reentrant. For hot local state, prefer SQLite (WAL mode), another transactional
    database, or a single-writer daemon; see:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md

    Args:
        lock_path: Target directory path representing the mutex.
        timeout: Maximum seconds to wait in the contention loop before raising
            `LockTimeoutError` (finite and non-negative; `0` makes one attempt). Bounds
            the contention retry loop, not a single blocked kernel or NFS/SMB syscall.
        poll_interval: Mean seconds to sleep between contention retries (jittered to
            0.5x–1.5x). Must be finite and non-negative.
        reclaim_dead: When `True` (default), automatically reclaim a lock whose owner is
            strictly proven dead on this machine and in this PID namespace (in this boot,
            or in an earlier boot on verified local filesystems on macOS and Linux's
            initial PID namespace when the token predates this boot). Cold-booted Linux
            and macOS VM or container clones with distinct kernel `boot_id` UUIDs fail
            closed on shared mounts; Windows VMs (which lack a kernel boot UUID) and live
            RAM-snapshot-cloned VMs or `CRIU` restores sharing a mount under an identical
            `boot_id` must use unique machine IDs (or hostnames) or pass
            `reclaim_dead=False`. Pass `False` for operator-only mode, which is the only mode
            on a Linux SMB mount.
        make_parents: When `True`, create missing parent directories (default `False`).
        fsync: When `True` (default), flush `owner-<token>.json` and `stage-<token>/` to
            storage before committing `os.rename()` so a power cut on delayed-allocation
            filesystems (such as ext4) cannot leave a zero-length record. Pass `False` to
            opt out in fast try-lock loops.

    Returns:
        An `XfLock` handle (`lock_path`, `token`, `released`) bound to this acquisition
        and process.

    Raises:
        ValueError: On invalid `lock_path`, `timeout`, or `poll_interval`.
        FileNotFoundError: If `<parent>` does not exist and `make_parents=False`.
        NotADirectoryError: If `lock_path` or `<lock_path>/held` is a symlink, NTFS
            junction/reparse point, or regular file.
        LockTimeoutError: If the lock remains contended, unreadable, or unexpected past
            `timeout`.
        XfLockError: At once, whatever the timeout, if xflock 0.2 or earlier holds the lock:
            its message says how to clean up.
        PermissionError: On POSIX permission failure, and with `EPERM` if `lock_path` is in
            a sticky directory and belongs neither to this user nor to the owner of that
            directory.
        OSError: On other unrecoverable filesystem errors, and with `ENOTSUP` if the parent
            directory is on a FUSE mount on Linux.
    """
    path = _protocol._validate_lock_path(lock_path)
    _protocol._validate_timing(timeout, poll_interval)
    # `<lock>` is made with the first stage. Only its parent must exist.
    if not _fs._is_dir(path.parent):
        if not make_parents:
            raise FileNotFoundError(
                errno.ENOENT,
                "lock parent directory does not exist (pass make_parents=True to create it)",
                str(path.parent),
            )
        # Look at the deepest directory that exists first, so that a refused mount stays untouched.
        _refuse_fuse_mount(next((p for p in path.parents if _fs._is_dir(p)), path.parent))
        _fs._retry_eintr(path.parent.mkdir, parents=True, exist_ok=True)
    _refuse_fuse_mount(path.parent)

    state = _AcquireState(
        path=_protocol._held_dir(path),
        timeout=timeout,
        poll_interval=poll_interval,
        reclaim_dead=reclaim_dead,
        fsync=fsync,
        deadline=time.monotonic() + timeout,
    )

    try:
        while True:
            outcome: Literal["committed", "contended", "restage", "retry_now", "sleep"] = "restage"
            insp: _protocol._LockInspection | None = None
            if _ensure_fresh_stage(state):
                outcome = _try_commit_stage(state)
                if outcome == "contended":
                    outcome, insp = _handle_contention(state)
            if outcome == "committed":
                return _finish_acquisition(state)
            if outcome == "retry_now":
                continue
            remaining = state.deadline - time.monotonic()
            if remaining <= 0:
                if insp is None:  # Nothing has looked at `held` after the last attempt.
                    insp = _inspect_as_waiter(state)
                    if _is_own_committed_inspection(state, insp):
                        return _finish_acquisition(state)
                raise _build_timeout_error(state, insp) from None
            if outcome == "restage":
                if state.restage_retries > 0:
                    time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                state.restage_retries += 1
                continue
            if state.poll_interval > 0:
                time.sleep(min(state.poll_interval * _poll_jitter(), remaining))
    except BaseException as exc:
        _rollback_failed_acquire(state, exc)
        raise
    finally:
        if not state.stage_consumed and state.stage_dir is not None:
            with contextlib.suppress(OSError):
                _remove_flat_dir(state.stage_dir, owner_file=_protocol._owner_filename(state.token))


def _inspect_unlocked_info(path: Path) -> LockInfo:
    try:
        _fs._retry_eintr(os.lstat, path.parent)
    except FileNotFoundError:
        return LockInfo(lock_path=path, status="unlocked", detail="parent directory does not exist")
    except OSError:
        pass
    return LockInfo(lock_path=path, status="unlocked")


def _inspect_without_held(lock_dir: Path) -> LockInfo:
    """
    `<lock>` without `held` is unlocked, unless xflock 0.2 or earlier holds it, which keeps its
    record in `<lock>` itself. On Linux SMB, where a listing of `<lock>` can stall other
    clients, the marker of `_vet_lock_dir` says that there is none.
    """
    if not _fs._may_look_into(_protocol._held_dir(lock_dir)):
        with contextlib.suppress(OSError):  # The listing gives the answer.
            if _entry_exists(lock_dir / _SMB_MARKER):
                return LockInfo(lock_path=lock_dir, status="unlocked")
    try:
        names = _retry_delete_pending(functools.partial(os.listdir, lock_dir))
    except FileNotFoundError:
        return _inspect_unlocked_info(lock_dir)
    found = sorted(name for name in names if _protocol._OWNER_FILE_RE.fullmatch(name))
    if not found:
        return LockInfo(lock_path=lock_dir, status="unlocked")
    return LockInfo(
        lock_path=lock_dir,
        status="invalid",
        invalid_reason="unsupported_format",
        detail=_protocol._old_version_lock_message(lock_dir, found[0]),
    )


def _inspect_after_churn(lock_dir: Path) -> LockInfo:
    try:
        _fs._retry_eintr(os.lstat, _protocol._held_dir(lock_dir))
    except FileNotFoundError:
        return _inspect_without_held(lock_dir)
    except OSError:
        pass
    return LockInfo(
        lock_path=lock_dir,
        status="contended",
        detail="lock changed concurrently during inspection",
    )


def _lstat_for_inspect(path: Path, what: str) -> os.stat_result | Literal["absent", "stale"]:
    """`lstat` of the directory `path` for `inspect_xflock()`, which never changes anything."""
    try:
        st = _retry_delete_pending(
            functools.partial(_fs._lstat_dir_or_recheck_smb, path, read_only=True)
        )
    except FileNotFoundError:
        return "absent"
    except NotADirectoryError:
        raise
    except OSError as exc:
        if exc.errno in _fs._NOFOLLOW_ERRNOS:
            raise NotADirectoryError(errno.ENOTDIR, f"{what} is a symlink", str(path)) from exc
        if exc.errno == errno.ESTALE:
            return "stale"
        raise
    if _fs._is_symlink_or_reparse_point(st):
        raise NotADirectoryError(errno.ENOTDIR, f"{what} is a symlink or reparse point", str(path))
    return st


def inspect_xflock(lock_path: str | os.PathLike[str]) -> LockInfo:
    """
    Inspect `lock_path` strictly read-only without mutating the filesystem.

    Never creates `lock_path` or any directory, never calls `rmdir`, `unlink`, `rename`,
    or `utime` (including during Linux SMB parent rechecks), and never reclaims dead
    holders. Obeys `XF-INS-05` unconditionally on Linux SMB mounts (returning
    `status="unlisted"` without listing `<lock_path>/held` or opening owner files) and skips
    the Linux FUSE acquire refusal (`XF-NAM-05`) so operators can inspect any lock path.
    A `lock_path` without `held` is unlocked, unless xflock 0.2 or earlier holds it
    (`status="invalid"`, `invalid_reason="unsupported_format"`, and a `detail` that says how to
    clean up).

    Note that on remote NFS mounts, a strictly read-only snapshot without timestamp
    refresh can reflect a stale client cache view.

    Args:
        lock_path: Directory lock path to inspect.

    Returns:
        A `LockInfo` snapshot describing the directory state, parsed owner metadata,
        evaluated Rule 6 liveness, `invalid_reason`, `record_token`, and any sorted
        `foreign_entries` (capped at 64).

    Raises:
        ValueError: If `lock_path` fails `XF-NAM-02` or `XF-NAM-04`.
        NotADirectoryError: If `lock_path` or `<lock_path>/held` is a symlink, reparse point,
            or non-directory (`XF-INS-01`).
        OSError: On operational filesystem errors (`EACCES`, `EIO`, `EMFILE`, etc.)
            (`XF-INS-04`).
    """
    lock_dir = _protocol._validate_lock_path(lock_path)
    path = _protocol._held_dir(lock_dir)
    for attempt in range(_INSPECT_TRANSITION_RETRIES):
        outer = _lstat_for_inspect(lock_dir, "lock path")
        if outer == "absent":
            return _inspect_unlocked_info(lock_dir)
        st = outer if outer == "stale" else _lstat_for_inspect(path, "held directory of the lock")
        if st == "absent":
            return _inspect_without_held(lock_dir)
        if st == "stale":
            if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                continue
            return _inspect_after_churn(lock_dir)
        if not _fs._may_look_into(path):
            return LockInfo(
                lock_path=lock_dir,
                status="unlisted",
                detail="cannot list the held directory on this mount (XF-INS-05)",
            )
        try:
            entries = _retry_delete_pending(functools.partial(os.listdir, path))
        except FileNotFoundError:
            return _inspect_without_held(lock_dir)
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(lock_dir)
            raise
        if not entries:
            return LockInfo(lock_path=lock_dir, status="empty")

        owner_matches: list[tuple[str, str]] = []
        raw_foreign: list[str] = []
        for name in entries:
            m = _protocol._OWNER_FILE_RE.fullmatch(name)
            if m is not None:
                owner_matches.append((name, m.group(1)))
            else:
                raw_foreign.append(name)

        foreign_all = sorted(_protocol._sanitize_display_name(n) for n in raw_foreign)
        foreign_capped = tuple(foreign_all[: _protocol._MAX_INSPECT_FOREIGN_ENTRIES])
        truncated_note = (
            f" (showing {len(foreign_capped)} of {len(foreign_all)} foreign entries)"
            if len(foreign_all) > len(foreign_capped)
            else ""
        )

        if not owner_matches:
            noun = "entry" if len(foreign_all) == 1 else "entries"
            return LockInfo(
                lock_path=lock_dir,
                status="invalid",
                invalid_reason="not_a_lock",
                foreign_entries=foreign_capped,
                detail=(
                    f"the held directory contains {len(foreign_all)} non-owner {noun} "
                    f"with no owner record{truncated_note}"
                ),
            )
        if len(owner_matches) > 1:
            extra = ""
            if foreign_all:
                noun = "entry" if len(foreign_all) == 1 else "entries"
                extra = f" and {len(foreign_all)} foreign {noun}"
            return LockInfo(
                lock_path=lock_dir,
                status="invalid",
                invalid_reason="multiple_owners",
                foreign_entries=foreign_capped,
                detail=(
                    f"the held directory contains {len(owner_matches)} owner records"
                    f"{extra}{truncated_note}"
                ),
            )

        entry_name, entry_token = owner_matches[0]
        try:
            read_kind, raw = _retry_delete_pending(
                functools.partial(
                    _fs._read_regular_file, path / entry_name, _protocol._MAX_OWNER_BYTES
                )
            )
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(lock_dir)
            if exc.errno in _fs._NOFOLLOW_OR_NONREG_ERRNOS:
                read_kind, raw = "invalid", None
            else:
                raise

        is_regular = read_kind in {"ok", "oversized"}
        record_token = entry_token if is_regular else None
        aside = " alongside foreign entries" if foreign_all else ""

        rec, parse_detail = _protocol._parse_owner_record_with_detail(
            raw or b"", filename=entry_name, filename_token=entry_token
        )
        if rec is None:
            reason: LockInvalidReason = (
                "unsupported_format"
                if parse_detail.startswith(_protocol._UNSUPPORTED_FORMAT_DETAIL)
                else "unreadable_record"
            )
            return LockInfo(
                lock_path=lock_dir,
                status="invalid",
                invalid_reason=reason,
                record_token=record_token,
                foreign_entries=foreign_capped,
                detail=f"{parse_detail}{aside}{truncated_note}",
            )

        owner = _protocol._lock_owner_from_record(rec)
        verdict = _liveness._probe_owner_liveness_verdict(
            rec, lock_path=lock_dir, token=entry_token
        )
        if verdict == "dead":
            # Guard against reporting `dead` when the holder released normally between read and probe.
            if not _is_record_in_place(path, entry_name):
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(lock_dir)
            liveness_state: LockOwnerLiveness = "dead"
        elif verdict == "verified":
            liveness_state = "running"
        else:
            liveness_state = "unknown"

        if foreign_all:
            noun = "entry" if len(foreign_all) == 1 else "entries"
            return LockInfo(
                lock_path=lock_dir,
                status="invalid",
                holder_state=liveness_state,
                invalid_reason="foreign_entries",
                owner=owner,
                record_token=entry_token,
                foreign_entries=foreign_capped,
                detail=(
                    f"the held directory contains {len(foreign_all)} foreign {noun} "
                    f"alongside owner record{truncated_note}"
                ),
            )
        return LockInfo(
            lock_path=lock_dir,
            status="locked",
            holder_state=liveness_state,
            owner=owner,
            record_token=entry_token,
        )
    return _inspect_after_churn(lock_dir)  # pragma: no cover


def release_xflock(lock_path: str | os.PathLike[str], *, token: str) -> bool:
    """
    Release the acquisition of `lock_path` identified by `token`.

    Use this for deliberate cross-process operator recovery after confirming out of band
    that the holder process named in `<lock_path>/held/owner-<token>.json` (or
    `LockTimeoutError.holder_token`) is no longer running. Always pass the token of the
    holder you verified—never a freshly re-read token.

    Moves `owner-<token>.json` out to `<lock_path>/retire-<attempt_id>.json` (or unlinks it
    in place if that fails with `ENOSPC` or `EDQUOT`), removes `<lock_path>/held` if empty,
    and unlinks the receipt. `lock_path` itself stays. Stale, duplicate, or wrong-token calls
    return `False` without touching any successor. If unexpected foreign entries remain inside
    `<lock_path>/held`, `owner-<token>.json` is still retired cleanly before raising
    `ForeignEntriesLeftoverError` listing the leftovers. A record of xflock 0.2 or earlier, which
    those versions keep in `lock_path` itself, is never retired. Full specification:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md

    Args:
        lock_path: Directory lock path to release.
        token: The acquisition token to release (required).

    Returns:
        `True` if this call retired `token`; `False` if `lock_path` no longer held it.

    Raises:
        ValueError: If `lock_path` has an invalid name or `token` fails the token grammar.
        NotADirectoryError: If `lock_path` or `<lock_path>/held` is a symlink, reparse
            point, or non-directory.
        PermissionError: On POSIX permission failure after bounded retry.
        ForeignEntriesLeftoverError: If `token` was retired, but foreign entries kept
            `<lock_path>/held` from being removed.
        OSError: On other filesystem failures or unexpected content.
    """
    path = _protocol._validate_lock_path(lock_path)
    if not _protocol._is_valid_token(token):
        raise ValueError(f"invalid lock token: {token!r}")
    return _release_checked(_protocol._held_dir(path), token=token)


def _release_by_token_hint(lease: XfLock) -> str:
    return (
        f"if the lock remains held, release it with "
        f"release_xflock({str(lease.lock_path)!r}, token={lease.token!r})"
    )


@contextlib.contextmanager
def xflock(
    lock_path: str | os.PathLike[str],
    *,
    timeout: float = DEFAULT_LOCK_TIMEOUT_S,
    poll_interval: float = DEFAULT_LOCK_POLL_INTERVAL_S,
    reclaim_dead: bool = True,
    make_parents: bool = False,
    fsync: bool = True,
) -> Generator[XfLock, None, None]:
    """
    Hold an exclusive advisory directory lock at `lock_path` for the `with` block.

    Built for everyday lower-bandwidth cross-process file locking in CLIs, developer
    tools, and coding-agent apps across local disks (including inside VMs and containers),
    SMB, FAT/exFAT, and default-option NFSv3/v4; for hot local
    state, prefer SQLite (WAL mode) or a transactional database. Yields an `XfLock`
    (`lock_path`, `token`, `released`, `release()`); calling `release()` early inside the
    block (or from a same-thread signal handler) ends the critical section cleanly without
    a duplicate release or spurious `LockLostError` on block exit. A forked child skips
    release on block unwind, leaving the parent's lock intact. If the `with` body raises
    and release also fails with `OSError`, the body's exception propagates with a recovery
    note attached via `add_note()`. Full specification:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md

    Args:
        lock_path: Target directory path representing the mutex.
        timeout: Maximum seconds to wait in the contention loop before raising
            `LockTimeoutError`.
        poll_interval: Mean seconds to sleep between contention retries.
        reclaim_dead: Whether to automatically reclaim proven-dead local holders
            (default `True`). Pass `False` for operator-only mode, or whenever Windows
            VM clones without `sysprep` or live RAM-snapshot-cloned VMs / `CRIU` restores
            share a mount without unique machine IDs (or hostnames).
        make_parents: Whether to create missing parent directories (default `False`).
        fsync: Whether to flush staged files/directories before committing (default
            `True` for ext4 power-cut safety; pass `False` to opt out in try-lock loops).

    Raises:
        ValueError: On invalid `lock_path`, `timeout`, or `poll_interval`.
        FileNotFoundError: If `<parent>` is missing and `make_parents=False`.
        NotADirectoryError: If `lock_path` or `<lock_path>/held` is a symlink, NTFS
            junction/reparse point, or regular file.
        LockTimeoutError: If acquisition times out.
        LockLostError: On normal exit if the lock was lost externally.
        ForeignEntriesLeftoverError: On normal exit if the lock was released, but foreign
            entries kept `lock_path` from being removed.
        OSError: On other filesystem errors during acquisition or normal-exit release. A
            release error carries the same recovery note.
    """
    lease = acquire_xflock(
        lock_path,
        timeout=timeout,
        poll_interval=poll_interval,
        reclaim_dead=reclaim_dead,
        make_parents=make_parents,
        fsync=fsync,
    )
    try:
        yield lease
    except BaseException as body_exc:
        try:
            released = lease._release_for_context_exit()  # pyright: ignore[reportPrivateUsage]
        except ForeignEntriesLeftoverError as exc:
            # The lock is released, so do not say that the release failed.
            left = f"{exc}; nobody can acquire the lock until those entries are removed"
            log.warning("%s", left)
            body_exc.add_note(left)
        except OSError as exc:
            log.warning(
                "Failed to release directory lock %s after body exception: %s",
                lease.lock_path,
                exc,
                exc_info=True,
            )
            body_exc.add_note(
                f"failed to release lock {lease.lock_path} (token={lease.token}) after the "
                f"exception above ({exc}); {_release_by_token_hint(lease)}"
            )
        else:
            if not released:
                log.warning(
                    "lock %s was no longer held by this acquisition at release "
                    "(token=%s): another process released or reclaimed it, or it was "
                    "removed by hand, so the critical section may not have been exclusive",
                    lease.lock_path,
                    lease.token,
                )
        raise
    try:
        released = lease._release_for_context_exit()  # pyright: ignore[reportPrivateUsage]
    except ForeignEntriesLeftoverError:
        raise  # The lock is released, and the message already names the lock and the token.
    except OSError as exc:
        exc.add_note(
            f"failed to release lock {lease.lock_path} (token={lease.token}); "
            f"{_release_by_token_hint(lease)}"
        )
        raise
    if not released:
        raise LockLostError(
            f"lock {lease.lock_path} was no longer held by this acquisition at release "
            f"(token={lease.token}): another process released or reclaimed it, or it was "
            f"removed by hand, so the critical section may not have been exclusive",
            lock_path=lease.lock_path,
            token=lease.token,
        )
