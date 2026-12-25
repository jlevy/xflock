"""
Zero-dependency, cross-platform advisory directory mutex (`xflock/v1.0`).

Designed for everyday lower-bandwidth cross-process file locking in CLIs, developer tools,
and coding-agent apps, where local disks and virtualized or network-backed mounts
(VM/container volumes, SMB, FAT/exFAT, default-option NFSv3/v4) routinely sit behind
ordinary user paths. For hot local state, prefer SQLite (WAL mode), another transactional
database, or a single-writer daemon; for dedicated host-local regular files, kernel
advisory locks (`filelock.FileLock`) are faster.

`xflock()` (or `acquire_xflock()` with `XfLock.release()`) holds an exclusive
lock at a directory path without OS advisory locks (`flock`/`fcntl`/`LockFileEx`).
Acquirers stage `.<name>.locktmp/stage-<token>/owner-<token>.json`, flush it by default
(`fsync=True`), publish it to `lock_path` in one atomic `os.rename()`, and remove
`.<name>.locktmp/` whenever empty (zero unlocked clutter). Releases and dead-owner
reclaims retire only `owner-<token>.json` into `.<name>.locktmp/retire-<attempt_id>.json`
(falling back to direct token-safe `unlink` if `.locktmp` cannot be created on a full or
inaccessible filesystem), remove `<lock>` when empty, and unlink the receipt—eliminating
ABA races by construction with zero tombstones or hazard guards.

Locks held by a process proven dead on this machine (host name and keyed machine ID) and
in this PID namespace (in this boot, or—on verified local filesystems on macOS and Linux's
initial PID namespace when the token predates this boot—in an earlier boot) are reclaimed
when `reclaim_dead=True`; anything live, remote, or ambiguous fails closed. Pass
`reclaim_dead=False` for Git-style operator-only mode.

Contract in brief (full specification in the reference below):

- Every process sharing a lock runs as the same user, or shares a group with umask `002`
  on a setgid, non-sticky parent directory (or an equivalent POSIX/NFSv4 ACL).
- Machines sharing a lock directory have unique machine IDs (`/etc/machine-id`, the macOS
  hardware UUID, or the Windows `MachineGuid`; only a keyed hash is recorded), or pass
  `reclaim_dead=False`, which acts on no liveness inference. Cold-booted Linux and macOS
  VM/container clones with distinct kernel `boot_id` UUIDs fail closed on shared mounts
  (including `9p` and FUSE); Windows VMs (which lack a kernel boot UUID) and live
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
- The library exclusively owns `lock_path`, `<lock_path>/owner-<token>.json`, and
  `.<name>.locktmp/`; never create, edit, or delete entries there by hand. Operators
  release a stuck lock with `release_xflock(lock_path, token=...)`.
- Not for object-store FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`) or SFTP FUSE mounts
  (`sshfs`), which lack atomic directory rename or POSIX status/cache guarantees.

Design rationale, the `xflock/v1.0` specification, semantics and limits, and the
verification boundary:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md
"""

from __future__ import annotations

import contextlib
import errno
import functools
import logging
import os
import secrets
import stat
import sys
import threading
import time
from collections.abc import Callable, Generator, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import xflock._fs as _fs
import xflock._liveness as _liveness
import xflock._protocol as _protocol
from xflock._protocol import (
    DEFAULT_LOCK_POLL_INTERVAL_S,
    DEFAULT_LOCK_TIMEOUT_S,
    LOCK_FORMAT_VERSION,
    LOCK_OWNER_FILE_PREFIX,
    LockHolderState,
    LockLostError,
    LockTimeoutError,
)

__all__ = (
    "DEFAULT_LOCK_TIMEOUT_S",
    "DEFAULT_LOCK_POLL_INTERVAL_S",
    "LOCK_OWNER_FILE_PREFIX",
    "LOCK_FORMAT_VERSION",
    "ForeignEntriesLeftoverError",
    "LockHolderState",
    "LockLostError",
    "LockTimeoutError",
    "XfLock",
    "acquire_xflock",
    "release_xflock",
    "xflock",
)

log = logging.getLogger(__name__)

_LOCKTMP_RACE_RETRIES = 64
_LOCKTMP_RACE_ERRNOS = frozenset({errno.ENOENT, errno.EINVAL, errno.ESTALE})
_MAX_PRUNE_CANDIDATES_PER_ACQUIRE = 64
_MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER = 4
_MAX_PRUNE_SCAN_MULTIPLIER = 16
_MAX_LAST_PRUNE_ENTRIES = 4096
_LOCK_DIR_MODE = 0o775
_STAGE_REFRESH_INTERVAL_S = _protocol._SIDECAR_RETENTION_S / 4.0
# Linux SMB mounts cache attributes for 1 s by default (`actimeo=1`), so a false
# "not a directory" can last that long.
_SMB_NOT_A_DIR_RECHECK_S = 2.0

# How often release looks again, each time with a refreshed view, before it reports a loss.
_LOSS_RECHECKS = 2

# How long a Linux SMB mount may refuse to publish a free lock before that is a permission error.
_SMB_DENIED_GRACE_S = 2.0
# On Linux SMB, killing a process while it opens a file can leave the file open on the server
# until the share is unmounted, and an open record can refuse the rename that releases the
# lock. Each process therefore reads a record only once, and a waiter does not read it at once.
_SMB_READ_DELAY_S = 2.0
_SMB_MAX_REMEMBERED_RECORDS = 256
# Failed uses of `.<name>.locktmp` before a check for a phantom; ordinary races end sooner.
_SMB_PHANTOM_AFTER_RETRIES = 4
# Such a leaked handle blocks the rename that releases the lock until the server gives up on
# it (35 s on Samba). The slowest release measured with such a handle took 43 s.
_SMB_LEAKED_HANDLE_WAIT_S = 60.0
_WIN_DELETE_PENDING_RETRIES = 5
_INSPECT_TRANSITION_RETRIES = 4

_ACL_XATTR_NAMES = frozenset(
    {
        "system.posix_acl_access",
        "system.posix_acl_default",
        "system.nfs4_acl",
    }
)
_SPACE_EXHAUSTED_ERRNOS: frozenset[int] = frozenset(
    e for e in (errno.ENOSPC, getattr(errno, "EDQUOT", None)) if e is not None
)
_LOCKTMP_FALLBACK_ERRNOS: frozenset[int] = _SPACE_EXHAUSTED_ERRNOS | frozenset(
    {errno.EACCES, errno.EPERM}
)
_EMPTY_NAMES: frozenset[str] = frozenset()

# Per-path release serialization locks and sidecar prune throttle state.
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
# ---- Handle & Exceptions ----


class ForeignEntriesLeftoverError(OSError):
    """
    Raised when a release retired the owner record, but entries that `xflock` did not create
    kept it from removing the `<lock>` directory.

    The lock is released, and so is the handle. Nobody can acquire the lock until the listed
    entries are gone, and `xflock` never deletes them itself.

    Attributes:
        lock_path: The absolute lock path.
        entries: The names left inside `lock_path`, sorted.
    """

    def __init__(self, error: int | None, message: str, *, lock_path: Path, entries: Iterable[str]):
        super().__init__(error, message, str(lock_path))
        self.lock_path: Path = lock_path
        self.entries: tuple[str, ...] = tuple(entries)

    def __reduce__(self) -> tuple[object, ...]:
        # `OSError` keeps only the error number and the message in `args`.
        rebuild = functools.partial(type(self), lock_path=self.lock_path, entries=self.entries)
        return rebuild, self.args, self.__dict__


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
    _released_by_handle: bool = field(default=False, init=False, repr=False, compare=False)

    def _is_acquiring_process(self) -> bool:
        return (
            os.getpid() == self._owner_pid and self._fork_generation is _liveness._fork_generation
        )

    @property
    def released(self) -> bool:
        """`True` once this handle has released its acquisition."""
        return self._released_by_handle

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
            RuntimeError: If called from a process other than the acquiring process
                (for example, a forked child).
            ForeignEntriesLeftoverError: If the lock was released, but foreign entries kept
                `lock_path` from being removed.
            OSError: On other filesystem errors; the lock may still be held and retrying
                `release()` is safe.
        """
        if not self._is_acquiring_process():
            raise RuntimeError(
                f"refusing to release lock {self.lock_path} from pid {os.getpid()}: it was "
                f"acquired by pid {self._owner_pid}, and a forked child never owns its parent's "
                f"lock (use release_xflock(lock_path, token=...) for a deliberate "
                f"cross-process release)"
            )
        with self._lock:
            if self._released:
                return False
            try:
                released = _release_checked(self.lock_path, token=self.token)
            except ForeignEntriesLeftoverError:
                # Ownership was retired cleanly; only directory removal was blocked by foreign files.
                object.__setattr__(self, "_released_by_handle", True)
                object.__setattr__(self, "_released", True)
                raise
            if released:
                object.__setattr__(self, "_released_by_handle", True)
                object.__setattr__(self, "_released", True)
            return released

    def _release_for_context_exit(self) -> bool:
        """
        Context-manager exit release serialized per handle.

        Returns `True` if this handle (including an earlier or reentrant signal-handler
        `release()` call) released the lock, and `False` only if the lock was lost
        externally.
        """
        if not self._is_acquiring_process():
            return True
        with self._lock:
            if self._released:
                return self._released_by_handle
            try:
                released = _release_checked(self.lock_path, token=self.token)
            except ForeignEntriesLeftoverError:
                object.__setattr__(self, "_released_by_handle", True)
                object.__setattr__(self, "_released", True)
                raise
            if released:
                object.__setattr__(self, "_released_by_handle", True)
                object.__setattr__(self, "_released", True)
            return released or self._released_by_handle


def _poll_jitter() -> float:
    """Return a uniform jitter multiplier in `[0.5, 1.5]` without mutating global `random` state."""
    return 0.5 + secrets.randbelow(1001) / 1000.0


#
# ---- Ephemeral `.<name>.locktmp/` and Directory Helpers ----


def _is_locktmp_race_error(exc: OSError) -> bool:
    return isinstance(exc, FileNotFoundError) or exc.errno in _LOCKTMP_RACE_ERRNOS


def _locktmp_retry_backoff(attempt: int) -> None:
    if attempt < 4:
        return
    if attempt < 16:
        time.sleep(0.001)
    elif attempt < 32:
        time.sleep(0.01)
    else:
        time.sleep(0.1)


def _may_retry_locktmp(attempt: int, deadline: float | None) -> bool:
    """Allow the first few retries, which do not sleep, even when `deadline` has passed."""
    if attempt + 1 >= _LOCKTMP_RACE_RETRIES:
        return False
    return attempt < 4 or deadline is None or time.monotonic() < deadline


def _ensure_locktmp_dir(lock_path: Path, *, deadline: float | None = None) -> Path:
    """Ensure `<parent>/.<name>.locktmp` exists as a real directory (refusing symlinks/non-dirs)."""
    locktmp = _protocol._locktmp_dir(lock_path)
    for attempt in range(_LOCKTMP_RACE_RETRIES):
        try:
            _fs._retry_win_permission(functools.partial(os.mkdir, locktmp, _LOCK_DIR_MODE))
            return locktmp
        except FileExistsError:
            try:
                st = _fs._retry_win_permission(
                    functools.partial(_fs._lstat_dir_or_recheck_smb, locktmp)
                )
            except OSError as exc:
                if (
                    (
                        _is_locktmp_race_error(exc)
                        or _fs._is_linux_smb_transient_error(exc, lock_path)
                    )
                    and _may_retry_locktmp(attempt, deadline)
                    and _fs._is_dir(lock_path.parent)
                ):
                    if exc.errno == errno.ESTALE:
                        # Force wire revalidation of a stuck stale NFSv4 positive dentry:
                        # `rmdir` cannot remove a non-empty dir or non-dir, and drops stale
                        # dcache entries immediately when the server reports ENOENT/empty.
                        with contextlib.suppress(OSError):
                            _fs._retry_eintr(os.rmdir, locktmp)
                    _fs._revalidate_parent_dir(lock_path.parent)
                    _locktmp_retry_backoff(attempt)
                    continue
                raise
            if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
                raise NotADirectoryError(
                    f"lock administration path is not a directory: {locktmp}"
                ) from None
            return locktmp
        except OSError as exc:
            if (
                _fs._is_linux_smb_transient_error(exc, lock_path)
                and _may_retry_locktmp(attempt, deadline)
                and _fs._is_dir(lock_path.parent)
            ):
                _fs._revalidate_parent_dir(lock_path.parent)
                _locktmp_retry_backoff(attempt)
                continue
            raise
    raise AssertionError("unreachable")  # pragma: no cover


def _replace_phantom_locktmp(lock_path: Path) -> bool:
    """
    On Linux SMB, replace a `.<name>.locktmp` that only this client still sees.

    If the client looks up a directory while another client deletes it, it can mark its entry
    "delete pending" and never ask the server about it again. `mkdir` then reports that the
    directory exists, and using it fails with `ENOENT`. Touching, listing, or removing it does
    not help, but renaming a new directory onto it does. A rename cannot replace a directory
    that has entries, so this is safe if `.<name>.locktmp` exists after all. Returns `True`
    if it replaced the directory.
    """
    if not _fs._is_linux_smb_filesystem(lock_path):
        return False
    locktmp = _protocol._locktmp_dir(lock_path)
    try:
        if not stat.S_ISDIR(_fs._retry_eintr(os.lstat, locktmp).st_mode):
            return False
        _fs._retry_eintr(os.utime, locktmp, None, follow_symlinks=False)
        return False
    except FileNotFoundError:
        pass
    except OSError:
        return False
    # Without the lock name, so that a long one cannot make this name too long.
    fresh = locktmp.with_name(f".locktmp-{_protocol._new_lock_token()}")
    with contextlib.suppress(OSError):
        _fs._retry_eintr(os.mkdir, fresh, _LOCK_DIR_MODE)
        try:
            _fs._retry_eintr(os.rename, fresh, locktmp)
            return True
        except OSError:
            _fs._retry_eintr(os.rmdir, fresh)
    return False


def _try_remove_empty_locktmp(lock_path: Path) -> None:
    """Best-effort atomic removal of `<parent>/.<name>.locktmp` when empty."""
    locktmp = _protocol._locktmp_dir(lock_path)
    try:
        st = _fs._retry_eintr(os.lstat, locktmp)
    except OSError:
        return
    if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
        return
    with contextlib.suppress(OSError):
        _fs._retry_eintr(os.rmdir, locktmp)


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
    _fs._close(_fs._retry_eintr(os.open, path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666))


def _probe_fs_now(lock_path: Path) -> float:
    """Measure filesystem clock by creating and removing an ephemeral `retire-<id>.json` probe."""
    probe: Path | None = None
    candidate = _protocol._locktmp_dir(lock_path) / f"retire-{_protocol._new_lock_token()}.json"
    create_op = functools.partial(_create_empty_exclusive_file, candidate)
    try:
        for attempt in range(_LOCKTMP_RACE_RETRIES):
            try:
                _ensure_locktmp_dir(lock_path)
                _fs._retry_win_permission(create_op)
                probe = candidate
                return _fs._retry_eintr(os.lstat, candidate).st_mtime
            except OSError as exc:
                if (
                    _is_locktmp_race_error(exc)
                    and attempt + 1 < _LOCKTMP_RACE_RETRIES
                    and _fs._is_dir(lock_path.parent)
                ):
                    _fs._drop_stale_dir_cache(lock_path.parent, _protocol._locktmp_dir(lock_path))
                    _locktmp_retry_backoff(attempt)
                    continue
                return time.time()
        return time.time()
    except OSError:
        return time.time()
    finally:
        if probe is not None:
            with contextlib.suppress(OSError):
                _fs._retry_eintr(os.unlink, probe)
        _try_remove_empty_locktmp(lock_path)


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
# ---- Sidecar Pruning (Rule 5: `stage-<tok>/`, `retire-<id>.json`, `clean-<id>/`) ----


_SidecarVerdict = Literal["empty", "abandoned", "valid", "skip"]


def _verify_sidecar_dir(
    dir_path: Path,
    *,
    kind: Literal["stage", "clean"],
    suffix_token: str | None,
) -> tuple[_SidecarVerdict, str | None]:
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
        live = _fs._retry_eintr(os.lstat, dir_path)
    except OSError:
        return "skip", None
    if (
        _fs._is_symlink_or_reparse_point(live)
        or not stat.S_ISDIR(live.st_mode)
        or (st.st_ino != 0 and (live.st_dev, live.st_ino) != (st.st_dev, st.st_ino))
    ):
        return "skip", None
    if len(raw) == 0:
        return "abandoned", entry
    if _protocol._parse_owner_record(raw, filename_token=file_token) is None:
        return "skip", None
    return "valid", entry


def _remove_verified_cleanup_dir(cleanup_path: Path, *, suffix_token: str | None) -> bool:
    verdict, owner_entry = _verify_sidecar_dir(
        cleanup_path, kind="clean", suffix_token=suffix_token
    )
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


def _prune_verified_sidecar_dir(
    locktmp: Path,
    entry_path: Path,
    *,
    kind: Literal["stage", "clean"],
    suffix_token: str | None,
    retention_s: float,
    now_s: float,
) -> bool:
    try:
        st = _fs._retry_eintr(os.lstat, entry_path)
    except FileNotFoundError:
        return False
    if (
        _fs._is_symlink_or_reparse_point(st)
        or not stat.S_ISDIR(st.st_mode)
        or (now_s - st.st_mtime) <= retention_s
    ):
        return False
    verdict, _owner_entry = _verify_sidecar_dir(entry_path, kind=kind, suffix_token=suffix_token)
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
    # so a paused acquirer can never publish an emptied `stage-<token>/` into `<lock>`.
    cleanup_path = locktmp / f"clean-{_protocol._new_lock_token()}"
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
    locktmp: Path,
    name: str,
    *,
    retention_s: float,
    now_s: float,
) -> bool:
    file_path = locktmp / name
    try:
        st = _fs._retry_eintr(os.lstat, file_path)
    except OSError:
        return False
    if (
        _fs._is_symlink_or_reparse_point(st)
        or not stat.S_ISREG(st.st_mode)
        or st.st_size > _protocol._MAX_OWNER_BYTES
        or _retire_receipt_age_s(st, now_s) <= retention_s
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
    try:
        cur = _fs._retry_eintr(os.lstat, file_path)
    except OSError:
        return False
    if (
        _fs._is_symlink_or_reparse_point(cur)
        or not stat.S_ISREG(cur.st_mode)
        or (st.st_ino != 0 and (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino))
        or _retire_receipt_age_s(cur, now_s) <= retention_s
    ):
        return False
    with contextlib.suppress(FileNotFoundError):
        _fs._retry_win_permission(functools.partial(os.unlink, file_path))
        return True
    return False


def _prune_expired_sidecars(
    lock_path: Path,
    retention_s: float,
    *,
    now_s: float | None = None,
    exclude_names: frozenset[str] = _EMPTY_NAMES,
    max_entries: int | None = _MAX_PRUNE_CANDIDATES_PER_ACQUIRE,
) -> bool:
    """
    Prune `.<name>.locktmp/` protocol entries older than `retention_s` (Rule 5):
    `stage-<token>/` (detached via `clean-<id>/` first), `retire-<attempt_id>.json`
    (aged via `max(st_mtime, st_ctime)` on POSIX), and `clean-<id>/`. Non-matching names
    (including NFS `.nfs*`) are ignored and never touched. Never infers liveness.

    Lists a bounded number of names without pre-statting the full directory and caps per-call
    work (`max_entries`, default 64 pruned entries) while advancing past unprunable entries so
    head-of-line leftovers cannot starve later expired sidecars.
    """
    locktmp = _protocol._locktmp_dir(lock_path)
    try:
        st_lt = _fs._retry_eintr(os.lstat, locktmp)
    except FileNotFoundError:
        return False
    except OSError:
        log.debug("Could not stat %s for expired lock sidecars", locktmp)
        return False
    if _fs._is_symlink_or_reparse_point(st_lt) or not stat.S_ISDIR(st_lt.st_mode):
        log.debug("Refusing to scan non-directory %s for expired lock sidecars", locktmp)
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
        for name in _fs._scan_dir_names(locktmp, max_scanned):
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
            entry_path = locktmp / name
            try:
                est = _fs._retry_eintr(os.lstat, entry_path)
            except OSError:
                continue
            if _fs._is_symlink_or_reparse_point(est):
                continue
            if stat.S_ISDIR(est.st_mode) and (m_stage is not None or m_clean is not None):
                if resolved_now is None:
                    resolved_now = _probe_fs_now(lock_path)
                if (resolved_now - est.st_mtime) <= retention_s:
                    continue
                expired_attempts += 1
                kind: Literal["stage", "clean"] = "stage" if m_stage is not None else "clean"
                suffix_tok = m_stage.group(1) if m_stage is not None else None
                with contextlib.suppress(OSError):
                    if _prune_verified_sidecar_dir(
                        locktmp,
                        entry_path,
                        kind=kind,
                        suffix_token=suffix_tok,
                        retention_s=retention_s,
                        now_s=resolved_now,
                    ):
                        pruned_any = True
                        pruned_count += 1
            elif m_retire is not None and stat.S_ISREG(est.st_mode):
                if resolved_now is None:
                    resolved_now = _probe_fs_now(lock_path)
                if _retire_receipt_age_s(est, resolved_now) <= retention_s:
                    continue
                expired_attempts += 1
                with contextlib.suppress(OSError):
                    if _prune_verified_retire_file(
                        locktmp,
                        name,
                        retention_s=retention_s,
                        now_s=resolved_now,
                    ):
                        pruned_any = True
                        pruned_count += 1
    except FileNotFoundError:
        return pruned_any
    except OSError:
        log.debug("Could not scan %s for expired lock sidecars", locktmp)
        return pruned_any

    _try_remove_empty_locktmp(lock_path)
    return pruned_any


def _maybe_prune_expired_sidecars(state: _AcquireState) -> bool:
    """
    Throttle post-commit sidecar pruning to at most once per `retention_s / 4` per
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
    interval = state.retention_s / 4.0
    key = (os.path.normcase(os.fspath(state.path)), _liveness._fork_generation, pid)
    now_mono = time.monotonic()
    with guard:
        last = _LAST_PRUNE_MONO.get(key)
        if last is not None and (now_mono - last) < interval:
            return False
        if len(_LAST_PRUNE_MONO) >= _MAX_LAST_PRUNE_ENTRIES:
            _LAST_PRUNE_MONO.clear()
        _LAST_PRUNE_MONO[key] = now_mono

    now_s: float | None = None
    with contextlib.suppress(OSError):
        now_s = _fs._retry_eintr(os.lstat, state.path).st_mtime
    try:
        return _prune_expired_sidecars(state.path, state.retention_s, now_s=now_s)
    except BaseException:
        with guard:
            if _LAST_PRUNE_MONO.get(key) == now_mono:
                _LAST_PRUNE_MONO.pop(key, None)
        raise


#
# ---- Staging & Optional Durability (Rule 3.2) ----


class _StageVanishedError(Exception):
    """
    Raised by `_prepare_stage_dir()` when a stage directory vanished or hit a retransmitted
    `MKDIR` (`EEXIST`). Flush or `close()` failures never raise `_StageVanishedError`.
    """

    def __init__(self, error: OSError) -> None:
        super().__init__(str(error))
        self.error: OSError = error


def _prepare_stage_dir(
    lock_path: Path, token: str, *, fsync: bool = True, deadline: float | None = None
) -> tuple[Path, os.stat_result]:
    encoded = _protocol._serialize_owner_record(
        lock_path.name, token, _liveness._build_owner_identity()
    )
    owner_name = _protocol._owner_filename(token)
    candidate = _protocol._locktmp_dir(lock_path) / f"stage-{token}"
    stage_dir: Path | None = None
    fd = -1
    replaced_phantom = False
    try:
        for attempt in range(_LOCKTMP_RACE_RETRIES):
            try:
                _ensure_locktmp_dir(lock_path, deadline=deadline)
            except OSError as exc:
                if _is_locktmp_race_error(exc) and _fs._is_dir(lock_path.parent):
                    # Do not nest 64x64 retries here; let `acquire_xflock` check deadline.
                    raise _StageVanishedError(exc) from exc
                raise
            try:
                _fs._retry_win_permission(functools.partial(os.mkdir, candidate, _LOCK_DIR_MODE))
                stage_dir = candidate
                break
            except FileExistsError as exc:
                # Retransmitted NFS MKDIR whose first reply was lost; clean empty dir & restage.
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.rmdir, candidate)
                raise _StageVanishedError(exc) from exc
            except OSError as exc:
                if (
                    (
                        _is_locktmp_race_error(exc)
                        or _fs._is_linux_smb_transient_error(exc, lock_path)
                    )
                    and _may_retry_locktmp(attempt, deadline)
                    and _fs._is_dir(lock_path.parent)
                ):
                    _fs._drop_stale_dir_cache(lock_path.parent, _protocol._locktmp_dir(lock_path))
                    if attempt >= _SMB_PHANTOM_AFTER_RETRIES:
                        _replace_phantom_locktmp(lock_path)
                    _locktmp_retry_backoff(attempt)
                    continue
                if isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE:
                    # A short timeout can end before the check above, so check here too.
                    if (
                        not replaced_phantom
                        and attempt + 1 < _LOCKTMP_RACE_RETRIES
                        and _replace_phantom_locktmp(lock_path)
                    ):
                        replaced_phantom = True
                        continue
                    raise _StageVanishedError(exc) from exc
                raise
        assert stage_dir is not None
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
        # Detach fd before closing it so NFS close-time flush errors are never double-closed.
        fd_to_close = fd
        fd = -1
        _fs._close(fd_to_close)
        if fsync and not _fs._fsync_dir_if_supported(stage_dir):
            raise _StageVanishedError(
                FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(stage_dir))
            )
        try:
            return stage_dir, _fs._retry_eintr(os.lstat, stage_dir)
        except FileNotFoundError as exc:
            raise _StageVanishedError(exc) from exc
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                _fs._close(fd)
        if stage_dir is not None:
            with contextlib.suppress(OSError):
                _remove_flat_dir(stage_dir, owner_file=owner_name)
        _try_remove_empty_locktmp(lock_path)
        raise


#
# ---- Lock Path Inspection (Rule 2) ----


# Records read on Linux SMB mounts, by lock path and token. A record never changes, and no
# token is used twice, so listing `<lock>` is enough to see that the holder is still the same.
_smb_records: dict[tuple[str, str], bytes] = {}


def _remember_smb_record(lock_path: Path, token: str, raw: bytes) -> None:
    if (str(lock_path), token) not in _smb_records and _fs._is_linux_smb_filesystem(lock_path):
        if len(_smb_records) >= _SMB_MAX_REMEMBERED_RECORDS:
            _smb_records.clear()
        _smb_records[str(lock_path), token] = raw


def _is_other_object(a: os.stat_result, b: os.stat_result) -> bool:
    """
    Whether the file IDs prove that `a` and `b` are two objects. An ID of 0 is unknown: Windows
    gives none for a path that it does not let us open, and it can do so at one moment and not at
    another.
    """
    return a.st_ino != 0 and b.st_ino != 0 and (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)


def _inspect_lock_path(
    lock_path: Path,
    *,
    raise_on_error: bool = False,
    target_token: str | None = None,
    defer_read: Callable[[str], bool] | None = None,
) -> _protocol._LockInspection:
    """
    Inspect `lock_path` into `"absent"`, `"not_a_dir"`, `"empty"`, `"valid"`, `"unexpected"`,
    or `"io_error"`. Returns `"unread"` for a held lock if its record was not read before and
    `defer_read(token)` returns `True`.

    Unified path-based implementation across POSIX, macOS, and Windows: refuses symlinks
    and reparse points via `os.lstat`, reads `owner-<token>.json` through `_read_regular_file`
    (`O_NOFOLLOW | O_NONBLOCK` on POSIX, `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT` on
    Windows), and retries bounded in-flight transitions and Windows `STATUS_DELETE_PENDING`.
    Operational `OSError`s (`EMFILE`, `EIO`, `EACCES`, `ETIMEDOUT`, etc.) produce `"io_error"`
    so callers report `holder_state="unknown"` rather than advising deletion of a healthy lock.
    """
    st: os.stat_result | None = None
    for dp_attempt in range(_WIN_DELETE_PENDING_RETRIES):
        try:
            st = _fs._lstat_dir_or_recheck_smb(lock_path)
            break
        except FileNotFoundError:
            return _protocol._LockInspection(kind="absent")
        except NotADirectoryError:
            return _protocol._LockInspection(
                kind="not_a_dir", detail="lock path is not a directory"
            )
        except PermissionError as exc:
            if sys.platform == "win32" and dp_attempt + 1 < _WIN_DELETE_PENDING_RETRIES:
                time.sleep(_fs._WIN_RETRY_POLL_S)
                continue
            if raise_on_error:
                raise
            return _protocol._LockInspection(kind="io_error", detail=str(exc))
        except OSError as exc:
            if exc.errno in _fs._NOFOLLOW_ERRNOS:
                return _protocol._LockInspection(kind="not_a_dir", detail="lock path is a symlink")
            if raise_on_error:
                raise
            if exc.errno == errno.ESTALE:
                return _protocol._LockInspection(kind="absent")
            return _protocol._LockInspection(kind="io_error", detail=str(exc))
    assert st is not None
    dir_st: os.stat_result = st

    if _fs._is_symlink_or_reparse_point(dir_st):
        return _protocol._LockInspection(
            kind="not_a_dir", detail="lock path is a symlink or reparse point"
        )
    if not stat.S_ISDIR(dir_st.st_mode):
        return _protocol._LockInspection(kind="not_a_dir", detail="lock path is not a directory")

    def _lstat_live_dir() -> os.stat_result | None:
        try:
            live = _fs._lstat_dir_or_recheck_smb(lock_path)
        except FileNotFoundError:
            return None
        except NotADirectoryError:
            return None
        except OSError:
            if raise_on_error:
                raise
            return None
        if _fs._is_symlink_or_reparse_point(live) or not stat.S_ISDIR(live.st_mode):
            return None
        return live

    def _still_same_dir() -> bool:
        live = _lstat_live_dir()
        if live is None:
            return False
        return not _is_other_object(dir_st, live)

    def _bad(detail: str) -> _protocol._LockInspection:
        return _protocol._LockInspection(
            "unexpected",
            dir_st.st_dev,
            dir_st.st_ino,
            dir_st.st_mtime,
            detail=detail,
            uid=dir_st.st_uid,
            gid=dir_st.st_gid,
        )

    def _io_err(detail: str) -> _protocol._LockInspection:
        return _protocol._LockInspection(
            "io_error",
            dir_st.st_dev,
            dir_st.st_ino,
            dir_st.st_mtime,
            detail=detail,
            uid=dir_st.st_uid,
            gid=dir_st.st_gid,
        )

    last_detail = ""
    for attempt in range(_INSPECT_TRANSITION_RETRIES):
        entries: list[str] | None = None
        for dp_attempt in range(_WIN_DELETE_PENDING_RETRIES):
            try:
                entries = _fs._retry_eintr(os.listdir, lock_path)
                break
            except FileNotFoundError:
                return _protocol._LockInspection(kind="absent")
            except PermissionError as exc:
                if sys.platform == "win32" and dp_attempt + 1 < _WIN_DELETE_PENDING_RETRIES:
                    time.sleep(_fs._WIN_RETRY_POLL_S)
                    if not _still_same_dir():
                        return _protocol._LockInspection(kind="absent")
                    continue
                if not _still_same_dir():
                    return _protocol._LockInspection(kind="absent")
                if raise_on_error:
                    raise
                return _io_err(str(exc))
            except OSError as exc:
                if not _still_same_dir():
                    return _protocol._LockInspection(kind="absent")
                if raise_on_error:
                    raise
                if exc.errno == errno.ESTALE:
                    return _protocol._LockInspection(kind="absent")
                return _io_err(str(exc))
        assert entries is not None

        live_dir = _lstat_live_dir()
        if live_dir is None:
            return _protocol._LockInspection(kind="absent")
        dir_st = live_dir
        visible_entries = [
            name for name in entries if not _fs._is_linux_smb_silly_rename(name, lock_path)
        ]
        if not visible_entries:
            return _protocol._LockInspection(
                "empty",
                dir_st.st_dev,
                dir_st.st_ino,
                dir_st.st_mtime,
                uid=dir_st.st_uid,
                gid=dir_st.st_gid,
            )
        if len(visible_entries) > 1:
            if target_token is not None:
                target_name = _protocol._owner_filename(target_token)
                if target_name in visible_entries:
                    entry = target_name
                else:
                    if any(_protocol._OWNER_FILE_RE.fullmatch(n) for n in visible_entries):
                        return _protocol._LockInspection(kind="absent")
                    return _bad(f"lock directory contains {len(visible_entries)} entries")
            else:
                return _bad(f"lock directory contains {len(visible_entries)} entries")
        else:
            entry = visible_entries[0]

        m = _protocol._OWNER_FILE_RE.fullmatch(entry)
        if m is None:
            return _bad(f"unexpected entry {entry!r} in lock directory")
        filename_token = m.group(1)
        rec_path = lock_path / entry

        raw: bytes | None = None
        read_error: OSError | None = None
        bad_result: _protocol._LockInspection | None = None
        remembered = _smb_records.get((str(lock_path), filename_token))
        if remembered is not None:
            raw = remembered
        elif defer_read is not None and defer_read(filename_token):
            return _protocol._LockInspection(
                "unread",
                dir_st.st_dev,
                dir_st.st_ino,
                dir_st.st_mtime,
                owner_file=entry,
                detail="record not read yet",
                uid=dir_st.st_uid,
                gid=dir_st.st_gid,
            )
        for dp_attempt in range(_WIN_DELETE_PENDING_RETRIES):
            if raw is not None:
                break
            try:
                read_status, read_bytes = _fs._read_regular_file(
                    rec_path, _protocol._MAX_OWNER_BYTES
                )
                if read_status == "invalid":
                    if not _still_same_dir():
                        return _protocol._LockInspection(kind="absent")
                    bad_result = _bad(f"invalid {entry}")
                    break
                if read_status == "oversized":
                    if not _still_same_dir():
                        return _protocol._LockInspection(kind="absent")
                    bad_result = _bad(f"{entry} exceeds max size")
                    break
                raw = read_bytes
                break
            except PermissionError as exc:
                if sys.platform == "win32" and dp_attempt + 1 < _WIN_DELETE_PENDING_RETRIES:
                    time.sleep(_fs._WIN_RETRY_POLL_S)
                    if not _still_same_dir():
                        return _protocol._LockInspection(kind="absent")
                    continue
                read_error = exc
                break
            except OSError as exc:
                read_error = exc
                break

        if bad_result is not None:
            return bad_result
        if isinstance(read_error, FileNotFoundError):
            if not _still_same_dir():
                return _protocol._LockInspection(kind="absent")
            last_detail = str(read_error)
            if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                continue
            if _try_rmdir_empty_lock(lock_path) or not _still_same_dir():
                return _protocol._LockInspection(kind="absent")
            return _io_err(f"missing {entry}")
        if read_error is not None:
            if not _still_same_dir():
                return _protocol._LockInspection(kind="absent")
            if read_error.errno == errno.ESTALE:
                last_detail = str(read_error)
                if raise_on_error:
                    still_listed = False
                    with contextlib.suppress(OSError):
                        still_listed = entry in _fs._retry_eintr(os.listdir, lock_path)
                    if still_listed:
                        if _try_rmdir_empty_lock(lock_path) or not _still_same_dir():
                            return _protocol._LockInspection(kind="absent")
                        raise read_error
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                if _try_rmdir_empty_lock(lock_path) or not _still_same_dir():
                    return _protocol._LockInspection(kind="absent")
                if raise_on_error:
                    raise read_error
                return _io_err(last_detail)
            if read_error.errno in _fs._NOFOLLOW_OR_NONREG_ERRNOS:
                return _bad(f"invalid {entry}")
            if raise_on_error:
                raise read_error
            return _io_err(str(read_error))

        assert raw is not None
        if len(raw) > _protocol._MAX_OWNER_BYTES:
            if not _still_same_dir():
                return _protocol._LockInspection(kind="absent")
            return _bad(f"{entry} exceeds max size")
        info, parse_detail = _protocol._parse_owner_record_with_detail(
            raw, filename=entry, filename_token=filename_token
        )
        live_after = _lstat_live_dir()
        if live_after is None:
            return _protocol._LockInspection(kind="absent")
        if info is None:
            if _is_other_object(dir_st, live_after) and attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                dir_st = live_after
                continue
            return _bad(parse_detail)
        dir_st = live_after
        if defer_read is not None or target_token is not None:
            _remember_smb_record(lock_path, filename_token, raw)
        return _protocol._LockInspection(
            "valid",
            dir_st.st_dev,
            dir_st.st_ino,
            dir_st.st_mtime,
            info=info,
            owner_file=entry,
            uid=dir_st.st_uid,
            gid=dir_st.st_gid,
        )
    return _io_err(last_detail or "lock directory changed repeatedly during inspection")


#
# ---- Cross-User Helpers & Timeout Diagnostics ----


def _with_cross_user_hint(exc: OSError, action: str) -> PermissionError:
    return PermissionError(
        exc.errno, f"{exc.strerror or exc} ({action}; {_protocol._CROSS_USER_HINT})", exc.filename
    )


def _is_transient_denial(exc: OSError) -> bool:
    return isinstance(exc, PermissionError) or exc.errno == errno.EBUSY


def _is_other_users_lock(insp: _protocol._LockInspection, own_uid: int | None) -> bool:
    return own_uid is not None and insp.uid >= 0 and insp.uid != own_uid


def _locktmp_shuts_out_holder(lock_path: Path, insp: _protocol._LockInspection) -> bool:
    """
    Return `True` if another user's holder could not write into `.<name>.locktmp/`.

    Allows root (`uid == 0`), same UID, matching group with `wx`, other `wx`, and
    POSIX/NFSv4 ACL xattrs reported by `os.listxattr(locktmp, follow_symlinks=False)`.
    """
    if insp.uid == 0:
        return False
    locktmp = _protocol._locktmp_dir(lock_path)
    try:
        st = _fs._retry_eintr(os.lstat, locktmp)
    except OSError:
        return False
    if st.st_uid == insp.uid:
        return False
    group_wx = stat.S_IWGRP | stat.S_IXGRP
    if st.st_mode & group_wx == group_wx and insp.gid >= 0 and st.st_gid == insp.gid:
        return False
    other_wx = stat.S_IWOTH | stat.S_IXOTH
    if st.st_mode & other_wx == other_wx:
        return False
    listxattr = getattr(os, "listxattr", None)
    if listxattr is not None:
        with contextlib.suppress(OSError):
            xattrs = _fs._retry_eintr(listxattr, locktmp, follow_symlinks=False)
            if any(attr in _ACL_XATTR_NAMES for attr in xattrs):
                return False
    return True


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
    if insp.kind != "valid" or insp.token is None:
        return "contended"
    owner = insp.owner
    if owner is None:
        return "unknown"
    liveness = _liveness._probe_owner_liveness(owner, lock_path=lock_path, token=insp.token)
    if liveness is None:
        return "unknown"
    if liveness is False:
        return "dead"
    pid = owner.get("pid")
    identity = _liveness._pid_identity(pid, **_liveness._owner_pid_probe_args(owner))
    if identity == "verified":
        return "self" if pid == os.getpid() else "running"
    if identity == "dead":
        return "dead"
    return "unverified" if identity == "unverified" else "unknown"


def _format_timeout_message(
    lock_path: Path,
    timeout: float,
    insp: _protocol._LockInspection,
    now_s: float,
    *,
    verdict: _TimeoutVerdict,
    reclaim_dead: bool = True,
    reclaim_denied: bool = False,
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
                "a newer version of xflock may hold this lock: do not remove it; use the same "
                "version in every process that shares the lock"
            )
        else:
            action = (
                f"this is not a valid {LOCK_FORMAT_VERSION} lock: check that this is the path "
                f"you meant to lock, and look at what it contains before you change anything, "
                f"because it may be other data or a lock in use "
                f"(see Operator Recovery in {_protocol._REFERENCE_URL})"
            )
    elif verdict != "contended" and insp.token is not None:
        owner = insp.owner or {}
        host = owner.get("host")
        shown_host = host if isinstance(host, str) else "?"
        detail = (
            f"held by pid={owner.get('pid', '?')} host={shown_host!r} token={insp.token} "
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
        elif verdict == "dead" and reclaim_denied:
            action = (
                f"the holder is not running, but this process may not reclaim its lock "
                f"(permission denied; {_protocol._CROSS_USER_HINT}): once you have confirmed that, "
                f"release the lock as a user who may replace it, with {release}"
            )
        elif verdict == "dead":
            action = (
                f"the holder is not running, but its lock was not reclaimed before the timeout: "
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
        detail = f"could not prepare the lock in {_protocol._locktmp_dir(lock_path)}: {stage_error}"
        action = (
            "other processes may be removing that directory at the same time, or this machine "
            "may see an outdated copy of it on a network drive: retry, or pass a longer timeout"
        )
    else:
        detail = "contended by another process"
        action = "retry, or pass a longer timeout"
    message = f"could not acquire lock {lock_path} within {timeout:g}s ({detail}); {action}"
    if last_denied is not None:
        if sys.platform == "win32" and isinstance(last_denied, PermissionError):
            message += f"; transient permission error: {last_denied}"
        else:
            message += (
                f"; the last attempt to publish the lock was refused with {last_denied}, which "
                f"was treated as contention because the lock belongs to this user"
            )
    return message


#
# ---- Unified Retirement Protocol (Rule 4) ----


def _check_release_inspection(path: Path, insp: _protocol._LockInspection, *, token: str) -> bool:
    if insp.kind in {"absent", "empty"}:
        # An empty directory at `path` means `owner-<token>.json` was already retired:
        # report False (`LockLostError`), never `OSError`.
        return False
    if insp.kind == "not_a_dir":
        raise NotADirectoryError(f"refusing to release lock path {path}: {insp.detail}")
    if insp.kind in {"unexpected", "io_error"}:
        raise OSError(f"refusing to release lock path {path}: {insp.detail}")
    return insp.token == token


def _verify_retire_receipt(locktmp: Path, retire_name: str, *, token: str) -> bool:
    """Return `True` if `.<name>.locktmp/<retire_name>` is our lost-reply retirement receipt."""
    for attempt in range(3):
        try:
            st_lt = _fs._lstat_dir_or_recheck_smb(locktmp)
        except OSError as exc:
            if _fs._is_linux_smb_transient_error(exc, locktmp) and attempt < 2:
                _fs._revalidate_parent_dir(locktmp.parent)
                time.sleep(_fs._WIN_RETRY_POLL_S)
                continue
            return False
        if _fs._is_symlink_or_reparse_point(st_lt) or not stat.S_ISDIR(st_lt.st_mode):
            return False
        try:
            read_status, raw = _fs._read_regular_file(
                locktmp / retire_name, _protocol._MAX_OWNER_BYTES
            )
        except OSError as exc:
            if _fs._is_linux_smb_transient_error(exc, locktmp) and attempt < 2:
                _fs._revalidate_parent_dir(locktmp)
                time.sleep(_fs._WIN_RETRY_POLL_S)
                continue
            return False
        if read_status != "ok" or raw is None:
            return False
        info = _protocol._parse_owner_record(raw)
        return info is not None and info.get("token") == token
    return False


def _unlink_retire_receipt(locktmp: Path, retire_name: str) -> None:
    """Best-effort unlink of `retire-<attempt_id>.json` inside `.<name>.locktmp/`."""
    with contextlib.suppress(FileNotFoundError, OSError):
        _fs._retry_win_permission(functools.partial(os.unlink, locktmp / retire_name))


def _finalize_lock_dir_after_retire(
    path: Path, *, owner_name: str, effective_deadline: float
) -> None:
    """
    Remove `<lock>` after retiring `owner-<token>.json`, raising `ForeignEntriesLeftoverError`
    if `<lock>` cannot be removed solely because unexpected foreign entries remain inside it.
    """
    try:
        st = _fs._retry_eintr(os.lstat, path)
    except (FileNotFoundError, OSError):
        return
    if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
        return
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
        if not is_not_empty:
            return
        try:
            entries = _fs._retry_eintr(os.listdir, path)
        except OSError:
            return
        if not entries:
            with contextlib.suppress(OSError):
                _fs._retry_eintr(os.rmdir, path)
            return
        foreign = [name for name in entries if not _fs._is_linux_smb_silly_rename(name, path)]
        if not foreign:
            # Ephemeral Linux CIFS/SMB `.__smb*` silly-rename placeholders vanish automatically
            # once concurrent readers close their handles; retry `rmdir` briefly and leave any
            # remaining empty-dir cleanup to waiters.
            for _ in range(5):
                if (remaining := effective_deadline - time.monotonic()) <= 0:
                    return
                time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                try:
                    _fs._retry_eintr(os.rmdir, path)
                    return
                except FileNotFoundError:
                    return
                except OSError:
                    continue
            return
        if any(_protocol._OWNER_FILE_RE.fullmatch(name) is not None for name in foreign):
            # A successor legitimately acquired `<lock>` right after our retirement.
            return
        shown = sorted(foreign)
        listed = ", ".join(repr(n) for n in shown[:10])
        if len(shown) > 10:
            listed += f" (+{len(shown) - 10} more)"
        raise ForeignEntriesLeftoverError(
            exc.errno,
            f"released lock {path} (retired {owner_name}), but could not remove {path} "
            f"because unexpected foreign entries remain: {listed}",
            lock_path=path,
            entries=shown,
        ) from exc


def _retire_via_direct_unlink(
    path: Path,
    *,
    owner_name: str,
    effective_deadline: float,
    has_receipt: Callable[[], bool] = lambda: False,
) -> bool:
    """
    Degraded full-filesystem / inaccessible-`.locktmp` release fallback:
    directly unlink our exact token-named `<lock>/owner-<token>.json`, then attempt
    `rmdir(<lock>)` and clean up empty `.<name>.locktmp/`.

    `has_receipt` tells whether an earlier retire rename of the same release ran after all.
    An unlink leaves no receipt: if it ran but reported `ENOENT`, this returns `False`.
    """
    target = path / owner_name
    smb_unlink_eio_attempted = False
    absence_rechecks = 0
    while True:
        unlink_started = False
        try:
            _fs._require_real_dir(path, f"refusing to release lock path {path}: not a directory")
            unlink_started = True
            _fs._retry_win_permission(
                functools.partial(os.unlink, target),
                deadline=effective_deadline,
            )
            break
        except FileNotFoundError:
            if smb_unlink_eio_attempted:
                # A previous Linux CIFS/SMB `os.unlink` executed `DELETE_ON_CLOSE` on the
                # server before returning `-EIO` (e.g. compound `Close unmatched open`).
                break
            if has_receipt():
                break
            if absence_rechecks < _LOSS_RECHECKS:
                # Stale answers must not end a release that still holds the lock.
                absence_rechecks += 1
                _fs._drop_stale_dir_cache(path.parent, path)
                continue
            log.debug("Direct-unlink retire saw FileNotFoundError for %s", target)
            return False
        except OSError as exc:
            is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
            is_smb_enotdir = (
                unlink_started
                and isinstance(exc, NotADirectoryError)
                and _fs._is_linux_smb_filesystem(path)
            )
            if is_smb_eio or is_smb_enotdir:
                if unlink_started and is_smb_eio:
                    smb_unlink_eio_attempted = True
                remaining = effective_deadline - time.monotonic()
                if remaining > 0:
                    _fs._revalidate_parent_dir(path.parent)
                    time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                    continue
                if smb_unlink_eio_attempted:
                    _fs._revalidate_parent_dir(path)
                    try:
                        _fs._retry_eintr(os.lstat, target)
                    except FileNotFoundError:
                        break
                    except OSError:
                        pass
            raise
    _finalize_lock_dir_after_retire(
        path, owner_name=owner_name, effective_deadline=effective_deadline
    )
    _try_remove_empty_locktmp(path)
    return True


def _retire_lock(
    path: Path,
    *,
    token: str,
    retry_deadline: float | None = None,
) -> bool:
    """
    Unified retirement protocol (Rule 4) for `XfLock.release()`, `release_xflock()`,
    and dead-owner reclaim.

    Moves `<lock>/owner-<token>.json` to `.<name>.locktmp/retire-<attempt_id>.json`,
    removes `<lock>` when empty, unlinks the receipt, removes `.<name>.locktmp/` when
    empty, and returns `True` iff this caller won. Token-named paths eliminate ABA races
    across remounts and inode reloads without `(st_dev, st_ino)` release binding. Falls
    back to direct token-safe `unlink` + `rmdir` if `.<name>.locktmp/` cannot be created
    or entered due to `ENOSPC`/`EDQUOT`/`EACCES`/`EPERM`.
    """
    with _serialize_in_process_release(path):
        now_mono = time.monotonic()
        cap = now_mono + _fs._WIN_RETRY_S
        effective_deadline = cap if retry_deadline is None else min(cap, retry_deadline)
        owner_name = _protocol._owner_filename(token)
        attempt_id = _protocol._new_lock_token()
        retire_name = f"retire-{attempt_id}.json"
        locktmp = _protocol._locktmp_dir(path)
        vanish_retries = 0
        smb_rename_eio_retries = 0
        rename_tried = False  # It may have run on the server even if it reported an error.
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
            _fs._drop_stale_dir_cache(path.parent, path)
            return False

        def has_receipt() -> bool:
            """Whether a retire rename of this release ran although it reported an error."""
            if not rename_tried:
                return False
            _fs._revalidate_parent_dir(locktmp)
            return _verify_retire_receipt(locktmp, retire_name, token=token)

        def release_in_place() -> bool:
            released = _retire_via_direct_unlink(
                path,
                owner_name=owner_name,
                effective_deadline=effective_deadline,
                has_receipt=has_receipt,
            )
            if released and rename_tried:
                _unlink_retire_receipt(locktmp, retire_name)
            return released

        try:
            while True:
                try:
                    insp = _fs._retry_win_permission(
                        functools.partial(
                            _inspect_lock_path, path, raise_on_error=True, target_token=token
                        ),
                        deadline=effective_deadline,
                    )
                except OSError as exc:
                    if (
                        _fs._is_linux_smb_transient_error(exc, path)
                        and (remaining := effective_deadline - time.monotonic()) > 0
                    ):
                        _fs._revalidate_parent_dir(path.parent)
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

                # Best-effort timestamp refresh and lock-dir check before creating `.locktmp/`
                # so `.locktmp/` sits empty for zero intervening syscalls before `os.rename()`.
                if not touched:
                    _fs._touch_owner_file_best_effort(path, owner_name)
                    touched = True
                try:
                    _fs._retry_win_permission(
                        functools.partial(
                            _fs._require_real_dir,
                            path,
                            f"refusing to release lock path {path}: not a directory",
                        ),
                        deadline=effective_deadline,
                    )
                except FileNotFoundError:
                    if has_receipt():
                        break
                    if not confirm_loss():
                        continue
                    return False
                except OSError as exc:
                    if (
                        _fs._is_linux_smb_transient_error(exc, path)
                        and (remaining := effective_deadline - time.monotonic()) > 0
                    ):
                        _fs._revalidate_parent_dir(path.parent)
                        time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                        continue
                    raise

                try:
                    locktmp = _ensure_locktmp_dir(path)
                except OSError as exc:
                    if exc.errno in _SPACE_EXHAUSTED_ERRNOS or exc.errno == errno.ESTALE:
                        return release_in_place()
                    is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
                    if (
                        _is_transient_denial(exc) or is_smb_eio
                    ) and time.monotonic() < effective_deadline:
                        if is_smb_eio:
                            _fs._revalidate_parent_dir(path.parent)
                        else:
                            _try_remove_empty_locktmp(path)
                        time.sleep(
                            min(
                                _fs._WIN_RETRY_POLL_S,
                                max(0.0, effective_deadline - time.monotonic()),
                            )
                        )
                        continue
                    if exc.errno in _LOCKTMP_FALLBACK_ERRNOS:
                        return release_in_place()
                    raise

                try:
                    rename_tried = True
                    _fs._rename_file_exclusive_on_win32(path / owner_name, locktmp / retire_name)
                except OSError as exc:
                    # No errno proves that the rename did not run, but this attempt's receipt
                    # proves that it did, so look for that before anything else. A failed rename
                    # also makes an NFS client cache our owner file as missing, so refresh
                    # <lock> as well as `.locktmp` before looking.
                    _fs._drop_stale_dir_cache(path.parent, locktmp, path)
                    if _verify_retire_receipt(locktmp, retire_name, token=token):
                        break
                    if exc.errno in _SPACE_EXHAUSTED_ERRNOS:
                        return release_in_place()
                    is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
                    is_smb_enotdir = isinstance(
                        exc, NotADirectoryError
                    ) and _fs._is_linux_smb_filesystem(path)
                    if _is_transient_denial(exc) or is_smb_eio or is_smb_enotdir:
                        if is_smb_eio or is_smb_enotdir:
                            _fs._revalidate_parent_dir(locktmp)
                            if _verify_retire_receipt(locktmp, retire_name, token=token):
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
                            _fs._revalidate_parent_dir(path.parent)
                        elif is_smb_enotdir:
                            _fs._revalidate_parent_dir(path.parent)
                        else:
                            _try_remove_empty_locktmp(path)
                        if (
                            sys.platform != "win32"
                            and exc.errno in _LOCKTMP_FALLBACK_ERRNOS
                            and _fs._exists(locktmp)
                            and not _fs._retry_eintr(os.access, locktmp, os.W_OK | os.X_OK)
                        ):
                            return release_in_place()
                        if (remaining := effective_deadline - time.monotonic()) <= 0:
                            raise
                        # Back off to 0.25 s while a refusal on SMB lasts.
                        pause = _fs._WIN_RETRY_POLL_S * min(max(smb_rename_eio_retries, 1), 25)
                        time.sleep(min(pause, remaining))
                        continue
                    if _is_locktmp_race_error(exc) or (
                        sys.platform == "win32" and isinstance(exc, FileExistsError)
                    ):
                        # Guard #1 & #4: without a receipt, re-inspect <lock>.
                        if vanish_retries == 0:
                            # The listing may be stale. Open the record once to make sure.
                            _smb_records.pop((str(path), token), None)
                        fresh = _inspect_lock_path(path, raise_on_error=True, target_token=token)
                        if _check_release_inspection(path, fresh, token=token):
                            vanish_retries += 1
                            _fs._revalidate_parent_dir(path.parent)
                            # On SMB, refused renames can extend the time limit. Missing-file
                            # errors in between must not end the release before that.
                            if (
                                vanish_retries >= _LOCKTMP_RACE_RETRIES
                                and time.monotonic() >= effective_deadline
                            ):
                                raise OSError(
                                    errno.ENOENT,
                                    f"lock administration directory {locktmp} vanished during "
                                    f"release; lock {path} is still held (retry the release)",
                                    str(locktmp),
                                ) from exc
                            if vanish_retries > _SMB_PHANTOM_AFTER_RETRIES:
                                _replace_phantom_locktmp(path)
                            _locktmp_retry_backoff(vanish_retries - 1)
                            continue
                        if not confirm_loss():
                            continue
                        log.debug(
                            "Retire race re-inspection returned False for %s token=%s: "
                            "exc=%r kind=%s token_seen=%s",
                            path,
                            token,
                            exc,
                            fresh.kind,
                            fresh.token,
                        )
                        return False
                    raise
                break

            leftover_error: ForeignEntriesLeftoverError | None = None
            try:
                _finalize_lock_dir_after_retire(
                    path, owner_name=owner_name, effective_deadline=effective_deadline
                )
            except ForeignEntriesLeftoverError as exc:
                leftover_error = exc

            _unlink_retire_receipt(locktmp, retire_name)
            _try_remove_empty_locktmp(path)
            if leftover_error is not None:
                raise leftover_error
            return True
        finally:
            _try_remove_empty_locktmp(path)


def _release_checked(path: Path, *, token: str, retry_deadline: float | None = None) -> bool:
    """`_retire_lock()` with the cross-user hint attached to POSIX `PermissionError`."""
    try:
        return _retire_lock(path, token=token, retry_deadline=retry_deadline)
    except PermissionError as exc:
        if sys.platform == "win32":
            raise
        raise _with_cross_user_hint(exc, f"cannot release lock {path}") from exc


def _reclaim_dead_lock(
    lock_path: Path,
    inspection: _protocol._LockInspection,
    *,
    own_uid: int | None,
    deadline: float | None = None,
) -> Literal["reclaimed", "failed", "denied"]:
    """
    Retire a verified dead holder's `owner-<token>.json` via unified retirement (Rule 4).

    Enforces the sticky-parent (`S_ISVTX`) guard (Guard #9): on POSIX, refuses to touch
    another UID's `owner-<token>.json` when `lock_path.parent` has the sticky bit set and
    `own_uid != 0`.
    """
    if (token := inspection.token) is None:
        return "failed"
    if (
        sys.platform != "win32"
        and own_uid != 0
        and _fs._parent_is_sticky(lock_path)
        and (
            _is_other_users_lock(inspection, own_uid)
            or (
                own_uid is not None
                and (overflow_uid := _fs._linux_overflow_uid()) is not None
                and own_uid == overflow_uid
            )
        )
    ):
        return "denied"
    try:
        retired = _retire_lock(lock_path, token=token, retry_deadline=deadline)
    except OSError as exc:
        log.debug("Could not retire dead lock %s (token=%s): %s", lock_path, token, exc)
        if (
            sys.platform != "win32"
            and _is_transient_denial(exc)
            and _is_other_users_lock(inspection, own_uid)
        ):
            return "denied"
        return "failed"
    if retired:
        return "reclaimed"
    cur = _inspect_lock_path(lock_path)
    return "reclaimed" if cur.kind in {"absent", "empty"} else "failed"


#
# ---- Acquisition Helpers & Public Entry Points ----


_RECONCILE_ATTEMPTS = 3
_RECONCILE_POLL_S = 0.01


def _reconcile_lost_rename(
    path: Path, token: str, stage_stat: os.stat_result
) -> _protocol._LockInspection | None:
    """
    Reconcile a commit `os.rename()` that raised `ENOENT` after `stage_dir` vanished
    (lost NFSv3 `RENAME` reply or pruned stage).

    Returns the committed inspection if `path` holds our `token` and `(dev, ino)`, `None`
    if `path` is absent, empty (e.g., already retired), or held by another token, or raises
    `OSError` if our staged inode is present with an unreadable/corrupt record.
    """
    insp = _protocol._LockInspection(kind="absent")
    for attempt in range(_RECONCILE_ATTEMPTS):
        _fs._revalidate_parent_dir(path.parent)
        insp = _inspect_lock_path(path, raise_on_error=True)
        same_inode = (
            stage_stat.st_ino != 0
            and insp.ino != 0
            and (insp.dev, insp.ino) == (stage_stat.st_dev, stage_stat.st_ino)
        )
        if insp.kind == "valid":
            return insp if insp.token == token else None
        if insp.kind not in {"unexpected", "io_error"} or not same_inode:
            return None
        if attempt + 1 < _RECONCILE_ATTEMPTS:
            time.sleep(_RECONCILE_POLL_S)
    raise OSError(
        f"could not confirm whether lock {path} was acquired: the lock path holds the staged "
        f"directory, but {insp.detail or 'its record is unreadable'}"
    )


@dataclass
class _AcquireState:
    path: Path
    timeout: float
    poll_interval: float
    reclaim_dead: bool
    fsync: bool
    retention_s: float
    deadline: float
    token: str = ""
    stage_dir: Path | None = None
    stage_stat: os.stat_result | None = None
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
    denied_while_absent: bool = False
    smb_denied_since: float | None = None
    retried_after_absent: bool = False
    retried_after_empty: bool = False
    rename_enoent_retries: int = 0
    restage_retries: int = 0
    reclaim_denied_logged: bool = False
    reclaim_denied_token: str | None = None
    on_linux_smb: bool | None = None
    smb_holder: str | None = None
    smb_holder_seen_mono: float = 0.0


def _stage_for_acquire(state: _AcquireState) -> tuple[str, Path, os.stat_result] | None:
    path = state.path
    stage_token = _protocol._new_lock_token()
    try:
        stage_dir, stage_stat = _prepare_stage_dir(
            path, stage_token, fsync=state.fsync, deadline=state.deadline
        )
    except _StageVanishedError as vanished:
        if not _fs._is_dir(path.parent):
            raise vanished.error from None
        state.stage_error = vanished.error
        return None
    except PermissionError as exc:
        if sys.platform == "win32":
            raise
        raise _with_cross_user_hint(exc, f"cannot stage lock {path}") from exc
    state.stage_error = None
    return stage_token, stage_dir, stage_stat


def _abandon_vanished_stage(state: _AcquireState) -> None:
    """
    Give up a stage that is gone. It may have become `<lock>`: a rename can run on the server
    and still report `ENOENT`, and one wrong "absent" about `<lock>` then hides that. So its
    token is kept, to adopt `<lock>` if it turns up there, or to release it on failure.
    """
    state.unsettled_tokens.append(state.token)
    state.rename_attempted = False
    state.stage_dir = None
    state.stage_stat = None


def _ensure_fresh_stage(state: _AcquireState) -> bool:
    if state.stage_dir is None or state.stage_stat is None:
        staged = _stage_for_acquire(state)
        if staged is None:
            return False
        state.token, state.stage_dir, state.stage_stat = staged
        state.last_refresh_mono = time.monotonic()
        return True
    if (time.monotonic() - state.last_refresh_mono) >= _STAGE_REFRESH_INTERVAL_S:
        if not _fs._touch_dir_nofollow(state.stage_dir):
            _abandon_vanished_stage(state)
            return False
        state.last_refresh_mono = time.monotonic()
    return True


def _build_timeout_error(
    state: _AcquireState, insp: _protocol._LockInspection | None
) -> LockTimeoutError:
    if insp is None:
        insp = _inspect_lock_path(state.path)
    verdict = _judge_holder_at_timeout(insp, state.path)
    return LockTimeoutError(
        _format_timeout_message(
            state.path,
            state.timeout,
            insp,
            time.time(),
            verdict=verdict,
            reclaim_dead=state.reclaim_dead,
            reclaim_denied=insp.token is not None and insp.token == state.reclaim_denied_token,
            last_denied=state.last_denied,
            stage_error=state.stage_error,
        ),
        lock_path=state.path,
        holder_token=insp.token if insp.kind == "valid" else None,
        holder_state=_HOLDER_STATES[verdict],
    )


def _finish_acquisition(state: _AcquireState) -> XfLock:
    """
    Complete post-commit handoff while keeping `state.rename_attempted = True` armed so any
    exception or interrupt before `acquire_xflock()` returns enters outer rollback.
    """
    state.stage_consumed = True
    lease = XfLock(lock_path=state.path, token=state.token)
    _fs._touch_dir_nofollow(state.path)
    _maybe_prune_expired_sidecars(state)
    _try_remove_empty_locktmp(state.path)
    return lease


def _stage_is_still_staged(state: _AcquireState) -> bool:
    """
    Whether `stage-<token>` is still in `.locktmp`, which proves that no rename has published it.

    Both calls set a timestamp, so that a network client asks the server instead of its cache:
    the change to `.locktmp` makes an NFS client look the stage up again, and an SMB client sends
    the change to the stage by path.
    """
    return (
        state.stage_dir is not None
        and _fs._touch_dir_nofollow(_protocol._locktmp_dir(state.path))
        and _fs._touch_dir_nofollow(state.stage_dir)
    )


def _rollback_failed_acquire(state: _AcquireState, exc: BaseException) -> None:
    """Release `<lock>` if it holds, or may hold, a token of this call."""
    # All attempts share one limit, so that a refused rename on SMB cannot delay the caller's
    # exception by several times 60 s.
    give_up_at = time.monotonic() + _SMB_LEAKED_HANDLE_WAIT_S
    # A publish rename can run and still report contention or a denial, and the inspection that
    # follows can fail. Only a stage that is still in place proves that it did not run.
    if state.stage_stat is not None and (
        state.rename_attempted or not _stage_is_still_staged(state)
    ):
        if _rollback_token(state.path, state.token, exc, give_up_at=give_up_at):
            return
    if (token := _find_unsettled_token(state)) is not None:
        _rollback_token(state.path, token, exc, give_up_at=give_up_at)


def _find_unsettled_token(state: _AcquireState) -> str | None:
    """
    The unsettled token that `<lock>` holds, or `None`. If `<lock>` stays unreadable, returns the
    latest one, so that the attempt to release it reports the problem.
    """
    if not state.unsettled_tokens:
        return None
    insp = _inspect_lock_path(state.path)
    for attempt in range(1 + _LOSS_RECHECKS):
        if attempt > 0:
            _fs._drop_stale_dir_cache(state.path.parent, state.path)
            insp = _inspect_lock_path(state.path)
        if insp.token in state.unsettled_tokens:
            return insp.token
        if insp.kind == "valid":
            return None
    return None if insp.kind in {"absent", "empty"} else state.unsettled_tokens[-1]


def _rollback_token(path: Path, token: str, exc: BaseException, *, give_up_at: float) -> bool:
    """Release `token` if `<lock>` holds it. Returns whether it did."""
    cleanup_error: OSError | None = None
    for attempt in range(_RECONCILE_ATTEMPTS):
        try:
            return _release_checked(path, token=token, retry_deadline=give_up_at)
        except OSError as release_exc:
            cleanup_error = release_exc
            if attempt + 1 < _RECONCILE_ATTEMPTS:
                time.sleep(_RECONCILE_POLL_S)
    note = (
        f"lock {path} may still hold this process's record (token={token}): "
        f"other processes wait until this process exits, or until "
        f"release_xflock({str(path)!r}, token={token!r}) releases it"
    )
    log.warning("Could not undo a failed acquisition: %s (%s)", note, cleanup_error)
    exc.add_note(note)
    return False


def _inspect_as_waiter(state: _AcquireState) -> _protocol._LockInspection:
    """
    Inspect `<lock>` during acquire. On Linux SMB mounts, do not read the record of a holder
    first seen less than 2 s ago, unless the timeout is shorter or has passed.
    """
    if state.on_linux_smb is None:
        state.on_linux_smb = _fs._is_linux_smb_filesystem(state.path)

    def defer_read(token: str) -> bool:
        if (
            token == state.token
            or token in state.unsettled_tokens
            or state.timeout < _SMB_READ_DELAY_S
        ):
            return False
        now = time.monotonic()
        if token != state.smb_holder:
            state.smb_holder, state.smb_holder_seen_mono = token, now
        return now < min(state.smb_holder_seen_mono + _SMB_READ_DELAY_S, state.deadline)

    return _inspect_lock_path(state.path, defer_read=defer_read if state.on_linux_smb else None)


def _is_own_committed_inspection(state: _AcquireState, insp: _protocol._LockInspection) -> bool:
    """Whether `<lock>` holds a record of this call. Adopts an unsettled earlier one."""
    if insp.kind != "valid" or insp.token is None:
        return False
    if insp.token == state.token:
        return True
    if insp.token not in state.unsettled_tokens:
        return False
    if state.stage_dir is not None:
        with contextlib.suppress(OSError):
            _remove_flat_dir(state.stage_dir, owner_file=_protocol._owner_filename(state.token))
    state.unsettled_tokens.remove(insp.token)
    state.token = insp.token
    return True


def _recheck_smb_not_a_dir(
    state: _AcquireState, insp: _protocol._LockInspection
) -> _protocol._LockInspection:
    """
    Inspect `<lock>` again while a Linux SMB mount says it is not a directory.

    Waits up to `_SMB_NOT_A_DIR_RECHECK_S`, but never past the caller's deadline. If the
    deadline comes first, the answer may still be wrong, so it is returned as `io_error`:
    `acquire` then times out instead of raising `NotADirectoryError`. Returns at once for other
    results, other filesystems, and symlinks.
    """
    if (
        insp.kind != "not_a_dir"
        or not _fs._is_linux_smb_filesystem(state.path)
        or _fs._is_symlink(state.path)
    ):
        return insp
    give_up = min(state.deadline, time.monotonic() + _SMB_NOT_A_DIR_RECHECK_S)
    while (
        insp.kind == "not_a_dir"
        and not _fs._is_symlink(state.path)
        and (remaining := give_up - time.monotonic()) > 0
    ):
        time.sleep(min(5 * _fs._WIN_RETRY_POLL_S, remaining))
        _fs._revalidate_parent_dir(state.path.parent)
        insp = _inspect_as_waiter(state)
    if insp.kind == "not_a_dir" and not _fs._is_symlink(state.path) and give_up == state.deadline:
        return _protocol._LockInspection(
            kind="io_error",
            detail=f"{insp.detail}, but an SMB mount can say so wrongly for up to "
            f"{_SMB_NOT_A_DIR_RECHECK_S:g} s, and the timeout ended before that",
        )
    return insp


def _try_commit_stage(
    state: _AcquireState,
) -> tuple[
    Literal["committed", "contended", "restage", "retry_now", "win_absent_sleep"],
    _protocol._LockInspection | None,
]:
    """Run one atomic `os.rename(stage_dir, lock_path)` and classify its outcome."""
    assert state.stage_dir is not None and state.stage_stat is not None
    try:
        state.rename_attempted = True
        _fs._retry_eintr(os.rename, state.stage_dir, state.path)
    except FileNotFoundError:
        _fs._drop_stale_dir_cache(state.path.parent, _protocol._locktmp_dir(state.path))
        if not _fs._is_dir(state.path.parent):
            raise  # The rename may have run, so the outer cleanup checks.
        committed = _reconcile_lost_rename(state.path, state.token, state.stage_stat)
        if committed is not None:
            return "committed", committed
        if not _fs._exists(state.stage_dir):
            _abandon_vanished_stage(state)
            return "restage", None
        if state.rename_enoent_retries < 3:
            # Shared/virtualized mounts (such as 9p) can surface a transient `ENOENT` on
            # `rename(stage, lock)` while both `<parent>` and `stage` remain intact.
            state.rename_enoent_retries += 1
            state.rename_attempted = False
            if state.rename_enoent_retries > 1:
                time.sleep(_fs._WIN_RETRY_POLL_S)
            return "retry_now", None
        state.rename_attempted = False
        raise
    except NotADirectoryError as exc:
        if _fs._is_linux_smb_filesystem(state.path):
            # Linux CIFS/SMB3 (`cifs_rename2`) can return `ENOTDIR` on a contended
            # directory-to-directory rename when the target dentry cache is stale or
            # a reused server inode briefly collides with an unlinked regular file.
            _fs._revalidate_parent_dir(state.path.parent)
            insp = _recheck_smb_not_a_dir(state, _inspect_as_waiter(state))
            if _is_own_committed_inspection(state, insp):
                state.rename_attempted = True
                return "committed", insp
            if insp.kind != "not_a_dir":
                state.rename_attempted = False
                state.last_denied = exc
                return "contended", insp
        if _fs._exists(state.stage_dir):
            state.rename_attempted = False
        raise
    except OSError as exc:
        if isinstance(exc, FileExistsError) or exc.errno in {errno.ENOTEMPTY, errno.EEXIST}:
            state.rename_attempted = False
            return "contended", None
        if isinstance(exc, PermissionError) and sys.platform == "win32":
            # Audit A: inspect immediately instead of trapping inside a deadline spin loop.
            win_insp = _inspect_as_waiter(state)
            if _is_own_committed_inspection(state, win_insp):
                return "committed", win_insp
            state.rename_attempted = False
            if win_insp.kind == "not_a_dir":
                raise NotADirectoryError(f"{win_insp.detail}: {state.path}") from exc
            state.last_denied = exc
            if win_insp.kind == "absent":
                return "win_absent_sleep", win_insp
            return "contended", win_insp
        is_smb_eio = _fs._is_linux_smb_transient_error(exc, state.path)
        if _is_transient_denial(exc) or is_smb_eio:
            if is_smb_eio:
                _fs._revalidate_parent_dir(state.path.parent)
            insp = _inspect_as_waiter(state)
            if _is_own_committed_inspection(state, insp):
                return "committed", insp
            state.rename_attempted = False
            if insp.kind == "absent":
                if not isinstance(exc, PermissionError):
                    state.last_denied = exc
                    return "contended", insp
                if _fs._is_linux_smb_filesystem(state.path):
                    # Samba also refuses this rename while a process on this mount has the
                    # previous `<lock>` open, so only a lasting refusal is a permission problem.
                    now = time.monotonic()
                    if state.smb_denied_since is None:
                        state.smb_denied_since = now
                    if now - state.smb_denied_since < _SMB_DENIED_GRACE_S:
                        state.last_denied = exc
                        return "contended", insp
                    raise _with_cross_user_hint(exc, f"cannot publish lock {state.path}") from exc
                if state.denied_while_absent:
                    raise _with_cross_user_hint(exc, f"cannot publish lock {state.path}") from exc
                state.denied_while_absent = True
                return "retry_now", insp
            if isinstance(exc, PermissionError) and _is_other_users_lock(
                insp, state.stage_stat.st_uid
            ):
                raise _with_cross_user_hint(
                    exc, f"cannot publish lock {state.path}: it belongs to uid {insp.uid}"
                ) from exc
            state.last_denied = exc
            return "contended", insp
        # Leave `state.rename_attempted = True` so outer cleanup reconciles ambiguous errors (EIO).
        raise
    return "committed", None


def _handle_contention(
    state: _AcquireState, insp: _protocol._LockInspection | None
) -> tuple[Literal["committed", "retry_now", "sleep"], _protocol._LockInspection]:
    """Handle one contention cycle after `os.rename()` did not commit."""
    assert state.stage_stat is not None
    state.denied_while_absent = False
    state.rename_enoent_retries = 0
    state.restage_retries = 0
    if insp is None:
        insp = _inspect_as_waiter(state)
    insp = _recheck_smb_not_a_dir(state, insp)

    if _is_own_committed_inspection(state, insp):
        # Lost-reply `EEXIST`/`ENOTEMPTY`: our staged rename already committed at `state.path`.
        state.rename_attempted = True
        return "committed", insp

    if insp.kind == "not_a_dir":
        raise NotADirectoryError(f"{insp.detail}: {state.path}")

    if insp.kind == "absent":
        state.retried_after_empty = False
        if time.monotonic() >= state.deadline:
            raise _build_timeout_error(state, insp) from None
        if not state.retried_after_absent:
            state.retried_after_absent = True
            return "retry_now", insp
        # `rename` found a lock twice in a row that inspection cannot see.
        _fs._drop_stale_dir_cache(state.path.parent, state.path)
        return "sleep", insp

    state.retried_after_absent = False
    state.smb_denied_since = None

    if insp.kind == "empty":
        # Guard #5 (platform-agnostic): remove unlocked empty `<lock>`. Retry immediately
        # only when removal succeeded (at most once consecutively before sleeping, matching
        # the `"absent"` branch); sleep if `rmdir` failed (e.g. `EBUSY` mount point or
        # Windows open handle) instead of spinning at 100% CPU.
        removed = _try_rmdir_empty_lock(state.path)
        if not removed:
            state.retried_after_empty = False
            # `rename` and `rmdir` both found a lock whose record inspection cannot see.
            _fs._drop_stale_dir_cache(state.path.parent, state.path)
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

    if (
        sys.platform != "win32"
        and insp.kind == "valid"
        and _is_other_users_lock(insp, state.stage_stat.st_uid)
        and _locktmp_shuts_out_holder(state.path, insp)
    ):
        raise PermissionError(
            errno.EACCES,
            f"cannot wait for lock {state.path}: it belongs to uid {insp.uid}, who could not "
            f"release it while this process waits ({_protocol._CROSS_USER_HINT})",
            str(_protocol._locktmp_dir(state.path)),
        )

    if insp.kind == "unread":
        # `acquire_xflock()` does not time out on this result: past the deadline, the next
        # inspection reads the record.
        return "sleep", insp

    if insp.kind == "io_error":
        log.debug("Could not inspect lock path %s: %s", state.path, insp.detail)
        _fs._drop_stale_dir_cache(state.path.parent, state.path)
        return "sleep", insp

    if insp.kind == "unexpected":
        log.debug("Refusing to reclaim lock path %s: %s", state.path, insp.detail)
        return "sleep", insp

    if (
        state.reclaim_dead
        and insp.owner is not None
        and _liveness._probe_owner_liveness(insp.owner, lock_path=state.path, token=insp.token)
        is False
    ):
        outcome = _reclaim_dead_lock(
            state.path,
            insp,
            own_uid=state.stage_stat.st_uid,
            deadline=state.deadline,
        )
        if outcome == "denied":
            state.reclaim_denied_token = insp.token
            if not state.reclaim_denied_logged:
                state.reclaim_denied_logged = True
                log.warning(
                    "Cannot reclaim lock %s from dead owner pid=%s: permission denied (%s)",
                    state.path,
                    insp.owner.get("pid"),
                    _protocol._CROSS_USER_HINT,
                )
        elif outcome == "reclaimed":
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

    Stages `.<name>.locktmp/stage-<token>/owner-<token>.json`, flushes it to storage by
    default (`fsync=True`), publishes it to `lock_path` in one atomic `os.rename()`,
    refreshes `lock_path`'s mtime on commit, periodically prunes expired sidecars (skipped
    when `timeout=0`), and removes `.<name>.locktmp/` whenever empty. The lock is not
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
            `reclaim_dead=False`. Object-store (`gcsfuse`, `s3fs`, `rclone mount`) and
            SFTP (`sshfs`) FUSE mounts are unsupported. Pass `False` for operator-only
            mode.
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
        NotADirectoryError: If `lock_path` or `.<name>.locktmp` is a symlink, NTFS
            junction/reparse point, or regular file.
        LockTimeoutError: If the lock remains contended, unreadable, or unexpected past
            `timeout`.
        PermissionError: On POSIX permission failure or cross-user `.locktmp/` shutout.
        OSError: On other unrecoverable filesystem errors.
    """
    path = _protocol._validate_lock_path(lock_path)
    _protocol._validate_timing(timeout, poll_interval)
    if not _fs._is_dir(path.parent):
        if not make_parents:
            raise FileNotFoundError(
                errno.ENOENT,
                "lock parent directory does not exist (pass make_parents=True to create it)",
                str(path.parent),
            )
        _fs._retry_eintr(path.parent.mkdir, parents=True, exist_ok=True)

    state = _AcquireState(
        path=path,
        timeout=timeout,
        poll_interval=poll_interval,
        reclaim_dead=reclaim_dead,
        fsync=fsync,
        retention_s=max(_protocol._SIDECAR_RETENTION_S, timeout + _protocol._SIDECAR_RETENTION_S),
        deadline=time.monotonic() + timeout,
    )

    try:
        while True:
            if not _ensure_fresh_stage(state):
                if (remaining := state.deadline - time.monotonic()) <= 0:
                    raise _build_timeout_error(state, None) from None
                if state.restage_retries > 0:
                    time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                state.restage_retries += 1
                continue

            outcome, insp = _try_commit_stage(state)
            if outcome == "committed":
                return _finish_acquisition(state)
            if outcome == "restage":
                if (remaining := state.deadline - time.monotonic()) <= 0:
                    raise _build_timeout_error(state, None) from None
                if state.restage_retries > 0:
                    time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                state.restage_retries += 1
                continue
            if outcome == "retry_now":
                continue
            if outcome == "win_absent_sleep":
                if (remaining := state.deadline - time.monotonic()) <= 0:
                    raise _build_timeout_error(state, insp) from None
                time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                continue

            action, insp = _handle_contention(state, insp)
            if action == "committed":
                return _finish_acquisition(state)
            if action == "retry_now":
                continue
            if time.monotonic() >= state.deadline and insp.kind != "unread":
                raise _build_timeout_error(state, insp) from None
            remaining = state.deadline - time.monotonic()
            if remaining > 0 and state.poll_interval > 0:
                time.sleep(min(state.poll_interval * _poll_jitter(), remaining))
    except BaseException as exc:
        _rollback_failed_acquire(state, exc)
        raise
    finally:
        if not state.stage_consumed and state.stage_dir is not None:
            with contextlib.suppress(OSError):
                _remove_flat_dir(state.stage_dir, owner_file=_protocol._owner_filename(state.token))
            _try_remove_empty_locktmp(state.path)


def release_xflock(lock_path: str | os.PathLike[str], *, token: str) -> bool:
    """
    Release the acquisition of `lock_path` identified by `token`.

    Use this for deliberate cross-process operator recovery after confirming out of band
    that the holder process named in `<lock_path>/owner-<token>.json` (or
    `LockTimeoutError.holder_token`) is no longer running. Always pass the token of the
    holder you verified—never a freshly re-read token.

    Moves `owner-<token>.json` out to `.<name>.locktmp/retire-<attempt_id>.json` (falling
    back to direct token-safe `unlink` if `.locktmp` cannot be created due to `ENOSPC`,
    `EDQUOT`, `EACCES`, or `EPERM`), removes `<lock_path>` if empty, unlinks the receipt,
    and removes `.<name>.locktmp/` if empty. Stale, duplicate, or wrong-token calls return
    `False` without touching any successor. If unexpected foreign entries remain inside
    `<lock_path>`, `owner-<token>.json` is still retired cleanly before raising
    `ForeignEntriesLeftoverError` listing the leftovers. Full specification:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md

    Args:
        lock_path: Directory lock path to release.
        token: The acquisition token to release (required).

    Returns:
        `True` if this call retired `token`; `False` if `lock_path` no longer held it.

    Raises:
        ValueError: If `lock_path` has an invalid name or `token` fails the token grammar.
        NotADirectoryError: If `lock_path` or `.<name>.locktmp` is a symlink, reparse
            point, or non-directory.
        PermissionError: On POSIX permission failure after bounded retry.
        ForeignEntriesLeftoverError: If `token` was retired, but foreign entries kept
            `<lock_path>` from being removed.
        OSError: On other filesystem failures or unexpected content.
    """
    path = _protocol._validate_lock_path(lock_path)
    if not _protocol._is_valid_token(token):
        raise ValueError(f"invalid lock token: {token!r}")
    return _release_checked(path, token=token)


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
    tools, and coding-agent apps across local and shared/virtualized mounts; for hot local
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
            share a mount without unique machine IDs (or hostnames). Object-store
            (`gcsfuse`, `s3fs`, `rclone mount`) and SFTP (`sshfs`) FUSE mounts are
            unsupported.
        make_parents: Whether to create missing parent directories (default `False`).
        fsync: Whether to flush staged files/directories before committing (default
            `True` for ext4 power-cut safety; pass `False` to opt out in try-lock loops).

    Raises:
        ValueError: On invalid `lock_path`, `timeout`, or `poll_interval`.
        FileNotFoundError: If `<parent>` is missing and `make_parents=False`.
        NotADirectoryError: If `lock_path` or `.<name>.locktmp` is a symlink, NTFS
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
            left = f"{exc.strerror}; nobody can acquire the lock until those entries are removed"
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
