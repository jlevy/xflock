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
Every lock is a self-contained `f02` container directory (`<lock>/`) carrying an immutable
0-byte marker (`<lock>/.xflock-f02`). Acquirers stage
`<lock>/stage-<token>/owner-<token>.json`, flush it by default (`fsync=True`), and publish
it to `<lock>/held/` in one same-directory atomic `os.rename()`. Releases and dead-owner
reclaims retire only `<lock>/held/owner-<token>.json` into `<lock>/retire-<attempt_id>.json`
(or unlink it in place if the disk is too full for that rename), remove `<lock>/held/` when
empty, and unlink the receipt—eliminating ABA races by construction with zero tombstones
or hazard guards. When no process uses the lock, `clean_xflock()` (or `xflock clean`)
safely removes the empty verified container.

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
- The library exclusively owns `lock_path` and everything inside it (`<lock>/.xflock-f02`,
  `<lock>/held/owner-<token>.json`, `<lock>/stage-<token>/`, `<lock>/retire-<id>.json`,
  `<lock>/clean-<id>/`, and transient `<lock>/.init-<token>`); never create, edit, or delete
  entries there by hand. Operators release a stuck lock with `release_xflock(lock_path,
  token=...)`. When no process uses the lock, `clean_xflock(lock_path)` safely removes the
  empty container.
- Not for FUSE mounts of any kind (`gcsfuse`, `s3fs`, `rclone mount`, `sshfs`,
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
from types import TracebackType
from typing import Literal, Self, TypeVar

import xflock._fs as _fs
import xflock._liveness as _liveness
import xflock._protocol as _protocol
from xflock._protocol import (
    DEFAULT_LOCK_POLL_INTERVAL_S,
    DEFAULT_LOCK_TIMEOUT_S,
    LOCK_OWNER_FILE_PREFIX,
    ForeignEntriesLeftoverError,
    ForeignEntriesPolicy,
    InvalidLockContainerError,
    LockCancelledError,
    LockContainerInvalidReason,
    LockHolderState,
    LockInfo,
    LockInvalidReason,
    LockLostError,
    LockNameError,
    LockOwner,
    LockOwnerLiveness,
    LockStatus,
    LockTimeoutError,
    LockWrongProcessError,
    XfLockError,
    format_release_command,
    is_valid_lock_name,
)

__all__ = (
    "DEFAULT_LOCK_TIMEOUT_S",
    "DEFAULT_LOCK_POLL_INTERVAL_S",
    "LOCK_OWNER_FILE_PREFIX",
    "ForeignEntriesLeftoverError",
    "ForeignEntriesPolicy",
    "InvalidLockContainerError",
    "LockCancelledError",
    "LockContainerInvalidReason",
    "LockHolderState",
    "LockInfo",
    "LockInvalidReason",
    "LockLostError",
    "LockNameError",
    "LockOwner",
    "LockOwnerLiveness",
    "LockStatus",
    "LockTimeoutError",
    "LockWrongProcessError",
    "XfLock",
    "XfLockError",
    "acquire_xflock",
    "clean_xflock",
    "format_release_command",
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
_PRIVATE_LOCK_DIR_MODE = 0o700
_OWNER_FILE_MODE = 0o664
_PRIVATE_OWNER_FILE_MODE = 0o600


def _modes_for_private(private: bool) -> tuple[int, int]:
    """Return `(dir_mode, file_mode)` for POSIX creation (`0o700`/`0o600` when `private=True`)."""
    if private:
        return _PRIVATE_LOCK_DIR_MODE, _PRIVATE_OWNER_FILE_MODE
    return _LOCK_DIR_MODE, _OWNER_FILE_MODE


# How often a waiter refreshes its stage, and how often one process prunes the entries of a lock.
_SIDECAR_INTERVAL_S = _protocol._SIDECAR_RETENTION_S / 4.0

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
_EREMOTEIO: int | None = getattr(errno, "EREMOTEIO", None)
_MAX_EREMOTEIO_RETRIES = 3
# What a publish rename answers while somebody holds the lock.
_CONTENTION_ERRNOS: frozenset[int] = frozenset({errno.ENOTEMPTY, errno.EEXIST})
_ACCESS_SUPPORTS_EFFECTIVE_IDS: bool = os.access in os.supports_effective_ids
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
# ---- Handle ----


def _validate_on_foreign_entries(on_foreign_entries: object) -> None:
    if on_foreign_entries not in ("raise", "warn"):
        raise ValueError(
            f"invalid on_foreign_entries policy: {on_foreign_entries!r} "
            f"(expected 'raise' or 'warn')"
        )


def _validate_on_contention(on_contention: object) -> None:
    if on_contention is not None and not callable(on_contention):
        raise TypeError(
            f"on_contention must be callable or None, got {type(on_contention).__name__}"
        )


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
    _retire_attempt_id: str | None = field(default=None, init=False, repr=False, compare=False)

    def is_acquiring_process(self) -> bool:
        """
        Return `True` iff the current process is the exact process that acquired this handle.

        Detects `os.fork()` children safely even across numeric PID-1 collisions in nested
        Linux PID namespaces.
        """
        return (
            os.getpid() == self._owner_pid and self._fork_generation is _liveness._fork_generation
        )

    @property
    def released(self) -> bool:
        """`True` once this handle has released its acquisition."""
        return self._released

    def release_command(self) -> str:
        """Return a shell-quoted `xflock release --token <TOKEN> -- <PATH>` recovery command."""
        return format_release_command(self.lock_path, token=self.token)

    def assert_owned(self) -> None:
        """
        Verify with the server that this process still owns the lock right now (point-in-time
        pre-publish ownership check, not a storage-enforced fencing token).

        Checks process/fork identity, handle release state, and verifies on disk that
        `<lock>/held/owner-<token>.json` is still a regular non-symlink file linked in
        `<lock>/held/`, sending a server timestamp revalidation (`futimens`/`SETATTR` on
        POSIX NFSv3/v4, `utimensat` without opening a handle on Linux SMB per `XF-INS-05`,
        or Win32 `SetFileTime` on Windows) so stale client directory caches cannot hide an
        external release or reclaim. Never blocks on planted FIFOs. Ownership can still
        change after this call returns (for example, via operator release or a process pause).

        Raises:
            LockLostError: If called from a forked child, after `release()`, or if the
                container, `<lock>/held/`, or owner record is missing, replaced, retired,
                or non-regular.
            OSError: On operational filesystem failures (`EIO`, `EMFILE`, unsupported
                server timestamp revalidation on non-local mounts, etc.) where ownership
                could not be confirmed.
        """
        if not self.is_acquiring_process():
            raise LockLostError(
                f"lock {self.lock_path} is not owned by pid {os.getpid()} "
                f"(acquired by pid {self._owner_pid}; token={self.token})",
                lock_path=self.lock_path,
                token=self.token,
            )
        if self._released:
            raise LockLostError(
                f"lock {self.lock_path} was already released by this handle (token={self.token})",
                lock_path=self.lock_path,
                token=self.token,
            )
        reason = _fs._assert_owner_file_live(self.lock_path, _protocol._owner_filename(self.token))
        if reason is not None:
            raise LockLostError(
                f"lock {self.lock_path} is no longer owned by this acquisition "
                f"(token={self.token}): {reason}",
                lock_path=self.lock_path,
                token=self.token,
            )

    def __enter__(self) -> Self:
        """
        Enter a `with lease:` block for split acquire/release flows.

        Matches `xflock()`'s context-exit release contract (`LockLostError` on normal exit
        if externally lost, `ForeignEntriesLeftoverError`, `add_note()` on body exceptions,
        and fork-safe unwind).

        Raises:
            LockWrongProcessError: If entered from a process other than the acquiring
                process (for example, a forked child).
            LockLostError: If this handle has already released its acquisition.
        """
        if not self.is_acquiring_process():
            current_pid = os.getpid()
            raise LockWrongProcessError(
                f"refusing to enter lock context for {self.lock_path} from pid {current_pid}: "
                f"it was acquired by pid {self._owner_pid}, and a forked child never owns its "
                f"parent's lock",
                lock_path=self.lock_path,
                token=self.token,
                owner_pid=self._owner_pid,
                current_pid=current_pid,
            )
        if self._released:
            raise LockLostError(
                f"lock {self.lock_path} was already released by this handle (token={self.token})",
                lock_path=self.lock_path,
                token=self.token,
            )
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        _exit_lock_context(self, exc_val, on_foreign_entries="raise")

    def release(self, *, on_foreign_entries: ForeignEntriesPolicy = "raise") -> bool:
        """
        Release this acquisition if `lock_path` still holds it.

        Inside `with xflock(...)`, an early or signal-handler `release()` ends the
        critical section cleanly and prevents a duplicate release or spurious
        `LockLostError` on `with`-block exit.

        Args:
            on_foreign_entries: How to handle `ForeignEntriesLeftoverError` (partial success
                where the owner token was retired cleanly, but foreign files inside
                `<lock>/held` prevented `rmdir`). `"raise"` (default) raises
                `ForeignEntriesLeftoverError`; `"warn"` logs a warning via `xflock`'s logger,
                marks the handle released, and returns `True`.

        Returns:
            `True` if this call released the lock; `False` if the lock was no longer
            held by this acquisition. Repeated wrong answers from a network filesystem can
            also cause `False`: the lock may then still be held, and calling `release()`
            again is safe.

        Raises:
            ValueError: If `on_foreign_entries` is not `"raise"` or `"warn"`.
            LockWrongProcessError: If called from a process other than the acquiring process
                (for example, a forked child).
            ForeignEntriesLeftoverError: If `on_foreign_entries="raise"` and the lock was
                released, but foreign entries kept `<lock>/held` from being removed.
            OSError: On other filesystem errors; the lock may still be held and retrying
                `release()` is safe.
        """
        _validate_on_foreign_entries(on_foreign_entries)
        if not self.is_acquiring_process():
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
            attempt_id = self._retire_attempt_id
            if attempt_id is None:
                attempt_id = _protocol._new_lock_token()
                object.__setattr__(self, "_retire_attempt_id", attempt_id)
            try:
                released = _release_checked(self.lock_path, token=self.token, attempt_id=attempt_id)
            except ForeignEntriesLeftoverError as exc:
                # Ownership was retired cleanly; only directory removal was blocked by foreign files.
                object.__setattr__(self, "_released", True)
                if on_foreign_entries == "warn":
                    log.warning(
                        "%s; nobody can acquire the lock until those entries are removed", exc
                    )
                    return True
                raise
            if released:
                object.__setattr__(self, "_released", True)
            return released

    def _release_for_context_exit(
        self, *, on_foreign_entries: ForeignEntriesPolicy = "raise"
    ) -> bool:
        """
        Release at the exit of a context manager.

        Returns `True` if this handle (including an earlier or reentrant signal-handler
        `release()` call) released the lock, and `False` only if the lock was lost
        externally.
        """
        if not self.is_acquiring_process():
            return True
        # `release()` returns `False` too if this handle has already released the lock, even if a
        # signal handler did so during the call.
        return self.release(on_foreign_entries=on_foreign_entries) or self._released


def _poll_jitter() -> float:
    """Return a uniform jitter multiplier in `[0.5, 1.5]` without mutating global `random` state."""
    return 0.5 + secrets.randbelow(1001) / 1000.0


#
# ---- `<lock>/` Container Directory & Initialization Helpers (`XF-LAY-05`, `XF-LAY-06`, `XF-PUB-08`) ----


class _StickyOwnershipError(PermissionError):
    """Raised by `_check_sticky_parent_ownership` (never wrapped with `_CROSS_USER_HINT`)."""


def _is_missing_error(exc: OSError) -> bool:
    return isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE


def _refuse_fuse_mount(directory: Path) -> None:
    if _fs._is_linux_fuse_mount(directory):
        raise OSError(
            errno.ENOTSUP,
            "this directory is on a FUSE mount, and xflock does not support FUSE file systems",
            str(directory),
        )


def _check_sticky_parent_ownership(lock_path: Path, lock_st: os.stat_result) -> None:
    """
    In a POSIX sticky world-writable `<parent>` (resolved via `stat(<parent>)` so symlinks such
    as macOS `/tmp` -> `/private/tmp` are followed), refuse `<lock>/` unless owned by `geteuid()`
    or `stat(<parent>).st_uid` (`XF-PUB-08`).
    """
    if sys.platform == "win32" or not hasattr(os, "geteuid"):
        return
    try:
        parent_st = _fs._retry_eintr(os.stat, lock_path.parent)
    except FileNotFoundError:
        return
    sticky_world = stat.S_ISVTX | stat.S_IWOTH
    if (parent_st.st_mode & sticky_world) != sticky_world:
        return
    euid = os.geteuid()
    if lock_st.st_uid not in (euid, parent_st.st_uid):
        raise _StickyOwnershipError(
            errno.EACCES,
            f"refusing lock container {lock_path} owned by uid {lock_st.st_uid} inside sticky "
            f"world-writable directory {lock_path.parent} (expected uid {euid} or "
            f"{parent_st.st_uid})",
            str(lock_path),
        )


def _create_empty_exclusive_file(path: Path, *, file_mode: int = _OWNER_FILE_MODE) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _fs._O_NOFOLLOW | _fs._O_CLOEXEC | _fs._O_BINARY
    fd = _fs._retry_eintr(os.open, path, flags, file_mode)
    _fs._close(fd)


def _check_marker_regular(
    lock_path: Path, *, deadline: float = math.inf, read_only: bool = False
) -> bool:
    """
    Return `True` if `<lock>/.xflock-f02` is a 0-byte regular non-symlink file, `False` if
    absent, or raise `InvalidLockContainerError(reason="not_a_lock")` if it exists as a
    non-regular or non-empty entry.
    """
    marker = _protocol._marker_file(lock_path)
    try:
        mst = _retry_delete_pending(
            functools.partial(
                _fs._lstat_regular_or_recheck_smb, marker, deadline=deadline, read_only=read_only
            )
        )
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in _fs._NOFOLLOW_ERRNOS:
            raise InvalidLockContainerError(
                f"invalid lock container {lock_path}: {_protocol._MARKER_FILE_NAME} is a symlink",
                lock_path=lock_path,
                reason="not_a_lock",
                entries=(_protocol._MARKER_FILE_NAME,),
            ) from exc
        raise
    if _fs._is_symlink_or_reparse_point(mst) or not stat.S_ISREG(mst.st_mode):
        raise InvalidLockContainerError(
            f"invalid lock container {lock_path}: {_protocol._MARKER_FILE_NAME} is not a regular "
            f"file",
            lock_path=lock_path,
            reason="not_a_lock",
            entries=(_protocol._MARKER_FILE_NAME,),
        )
    if mst.st_size != 0:
        raise InvalidLockContainerError(
            f"invalid lock container {lock_path}: {_protocol._MARKER_FILE_NAME} is not empty "
            f"(expected 0-byte marker)",
            lock_path=lock_path,
            reason="not_a_lock",
            entries=(_protocol._MARKER_FILE_NAME,),
        )
    return True


def _check_linux_smb_legacy_f01_sidecar(lock_path: Path) -> None:
    """
    On Linux SMB (where `<lock>/` cannot be listed under `XF-INS-05`), detect legacy `f01`
    siblings (`<parent>/.<name>.locktmp`, plus `<parent>/<name>.locktmp` for dotfile names)
    via `lstat` only before fast-initializing `.xflock-f02`.

    Skips any `.locktmp` directory that is itself an initialized `f02` container (carrying a
    valid 0-byte `.xflock-f02` marker) so legitimate `f02` lock names ending in `.locktmp`
    coexist without false positives.
    """
    name = lock_path.name
    candidates = [f".{name}.locktmp"]
    if name.startswith("."):
        candidates.append(f"{name}.locktmp")
    parent = lock_path.parent
    for cand_name in candidates:
        cand = parent / cand_name
        try:
            cst = _fs._retry_eintr(os.lstat, cand)
        except (FileNotFoundError, NotADirectoryError):
            continue
        if _fs._is_symlink_or_reparse_point(cst) or not stat.S_ISDIR(cst.st_mode):
            continue
        try:
            cmst = _fs._retry_eintr(os.lstat, _protocol._marker_file(cand))
        except FileNotFoundError:
            pass
        else:
            if (
                not _fs._is_symlink_or_reparse_point(cmst)
                and stat.S_ISREG(cmst.st_mode)
                and cmst.st_size == 0
            ):
                continue
        raise InvalidLockContainerError(
            f"refusing to initialize lock {lock_path} on Linux SMB because legacy xflock f01 "
            f"sidecar directory {cand_name!r} exists in {parent}: xflock f02 cannot share a "
            f"lock with v0.1/v0.2 callers; stop every f01 caller on this lock, release any "
            f"legacy lock with v0.2 (or remove the stopped legacy lock and {cand_name!r}), "
            f"upgrade to xflock f02, and retry",
            lock_path=lock_path,
            reason="legacy_f01_lock",
            entries=(cand_name,),
        )


def _verify_existing_container(lock_path: Path, *, deadline: float) -> os.stat_result:
    """
    Verify existing `<lock>` is a real non-symlink dir, passes `XF-NAM-05` FUSE check on `<lock>`
    itself, and passes POSIX `XF-PUB-08` sticky-parent ownership check.
    """
    try:
        st = _retry_delete_pending(
            functools.partial(_fs._lstat_dir_or_recheck_smb, lock_path, deadline=deadline)
        )
    except NotADirectoryError:
        raise NotADirectoryError(
            errno.ENOTDIR, "lock path is not a directory", str(lock_path)
        ) from None
    except OSError as exc:
        if exc.errno in _fs._NOFOLLOW_ERRNOS:
            raise NotADirectoryError(
                errno.ENOTDIR, "lock path is a symlink", str(lock_path)
            ) from exc
        raise
    if _fs._is_symlink_or_reparse_point(st):
        raise NotADirectoryError(
            errno.ENOTDIR, "lock path is a symlink or reparse point", str(lock_path)
        )
    _refuse_fuse_mount(lock_path)
    _check_sticky_parent_ownership(lock_path, st)
    return st


def _verified_regular_owner_token(
    directory: Path,
    owner_matches: list[tuple[str, str]],
    *,
    allow_retry: bool,
) -> str | None | Literal["retry"]:
    """Return the token of a sole regular non-symlink `owner-<token>.json`, or `None`."""
    if len(owner_matches) != 1:
        return None
    owner_name, owner_tok = owner_matches[0]
    try:
        ost = _fs._retry_eintr(os.lstat, directory / owner_name)
    except OSError as exc:
        if _is_missing_error(exc):
            return "retry" if allow_retry else None
        raise
    if not _fs._is_symlink_or_reparse_point(ost) and stat.S_ISREG(ost.st_mode):
        return owner_tok
    return None


def _inspect_init_entries(
    lock_path: Path, entries: list[str], *, deadline: float
) -> Literal["marker_ready", "retry", "clean"]:
    """
    Classify `<lock>/` entries during non-Linux-SMB first-time initialization (`XF-LAY-05`,
    `XF-LAY-06`). Checks `.xflock-f02` first so racing peers completing init enter the fast path.
    """
    if _protocol._MARKER_FILE_NAME in entries:
        return "marker_ready" if _check_marker_regular(lock_path, deadline=deadline) else "retry"

    owner_matches: list[tuple[str, str]] = []
    foreign: list[str] = []
    for name in entries:
        if (m_owner := _protocol._OWNER_FILE_RE.fullmatch(name)) is not None:
            owner_matches.append((name, m_owner.group(1)))
            continue
        if _protocol._INIT_ENTRY_RE.fullmatch(name) is None:
            foreign.append(name)
            continue
        try:
            init_st = _fs._retry_eintr(os.lstat, lock_path / name)
        except OSError as exc:
            if _is_missing_error(exc):
                return "retry"
            raise
        if (
            _fs._is_symlink_or_reparse_point(init_st)
            or not stat.S_ISREG(init_st.st_mode)
            or init_st.st_size != 0
        ):
            foreign.append(name)

    if owner_matches:
        owner_names = sorted(_protocol._sanitize_display_name(n) for n, _ in owner_matches)
        rec_token = _verified_regular_owner_token(lock_path, owner_matches, allow_retry=True)
        if rec_token == "retry":
            return "retry"
        all_shown = sorted(_protocol._sanitize_display_name(n) for n in entries)[
            : _protocol._MAX_INSPECT_FOREIGN_ENTRIES
        ]
        raise InvalidLockContainerError(
            f"lock {lock_path} uses legacy xflock f01 format ({owner_names[0]}): xflock f02 "
            f"cannot share a lock with v0.1/v0.2 callers; stop every f01 caller on this lock, "
            f"release the legacy lock with v0.2 (or remove the stopped legacy lock and its "
            f"sibling .locktmp directory), upgrade to xflock f02, and retry",
            lock_path=lock_path,
            reason="legacy_f01_lock",
            record_token=rec_token,
            entries=all_shown,
        )
    if foreign:
        shown = sorted(_protocol._sanitize_display_name(n) for n in foreign)[
            : _protocol._MAX_INSPECT_FOREIGN_ENTRIES
        ]
        listed = ", ".join(repr(n) for n in shown[:10])
        if len(shown) > 10:
            listed += f" (+{len(shown) - 10} more)"
        raise InvalidLockContainerError(
            f"refusing to initialize non-empty directory {lock_path} as an xflock f02 lock "
            f"container: unexpected entries remain ({listed})",
            lock_path=lock_path,
            reason="not_a_lock",
            entries=shown,
        )
    return "clean"


def _ensure_container_dir(
    lock_path: Path,
    *,
    make_parents: bool = False,
    private: bool = False,
    deadline: float = math.inf,
) -> Path:
    """
    Verify or initialize `<lock>/` and `<lock>/.xflock-f02` (`XF-LAY-05`, `XF-LAY-06`,
    `XF-NAM-05`, `XF-PUB-08`).

    Hot path runs `lstat(<lock>)`, Linux `XF-NAM-05` on `<lock>`, POSIX `XF-PUB-08` sticky-parent
    check, and `lstat(<lock>/.xflock-f02)` with zero `listdir`, `open`, or `read` calls.
    """
    dir_mode, file_mode = _modes_for_private(private)
    marker = _protocol._marker_file(lock_path)
    last_stale: OSError | None = None
    verified = False
    created_container = False
    for _pre_attempt in range(_INSPECT_TRANSITION_RETRIES):
        try:
            _verify_existing_container(lock_path, deadline=deadline)
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                created_container = False
                last_stale = exc
                _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                continue
            is_not_found = isinstance(exc, FileNotFoundError)
            may_be_parent_err = (
                is_not_found
                or isinstance(exc, NotADirectoryError)
                or (
                    not isinstance(exc, _StickyOwnershipError)
                    and exc.errno != errno.ENOTSUP
                    and not _fs._is_linux_smb_transient_error(exc, lock_path)
                )
            )
            if not may_be_parent_err:
                raise
            if not _fs._is_dir(lock_path.parent):
                if not make_parents:
                    raise FileNotFoundError(
                        errno.ENOENT,
                        "lock parent directory does not exist (pass make_parents=True to create it)",
                        str(lock_path.parent),
                    ) from None
                _refuse_fuse_mount(
                    next((p for p in lock_path.parents if _fs._is_dir(p)), lock_path.parent)
                )
                if private and sys.platform != "win32":
                    _fs._mkdir_parents(lock_path.parent, dir_mode)
                else:
                    _fs._retry_eintr(lock_path.parent.mkdir, parents=True, exist_ok=True)
            elif not is_not_found:
                raise
            _refuse_fuse_mount(lock_path.parent)
            try:
                _fs._retry_win_permission(
                    functools.partial(os.mkdir, lock_path, dir_mode),
                    deadline=min(deadline, time.monotonic() + _fs._WIN_RETRY_S),
                )
                created_container = True
            except FileExistsError:
                created_container = False
                _fs._revalidate_parent_dir(lock_path.parent)
            try:
                _verify_existing_container(lock_path, deadline=deadline)
            except OSError as post_exc:
                if _is_missing_error(post_exc):
                    created_container = False
                    last_stale = post_exc
                    _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                    continue
                raise

        try:
            if _check_marker_regular(lock_path, deadline=deadline):
                return lock_path
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                created_container = False
                last_stale = exc
                _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                continue
            raise
        verified = True
        break

    if not verified:
        raise _StageVanishedError(
            last_stale or FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(lock_path))
        )

    # Linux SMB fast-init (Option 3B / XF-INS-05) and unknown-mount fail-closed gate:
    # never list `<lock>/` when `_may_look_into` is False.
    if not _fs._may_look_into(lock_path):
        if _fs._is_linux_smb_filesystem(lock_path):
            try:
                _check_linux_smb_legacy_f01_sidecar(lock_path)
            except BaseException:
                if created_container:
                    with contextlib.suppress(OSError):
                        _fs._retry_eintr(os.rmdir, lock_path)
                raise
        elif not created_container:
            raise OSError(
                errno.EIO,
                f"cannot verify filesystem type of existing lock container {lock_path} "
                f"(statfs unavailable); refusing to list or initialize it without risking a "
                f"Linux SMB kernel hang (XF-INS-05)",
                str(lock_path),
            )
        try:
            _fs._retry_win_permission(
                functools.partial(_create_empty_exclusive_file, marker, file_mode=file_mode),
                deadline=min(deadline, time.monotonic() + _fs._WIN_RETRY_S),
            )
        except FileExistsError:
            pass
        except OSError as exc:
            if _is_missing_error(exc) or (
                exc.errno == errno.ENOTDIR and _fs._is_linux_smb_filesystem(lock_path)
            ):
                _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                raise _StageVanishedError(exc) from exc
            raise
        try:
            if _check_marker_regular(lock_path, deadline=deadline):
                return lock_path
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                raise _StageVanishedError(exc) from exc
            raise
        raise _StageVanishedError(
            FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(marker))
        )

    # All other filesystems: race-free 5-step `.init-<token>` initialization.
    for _attempt in range(_INSPECT_TRANSITION_RETRIES):
        try:
            entries = _retry_delete_pending(functools.partial(os.listdir, lock_path))
        except OSError as exc:
            if _is_missing_error(exc):
                _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                continue
            raise
        try:
            verdict = _inspect_init_entries(lock_path, entries, deadline=deadline)
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                continue
            raise
        if verdict == "marker_ready":
            return lock_path
        if verdict == "retry":
            continue

        init_path = lock_path / f".init-{_protocol._new_lock_token()}"
        init_created = False
        try:
            try:
                init_created = True
                _fs._retry_win_permission(
                    functools.partial(_create_empty_exclusive_file, init_path, file_mode=file_mode),
                    deadline=min(deadline, time.monotonic() + _fs._WIN_RETRY_S),
                )
            except FileExistsError:
                init_created = False
                continue
            except OSError as exc:
                init_created = False
                if _is_missing_error(exc) or (
                    exc.errno == errno.ENOTDIR and _fs._is_linux_smb_filesystem(lock_path)
                ):
                    _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                    continue
                raise
            try:
                entries2 = _retry_delete_pending(functools.partial(os.listdir, lock_path))
            except OSError as exc:
                if _is_missing_error(exc):
                    with contextlib.suppress(OSError):
                        _fs._retry_eintr(os.unlink, init_path)
                    init_created = False
                    _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                    continue
                raise
            try:
                verdict2 = _inspect_init_entries(lock_path, entries2, deadline=deadline)
            except OSError as exc:
                if exc.errno == errno.ESTALE:
                    with contextlib.suppress(OSError):
                        _fs._retry_eintr(os.unlink, init_path)
                    init_created = False
                    _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                    continue
                raise
            if verdict2 == "marker_ready":
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.unlink, init_path)
                init_created = False
                return lock_path
            if verdict2 == "retry":
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.unlink, init_path)
                init_created = False
                continue
            try:
                _fs._retry_win_permission(
                    functools.partial(os.rename, init_path, marker),
                    deadline=min(deadline, time.monotonic() + _fs._WIN_RETRY_S),
                )
                init_created = False
            except (FileExistsError, FileNotFoundError) as exc:
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.unlink, init_path)
                init_created = False
                try:
                    if _check_marker_regular(lock_path, deadline=deadline):
                        return lock_path
                except OSError as check_exc:
                    if check_exc.errno == errno.ESTALE:
                        _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                        continue
                    raise
                if isinstance(exc, FileNotFoundError):
                    _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                continue
            except OSError as exc:
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.unlink, init_path)
                init_created = False
                if exc.errno == errno.ESTALE:
                    _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                    try:
                        if _check_marker_regular(lock_path, deadline=deadline):
                            return lock_path
                    except OSError as check_exc:
                        if check_exc.errno == errno.ESTALE:
                            _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                            continue
                        raise
                    continue
                raise
            try:
                if _check_marker_regular(lock_path, deadline=deadline):
                    return lock_path
            except OSError as check_exc:
                if check_exc.errno == errno.ESTALE:
                    _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                    continue
                raise
        except BaseException:
            if init_created:
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.unlink, init_path)
            raise

    try:
        if _check_marker_regular(lock_path, deadline=deadline):
            return lock_path
    except OSError as exc:
        if exc.errno == errno.ESTALE:
            _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
            raise _StageVanishedError(exc) from exc
        raise
    raise _StageVanishedError(
        FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(marker))
    )


def _try_rmdir_empty_lock(path: Path, *, retry_win_deadline: float | None = None) -> bool:
    """Remove an unlocked empty held-lock directory after verifying it is not a symlink/reparse."""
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


def _probe_fs_now(lock_path: Path, *, file_mode: int = _OWNER_FILE_MODE) -> float:
    """Measure filesystem clock by creating and removing an ephemeral `retire-<id>.json` probe."""
    probe = lock_path / f"retire-{_protocol._new_lock_token()}.json"
    try:
        _fs._retry_win_permission(
            functools.partial(_create_empty_exclusive_file, probe, file_mode=file_mode)
        )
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
    except OSError:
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
    now_s: float,
) -> bool:
    try:
        st = _fs._retry_eintr(os.lstat, entry_path)
    except FileNotFoundError:
        return False
    if (
        _fs._is_symlink_or_reparse_point(st)
        or not stat.S_ISDIR(st.st_mode)
        or (now_s - st.st_mtime) <= _protocol._SIDECAR_RETENTION_S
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
        or _retire_receipt_age_s(st, now_s) <= _protocol._SIDECAR_RETENTION_S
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


def _prune_verified_init_file(
    container: Path,
    name: str,
    *,
    now_s: float,
) -> bool:
    file_path = container / name
    try:
        st = _fs._retry_eintr(os.lstat, file_path)
    except OSError:
        return False
    if (
        _fs._is_symlink_or_reparse_point(st)
        or not stat.S_ISREG(st.st_mode)
        or st.st_size != 0
        or (now_s - st.st_mtime) <= _protocol._SIDECAR_RETENTION_S
    ):
        return False
    with contextlib.suppress(FileNotFoundError):
        _fs._retry_win_permission(functools.partial(os.unlink, file_path))
        return True
    return False


def _prune_expired_sidecars(
    lock_path: Path,
    *,
    now_s: float | None = None,
    exclude_names: frozenset[str] = _EMPTY_NAMES,
    max_entries: int | None = _MAX_PRUNE_CANDIDATES_PER_ACQUIRE,
    file_mode: int = _OWNER_FILE_MODE,
) -> bool:
    """
    Prune `<lock>/` protocol entries older than the retention of 1 h (Rule 5):
    `stage-<token>/` (detached via `clean-<id>/` first), `retire-<attempt_id>.json`
    (aged via `max(st_mtime, st_ctime)` on POSIX), `clean-<id>/`, and 0-byte `.init-<token>`
    files. `.xflock-f02`, `held`, and non-matching names (including NFS `.nfs*`) are ignored
    and never touched. Never infers liveness.

    Lists a bounded number of names without pre-statting the full directory and caps per-call
    work (`max_entries`, default 64 pruned entries) while advancing past unprunable entries so
    head-of-line leftovers cannot starve later expired entries.
    """
    container = lock_path
    if not _fs._may_look_into(container):
        return False
    try:
        st_lt = _fs._retry_eintr(os.lstat, container)
    except FileNotFoundError:
        return False
    except OSError:
        log.debug("Could not stat %s for expired lock entries", container)
        return False
    if _fs._is_symlink_or_reparse_point(st_lt) or not stat.S_ISDIR(st_lt.st_mode):
        log.debug("Refusing to scan non-directory %s for expired lock entries", container)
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
        for name in _fs._scan_dir_names(container, max_scanned):
            if max_entries is not None and pruned_count >= max_entries:
                break
            if max_expired_attempts is not None and expired_attempts >= max_expired_attempts:
                break
            if name in exclude_names or name in (
                _protocol._MARKER_FILE_NAME,
                _protocol._HELD_DIR_NAME,
            ):
                continue
            m_stage = _protocol._STAGE_ENTRY_RE.fullmatch(name)
            m_retire = None if m_stage else _protocol._RETIRE_ENTRY_RE.fullmatch(name)
            m_clean = None if (m_stage or m_retire) else _protocol._CLEAN_ENTRY_RE.fullmatch(name)
            m_init = (
                None
                if (m_stage or m_retire or m_clean)
                else _protocol._INIT_ENTRY_RE.fullmatch(name)
            )
            if not (m_stage or m_retire or m_clean or m_init):
                continue
            entry_path = container / name
            try:
                est = _fs._retry_eintr(os.lstat, entry_path)
            except OSError:
                continue
            if _fs._is_symlink_or_reparse_point(est):
                continue
            if stat.S_ISDIR(est.st_mode) and (m_stage is not None or m_clean is not None):
                if resolved_now is None:
                    resolved_now = _probe_fs_now(lock_path, file_mode=file_mode)
                if (resolved_now - est.st_mtime) <= _protocol._SIDECAR_RETENTION_S:
                    continue
                expired_attempts += 1
                kind: Literal["stage", "clean"] = "stage" if m_stage is not None else "clean"
                suffix_tok = m_stage.group(1) if m_stage is not None else None
                with contextlib.suppress(OSError):
                    if _prune_verified_sidecar_dir(
                        container,
                        entry_path,
                        kind=kind,
                        suffix_token=suffix_tok,
                        now_s=resolved_now,
                    ):
                        pruned_any = True
                        pruned_count += 1
            elif m_retire is not None and stat.S_ISREG(est.st_mode):
                if resolved_now is None:
                    resolved_now = _probe_fs_now(lock_path, file_mode=file_mode)
                if _retire_receipt_age_s(est, resolved_now) <= _protocol._SIDECAR_RETENTION_S:
                    continue
                expired_attempts += 1
                with contextlib.suppress(OSError):
                    if _prune_verified_retire_file(
                        container,
                        name,
                        now_s=resolved_now,
                    ):
                        pruned_any = True
                        pruned_count += 1
            elif m_init is not None and stat.S_ISREG(est.st_mode) and est.st_size == 0:
                if resolved_now is None:
                    resolved_now = _probe_fs_now(lock_path, file_mode=file_mode)
                if (resolved_now - est.st_mtime) <= _protocol._SIDECAR_RETENTION_S:
                    continue
                expired_attempts += 1
                with contextlib.suppress(OSError):
                    if _prune_verified_init_file(
                        container,
                        name,
                        now_s=resolved_now,
                    ):
                        pruned_any = True
                        pruned_count += 1
    except OSError:
        log.debug("Could not scan %s for expired lock entries", container)
    return pruned_any


def _maybe_prune_expired_sidecars(state: _AcquireState) -> bool:
    """
    Throttle post-commit sidecar pruning to at most once per quarter of the retention per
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
        if last is not None and (now_mono - last) < _SIDECAR_INTERVAL_S:
            return False
        if len(_LAST_PRUNE_MONO) >= _MAX_LAST_PRUNE_ENTRIES:
            _LAST_PRUNE_MONO.clear()
        _LAST_PRUNE_MONO[key] = now_mono

    now_s: float | None = None
    # On Windows, `os.utime(owner_path, None)` stamps the local client clock via `SetFileTime`,
    # which poisons SMB pruning if the client clock leads the server. Pass `now_s=None` so
    # `_prune_expired_sidecars` lazily probes the filesystem clock only when candidates exist.
    if sys.platform != "win32":
        owner_path = _protocol._held_dir(state.path) / _protocol._owner_filename(state.token)
        with contextlib.suppress(OSError):
            now_s = _fs._retry_eintr(os.lstat, owner_path).st_mtime
        if now_s is None:
            with contextlib.suppress(OSError):
                now_s = _fs._retry_eintr(os.lstat, state.path).st_mtime
    _, file_mode = _modes_for_private(state.private)
    try:
        return _prune_expired_sidecars(state.path, now_s=now_s, file_mode=file_mode)
    except BaseException:
        with guard:
            if _LAST_PRUNE_MONO.get(key) == now_mono:
                _LAST_PRUNE_MONO.pop(key, None)
        raise


#
# ---- Staging & Optional Durability (Rule 3.2) ----


class _StageVanishedError(Exception):
    """
    Raised by `_prepare_stage_dir()` when the stage or `<lock>` container is missing, when the
    `MKDIR` of the stage was retransmitted (`EEXIST`), or on a transient SMB error. The caller
    stages again. Flush or `close()` failures never raise `_StageVanishedError`.
    """

    def __init__(self, error: OSError) -> None:
        super().__init__(str(error))
        self.error: OSError = error


def _prepare_stage_dir(
    lock_path: Path,
    token: str,
    *,
    fsync: bool = True,
    make_parents: bool = False,
    private: bool = False,
    deadline: float = math.inf,
    container_verified: bool = False,
) -> Path:
    dir_mode, file_mode = _modes_for_private(private)
    encoded = _protocol._serialize_owner_record(token, _liveness._build_owner_identity())
    owner_name = _protocol._owner_filename(token)
    candidate = lock_path / f"stage-{token}"
    stage_dir: Path | None = None
    fd = -1
    try:
        for attempt in range(2):
            try:
                if not (container_verified and attempt == 0):
                    _ensure_container_dir(
                        lock_path,
                        make_parents=make_parents,
                        private=private,
                        deadline=deadline,
                    )
                stage_dir = candidate
                _fs._retry_win_permission(functools.partial(os.mkdir, candidate, dir_mode))
                break
            except FileExistsError as exc:
                stage_dir = None
                # Retransmitted NFS MKDIR whose first reply was lost; clean empty dir & restage.
                with contextlib.suppress(OSError):
                    _fs._retry_eintr(os.rmdir, candidate)
                raise _StageVanishedError(exc) from exc
            except OSError as exc:
                stage_dir = None
                if isinstance(exc, (_StickyOwnershipError, NotADirectoryError)):
                    raise
                if not (
                    _is_missing_error(exc) or _fs._is_linux_smb_transient_error(exc, lock_path)
                ):
                    raise
                # `<lock>` vanished or this client has an outdated directory cache view.
                _fs._drop_stale_dir_cache(lock_path.parent, lock_path)
                if attempt > 0:
                    raise _StageVanishedError(exc) from exc
        assert stage_dir is not None
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _fs._O_NOFOLLOW | _fs._O_CLOEXEC | _fs._O_BINARY
        )
        try:
            # Mode 0o664 (umask-masked) allows shared-group reclaimers under umask 002 to utime;
            # `private=True` uses 0o600 for owner-only access.
            fd = _fs._retry_eintr(os.open, stage_dir / owner_name, flags, file_mode)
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
        return stage_dir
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


def _lstat_lock_dir(
    target_path: Path, *, raise_on_error: bool, deadline: float, label: str = "lock path"
) -> os.stat_result | _protocol._LockInspection:
    """
    `lstat` of `target_path` if it is a real directory, otherwise the inspection that says what
    it is (`"absent"`, `"not_a_dir"`, or `"io_error"`). Lists nothing.
    """
    try:
        st = _retry_delete_pending(
            functools.partial(_fs._lstat_dir_or_recheck_smb, target_path, deadline=deadline)
        )
    except FileNotFoundError:
        return _protocol._LockInspection("absent")
    except NotADirectoryError:
        return _protocol._LockInspection("not_a_dir", detail=f"{label} is not a directory")
    except OSError as exc:
        if exc.errno in _fs._NOFOLLOW_ERRNOS:
            return _protocol._LockInspection("not_a_dir", detail=f"{label} is a symlink")
        if raise_on_error:
            raise
        if exc.errno == errno.ESTALE:
            return _protocol._LockInspection("absent")
        return _protocol._LockInspection("io_error", detail=str(exc))
    if _fs._is_symlink_or_reparse_point(st):
        return _protocol._LockInspection(
            "not_a_dir", detail=f"{label} is a symlink or reparse point"
        )
    return st


def _is_record_in_place(lock_path: Path, owner_name: str) -> bool:
    """
    Whether `lstat` shows real directories at `<lock>` and `<lock>/held` and a regular file
    `owner_name` inside `<lock>/held`. The name carries the token, so nothing needs to be listed
    or read to know the holder.
    """
    try:
        st = _fs._retry_eintr(os.lstat, lock_path)
        if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
            return False
        held = _protocol._held_dir(lock_path)
        hst = _fs._retry_eintr(os.lstat, held)
        if _fs._is_symlink_or_reparse_point(hst) or not stat.S_ISDIR(hst.st_mode):
            return False
        ost = _fs._retry_eintr(os.lstat, held / owner_name)
        return stat.S_ISREG(ost.st_mode) and not _fs._is_symlink_or_reparse_point(ost)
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
    Inspect `<lock>/held` for `lock_path` into `"absent"`, `"not_a_dir"`, `"empty"`, `"valid"`,
    `"unlisted"`, `"unexpected"`, or `"io_error"`. `deadline` limits the recheck of a path that
    is not a directory (Linux SMB).
    """
    container_got = _lstat_lock_dir(lock_path, raise_on_error=raise_on_error, deadline=deadline)
    if isinstance(container_got, _protocol._LockInspection):
        return container_got

    held = _protocol._held_dir(lock_path)
    got = _lstat_lock_dir(
        held, raise_on_error=raise_on_error, deadline=deadline, label=f"lock held path {held}"
    )
    if isinstance(got, _protocol._LockInspection):
        return got
    mtime = got.st_mtime

    def _bad(detail: str) -> _protocol._LockInspection:
        return _protocol._LockInspection("unexpected", mtime, detail=detail)

    def _failed(exc: OSError) -> _protocol._LockInspection:
        """What an error from inside `<lock>/held` means, which may be gone by now."""
        now = _lstat_lock_dir(
            held,
            raise_on_error=raise_on_error,
            deadline=deadline,
            label=f"lock held path {held}",
        )
        if isinstance(now, _protocol._LockInspection):
            return now
        if raise_on_error:
            raise exc
        return _protocol._LockInspection("io_error", mtime, detail=str(exc))

    wanted = list(map(_protocol._owner_filename, tokens))
    if not _fs._may_look_into(lock_path):
        # If one process lists `<lock>/held`, or opens a record in it, while others publish or
        # release, the kernel of this client can block them all for good (XF-INS-05). So only
        # look for records whose names are known.
        for entry in wanted:
            try:
                st = _fs._retry_eintr(os.lstat, held / entry)
            except OSError as exc:
                if _is_missing_error(exc):
                    continue
                return _failed(exc)
            if stat.S_ISREG(st.st_mode) and _fs._touch_owner_file_best_effort(held, entry):
                return _protocol._LockInspection("valid", mtime, owner_file=entry)
        return _protocol._LockInspection("unlisted", mtime)

    for attempt in range(_INSPECT_TRANSITION_RETRIES):
        try:
            entries = _retry_delete_pending(functools.partial(os.listdir, held))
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
                return _bad(f"lock directory contains {len(entries)} entries")
        m = _protocol._OWNER_FILE_RE.fullmatch(entry)
        if m is None:
            return _bad(f"unexpected entry {entry!r} in lock directory")

        try:
            if entry in wanted:
                st = _retry_delete_pending(functools.partial(os.lstat, held / entry))
                if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISREG(st.st_mode):
                    return _bad(f"unreadable {entry}")
                return _protocol._LockInspection("valid", mtime, owner_file=entry)
            _, raw = _retry_delete_pending(
                functools.partial(_fs._read_regular_file, held / entry, _protocol._MAX_OWNER_BYTES)
            )
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue  # The listing is out of date.
                if _try_rmdir_empty_lock(held):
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
    timeout: float | None,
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
            if detail.startswith(f"{_protocol._UNSUPPORTED_FORMAT_DETAIL}: f01"):
                action = (
                    "a legacy xflock f01 record holds this lock: stop legacy f01 callers, "
                    "release or clear the lock, and upgrade to xflock f02"
                )
            else:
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
                f"; xflock does not look for the holder on a Linux SMB mount, but the lock "
                f"directory shows it (see Operator Recovery in {_protocol._REFERENCE_URL})"
            )
    timeout_text = "no timeout" if timeout is None else f"{timeout:g}s"
    message = f"could not acquire lock {lock_path} within {timeout_text} ({detail}); {action}"
    if last_denied is not None:
        message += f"; the last attempt to publish the lock was refused with {last_denied}"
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


def _verify_retire_receipt(container: Path, retire_name: str, *, token: str) -> bool:
    """Return `True` if `<lock>/<retire_name>` is our lost-reply retirement receipt."""
    for attempt in range(3):
        try:
            st_c = _fs._lstat_dir_or_recheck_smb(container)
        except OSError as exc:
            if _fs._is_linux_smb_transient_error(exc, container) and attempt < 2:
                _fs._revalidate_parent_dir(container.parent)
                time.sleep(_fs._WIN_RETRY_POLL_S)
                continue
            return False
        if _fs._is_symlink_or_reparse_point(st_c):
            return False
        try:
            read_status, raw = _fs._read_regular_file(
                container / retire_name, _protocol._MAX_OWNER_BYTES
            )
        except OSError as exc:
            if _fs._is_linux_smb_transient_error(exc, container) and attempt < 2:
                _fs._revalidate_parent_dir(container)
                time.sleep(_fs._WIN_RETRY_POLL_S)
                continue
            return False
        if read_status != "ok" or raw is None:
            return False
        info = _protocol._parse_owner_record(raw)
        return info is not None and info.get("token") == token
    return False


def _unlink_retire_receipt(container: Path, retire_name: str) -> None:
    """Best-effort unlink of `retire-<attempt_id>.json` inside `<lock>/`."""
    with contextlib.suppress(FileNotFoundError, OSError):
        _fs._retry_win_permission(functools.partial(os.unlink, container / retire_name))


def _finalize_lock_dir_after_retire(
    path: Path, *, token: str, owner_name: str, effective_deadline: float
) -> None:
    """
    Remove `<lock>/held` after retiring `owner-<token>.json`, raising
    `ForeignEntriesLeftoverError` if `<lock>/held` cannot be removed solely because unexpected
    foreign entries remain inside it.

    A release that finds `<lock>/held` not empty lists it only where `_fs._may_look_into_dir`
    allows it (XF-INS-05). On Linux SMB, it is usually the lock of a successor by then, but
    foreign entries are not reported there.
    """
    held = _protocol._held_dir(path)
    try:
        if sys.platform == "win32":
            _fs._retry_win_permission(
                functools.partial(os.rmdir, held),
                deadline=min(effective_deadline, time.monotonic() + 0.1),
            )
        else:
            _fs._retry_eintr(os.rmdir, held)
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
            entries = _fs._retry_eintr(os.listdir, held)
        except OSError:
            return
        if not entries:
            with contextlib.suppress(OSError):
                _fs._retry_eintr(os.rmdir, held)
            return
        if any(_protocol._OWNER_FILE_RE.fullmatch(name) is not None for name in entries):
            # A successor legitimately acquired `<lock>/held` right after our retirement.
            return
        shown = sorted(_protocol._sanitize_display_name(n) for n in entries)
        listed = ", ".join(repr(n) for n in shown[:10])
        if len(shown) > 10:
            listed += f" (+{len(shown) - 10} more)"
        raise ForeignEntriesLeftoverError(
            f"released lock {path} (retired {owner_name}), but could not remove {held} "
            f"because unexpected foreign entries remain: {listed}",
            lock_path=path,
            token=token,
            entries=shown,
        ) from exc


def _retire_lock(
    path: Path,
    *,
    token: str,
    retry_deadline: float | None = None,
    attempt_id: str | None = None,
) -> bool:
    """
    Unified retirement protocol (Rule 4) for `XfLock.release()`, `release_xflock()`,
    and dead-owner reclaim.

    Moves `<lock>/held/owner-<token>.json` to `<lock>/retire-<attempt_id>.json`, removes
    `<lock>/held` when empty, unlinks the receipt, and returns `True` iff this caller won.
    Does NOT require `<lock>/.xflock-f02` so a holder can still release if the marker was
    removed accidentally. Token-named paths eliminate ABA races across remounts and inode
    reloads without `(st_dev, st_ino)` release binding. On a full disk, where the rename can
    need space (XFS, btrfs), it unlinks `<lock>/held/owner-<token>.json` in place instead.
    """
    with _serialize_in_process_release(path):
        now_mono = time.monotonic()
        cap = now_mono + _fs._WIN_RETRY_S
        effective_deadline = cap if retry_deadline is None else min(cap, retry_deadline)
        owner_name = _protocol._owner_filename(token)
        persisted_attempt_id = attempt_id is not None
        resolved_attempt_id = attempt_id if attempt_id is not None else _protocol._new_lock_token()
        retire_name = f"retire-{resolved_attempt_id}.json"
        container = path
        held = _protocol._held_dir(path)
        missing_retries = 0
        eremoteio_retries = 0
        look = False  # Whether to inspect `<lock>/held` although `lstat` shows the record in place.
        smb_rename_eio_retries = 0
        rename_tried = False  # It may have run on the server even if it reported an error.
        in_place = False
        touched = False
        loss_rechecks = 0

        def confirm_loss(*, absent: bool = False) -> bool:
            """
            Return `False` the first `_LOSS_RECHECKS` times, after refreshing this client's view,
            so that stale or transient answers about `<lock>/held` are checked again before
            release reports a loss.
            """
            nonlocal loss_rechecks
            if loss_rechecks >= _LOSS_RECHECKS:
                return True
            loss_rechecks += 1
            if absent:
                _fs._revalidate_parent_dir(path.parent)
            _fs._drop_stale_dir_cache(container, held)
            return False

        def has_receipt() -> bool:
            """Whether a retire rename of this release (or an earlier retry) ran on the server."""
            if not (rename_tried or persisted_attempt_id):
                return False
            _fs._revalidate_parent_dir(container)
            return _verify_retire_receipt(container, retire_name, token=token)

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
                        _fs._revalidate_parent_dir(container)
                        time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
                        continue
                    raise
                if persisted_attempt_id and insp.kind == "unexpected" and has_receipt():
                    break
                if not _check_release_inspection(path, insp, token=token):
                    if has_receipt():
                        break
                    if not confirm_loss(absent=insp.kind == "absent"):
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
                _fs._touch_owner_file_best_effort(held, owner_name)
                touched = True
            try:
                if in_place:
                    _fs._retry_win_permission(
                        functools.partial(os.unlink, held / owner_name),
                        deadline=effective_deadline,
                    )
                else:
                    rename_tried = True
                    _fs._rename_file_exclusive_on_win32(held / owner_name, container / retire_name)
                break
            except OSError as exc:
                # No errno proves that the rename did not run, but this attempt's receipt
                # proves that it did, so look for that before anything else. A failed rename
                # also makes an NFS client cache our owner file as missing, so refresh
                # `<lock>/held` as well as `<lock>` before looking.
                _fs._drop_stale_dir_cache(container, held)
                if _is_missing_error(exc):
                    _fs._revalidate_parent_dir(path.parent)
                if rename_tried and _verify_retire_receipt(container, retire_name, token=token):
                    break
                if exc.errno in _SPACE_EXHAUSTED_ERRNOS and not in_place:
                    in_place = True
                    continue
                if (
                    sys.platform.startswith("linux")
                    and _EREMOTEIO is not None
                    and exc.errno == _EREMOTEIO
                    and eremoteio_retries < _MAX_EREMOTEIO_RETRIES
                ):
                    # Linux NFSv4 can return EREMOTEIO after a slow RPC when another killed
                    # process mismatched an XDR reply (xf-t0vl). Retry up to a small bounded
                    # count even if the slow RPC already outlasted the 1 s local retry cap,
                    # honoring an explicit caller retry_deadline when provided.
                    if retry_deadline is not None and time.monotonic() >= retry_deadline:
                        raise
                    eremoteio_retries += 1
                    pause = _fs._WIN_RETRY_POLL_S * eremoteio_retries
                    if retry_deadline is not None:
                        pause = min(pause, max(0.0, retry_deadline - time.monotonic()))
                    if pause > 0:
                        time.sleep(pause)
                    continue
                is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
                is_smb_enotdir = isinstance(
                    exc, NotADirectoryError
                ) and _fs._is_linux_smb_filesystem(path)
                if _is_transient_denial(exc) or is_smb_eio or is_smb_enotdir:
                    if is_smb_eio or is_smb_enotdir:
                        _fs._revalidate_parent_dir(container)
                        if _verify_retire_receipt(container, retire_name, token=token):
                            break
                    if is_smb_eio:
                        # Do not unlink the record in place here. If a handle to it leaked,
                        # the delete stays pending inside `<lock>/held` and nobody can remove
                        # that directory. The rename works once the server gives up on
                        # the handle, so keep trying.
                        if smb_rename_eio_retries == 0:
                            effective_deadline = now_mono + _SMB_LEAKED_HANDLE_WAIT_S
                            if retry_deadline is not None:
                                effective_deadline = min(effective_deadline, retry_deadline)
                        smb_rename_eio_retries += 1
                        _fs._revalidate_parent_dir(container)
                    elif is_smb_enotdir:
                        _fs._revalidate_parent_dir(container)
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
                    # from that view, so inspect `<lock>/held` before the next attempt.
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

        _unlink_retire_receipt(container, retire_name)
        if leftover_error is not None:
            raise leftover_error
        return True


def _release_checked(
    path: Path,
    *,
    token: str,
    retry_deadline: float | None = None,
    attempt_id: str | None = None,
) -> bool:
    """`_retire_lock()` with the cross-user hint attached to POSIX `PermissionError`."""
    try:
        return _retire_lock(path, token=token, retry_deadline=retry_deadline, attempt_id=attempt_id)
    except PermissionError as exc:
        if sys.platform == "win32":
            raise
        raise _with_cross_user_hint(exc, f"cannot release lock {path}") from exc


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
    path: Path
    timeout: float | None
    poll_interval: float
    reclaim_dead: bool
    make_parents: bool
    fsync: bool
    deadline: float
    private: bool = False
    cancel_event: threading.Event | None = None
    on_contention: Callable[[LockInfo], None] | None = None
    contention_notified: bool = False
    container_verified: bool = False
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


def _raise_if_cancelled(lock_path: Path, cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise LockCancelledError(
            f"lock acquisition cancelled for {lock_path}",
            lock_path=lock_path,
        )


def _sleep_or_cancel(lock_path: Path, cancel_event: threading.Event | None, delay: float) -> None:
    if delay <= 0:
        _raise_if_cancelled(lock_path, cancel_event)
        return
    bounded = min(delay, threading.TIMEOUT_MAX)
    if cancel_event is None:
        time.sleep(bounded)
    elif cancel_event.wait(bounded):
        raise LockCancelledError(
            f"lock acquisition cancelled for {lock_path}",
            lock_path=lock_path,
        )


def _stage_for_acquire(state: _AcquireState) -> tuple[str, Path] | None:
    path = state.path
    stage_token = _protocol._new_lock_token()
    verified = state.container_verified
    state.container_verified = False
    try:
        stage_dir = _prepare_stage_dir(
            path,
            stage_token,
            fsync=state.fsync,
            make_parents=state.make_parents,
            private=state.private,
            deadline=state.deadline,
            container_verified=verified,
        )
    except _StageVanishedError as vanished:
        if not _fs._is_dir(path.parent):
            raise vanished.error from None
        state.stage_error = vanished.error
        return None
    except _StickyOwnershipError as exc:
        raise PermissionError(exc.errno, exc.strerror, exc.filename) from None
    except PermissionError as exc:
        if sys.platform == "win32":
            raise
        raise _with_cross_user_hint(exc, f"cannot stage lock {path}") from exc
    state.stage_error = None
    return stage_token, stage_dir


def _abandon_vanished_stage(state: _AcquireState) -> None:
    """
    Give up a stage that is gone. It may have become `<lock>`: a rename can run on the server
    and still report `ENOENT`, and one wrong "absent" about `<lock>` then hides that. So its
    token is kept, to adopt `<lock>` if it turns up there, or to release it on failure.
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
    if (time.monotonic() - state.last_refresh_mono) >= _SIDECAR_INTERVAL_S:
        if not _fs._touch_dir_nofollow(state.stage_dir):
            _abandon_vanished_stage(state)
            return False
        state.last_refresh_mono = time.monotonic()
    return True


def _build_timeout_error(state: _AcquireState, insp: _protocol._LockInspection) -> LockTimeoutError:
    verdict = _judge_holder_at_timeout(insp, state.path)
    holder_owner = (
        _protocol._lock_owner_from_record(insp.info)
        if insp.kind == "valid" and insp.info is not None
        else None
    )
    return LockTimeoutError(
        _format_timeout_message(
            state.path,
            state.timeout,
            insp,
            time.time(),
            verdict=verdict,
            reclaim_dead=state.reclaim_dead,
            last_denied=state.last_denied,
            stage_error=state.stage_error,
        ),
        lock_path=state.path,
        holder_token=insp.token if insp.kind == "valid" else None,
        holder_state=_HOLDER_STATES[verdict],
        holder_owner=holder_owner,
    )


def _contention_lock_info(
    state: _AcquireState,
    insp: _protocol._LockInspection,
    liveness_verdict: Literal["verified", "unverified", "dead", "unknown"] | None = None,
) -> LockInfo:
    """Build a `LockInfo` snapshot from an already-observed contention inspection (zero extra I/O)."""
    if insp.kind == "valid":
        if insp.info is not None:
            verdict = (
                liveness_verdict
                if liveness_verdict is not None
                else _liveness._probe_owner_liveness_verdict(
                    insp.info, lock_path=state.path, token=insp.token
                )
            )
            holder_state: LockOwnerLiveness = (
                "running" if verdict == "verified" else ("dead" if verdict == "dead" else "unknown")
            )
            return LockInfo(
                lock_path=state.path,
                status="locked",
                holder_state=holder_state,
                owner=_protocol._lock_owner_from_record(insp.info),
                record_token=insp.token,
            )
        return LockInfo(lock_path=state.path, status="locked", record_token=insp.token)
    if insp.kind == "unlisted":
        return LockInfo(
            lock_path=state.path,
            status="unlisted",
            detail="cannot list lock directory on this mount (XF-INS-05)",
        )
    if insp.kind == "empty":
        return LockInfo(lock_path=state.path, status="empty")
    if insp.kind == "unexpected":
        detail = insp.detail or "unexpected lock path state"
        if detail.startswith(_protocol._UNSUPPORTED_FORMAT_DETAIL):
            reason: LockInvalidReason = "unsupported_format"
        elif detail.startswith("unreadable "):
            reason = "unreadable_record"
        else:
            reason = "not_a_lock"
        return LockInfo(
            lock_path=state.path,
            status="invalid",
            invalid_reason=reason,
            detail=detail,
        )
    return LockInfo(
        lock_path=state.path,
        status="contended",
        detail=insp.detail or "lock contended concurrently during acquisition",
    )


def _finish_acquisition(state: _AcquireState) -> XfLock:
    """
    Complete post-commit handoff while keeping `state.rename_attempted = True` armed so any
    exception or interrupt before `acquire_xflock()` returns enters outer rollback.
    """
    state.stage_consumed = True
    lease = XfLock(lock_path=state.path, token=state.token)
    _fs._touch_dir_nofollow(_protocol._held_dir(state.path))
    _maybe_prune_expired_sidecars(state)
    _raise_if_cancelled(state.path, state.cancel_event)
    return lease


def _stage_is_still_staged(state: _AcquireState) -> bool:
    """
    Whether `stage-<token>` is still in `<lock>/`, which proves that no rename has published it.

    Both calls set a timestamp, so that a network client asks the server instead of its cache:
    the change to `<lock>/` makes an NFS client look the stage up again, and an SMB client sends
    the change to the stage by path. If one of them fails, nothing is proven.
    """
    return (
        state.stage_dir is not None
        and _fs._touch_dir_nofollow(state.path)
        and _fs._touch_dir_nofollow(state.stage_dir)
    )


def _rollback_failed_acquire(state: _AcquireState, exc: BaseException) -> None:
    """Release `<lock>/held` if it holds, or may hold, a token of this call."""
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
    The unsettled token that `<lock>/held` holds, or `None`. Checks each unsettled token by
    `lstat` first so neither listing `<lock>/held` nor reading its record is needed. Only if
    `lstat` itself cannot confirm presence or absence does it fall back to `_inspect_lock_path`
    (and, if `<lock>/held` remains unreadable, the latest unsettled token so the release attempt
    reports the problem).
    """
    if not state.unsettled_tokens:
        return None
    held = _protocol._held_dir(state.path)
    ambiguous = False
    for attempt in range(1 + _LOSS_RECHECKS):
        if attempt > 0:
            _fs._drop_stale_dir_cache(state.path, held)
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
        try:
            hst = _fs._retry_eintr(os.lstat, held)
        except FileNotFoundError:
            continue
        except NotADirectoryError:
            if _fs._is_linux_smb_filesystem(state.path):
                ambiguous = True
            continue
        except OSError:
            ambiguous = True
            continue
        if _fs._is_symlink_or_reparse_point(hst):
            continue
        if not stat.S_ISDIR(hst.st_mode):
            if _fs._is_linux_smb_filesystem(state.path):
                ambiguous = True
            continue
        for tok in reversed(state.unsettled_tokens):
            try:
                rec_st = _fs._retry_eintr(os.lstat, held / _protocol._owner_filename(tok))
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
    Release `token` if `<lock>` holds it. Returns whether it did. Foreign entries that keep
    `<lock>` until someone removes them are named in a note on `exc`.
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
        f"lock {path} may still hold this process's record (token={token}): "
        f"other processes wait until this process exits, or until "
        f"release_xflock({str(path)!r}, token={token!r}) releases it"
    )
    log.warning("Could not undo a failed acquisition: %s (%s)", note, cleanup_error)
    exc.add_note(note)
    return False


def _inspect_as_waiter(state: _AcquireState) -> _protocol._LockInspection:
    return _inspect_lock_path(state.path, tokens=state.unsettled_tokens, deadline=state.deadline)


def _is_own_committed_inspection(state: _AcquireState, insp: _protocol._LockInspection) -> bool:
    """Whether `<lock>` holds a record of this call. Adopts an unsettled earlier one."""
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
    Run one atomic same-directory `os.rename(stage_dir, <lock>/held)` and classify its outcome.

    Whatever error it reports, this call does not hold the lock while its stage is in place, and it
    waits until the deadline of the caller. (If the rename ran after all, the next attempt finds
    the stage gone.) Raises at once if waiting cannot help: `<lock>` is missing, this user may
    not write `<lock>`, or the disk is full.
    """
    assert state.stage_dir is not None
    owner_name = _protocol._owner_filename(state.token)
    held = _protocol._held_dir(state.path)
    try:
        state.rename_attempted = True
        _fs._retry_eintr(os.rename, state.stage_dir, held)
    except OSError as exc:
        if not isinstance(exc, FileNotFoundError) or _stage_is_still_staged(state):
            state.rename_attempted = False
            if exc.errno in _SPACE_EXHAUSTED_ERRNOS:
                raise
            state.last_denied = None if exc.errno in _CONTENTION_ERRNOS else exc
            if isinstance(exc, PermissionError) and sys.platform != "win32":
                denied = _with_cross_user_hint(exc, f"cannot publish lock {state.path}")
                if not _fs._retry_eintr(
                    os.access,
                    state.path,
                    os.W_OK | os.X_OK,
                    effective_ids=_ACCESS_SUPPORTS_EFFECTIVE_IDS,
                ):
                    raise denied from exc
                state.last_denied = denied
            return "contended"
        # The stage is gone. A pruner took it, or the rename ran and its reply was lost.
        _fs._drop_stale_dir_cache(state.path, held)
        if not _fs._is_dir(state.path):
            raise  # The rename may have run, so the outer cleanup checks.
        if not _is_record_in_place(state.path, owner_name):
            _abandon_vanished_stage(state)
            return "restage"
    # A server can hold this rename back while a holder prunes the stage and releases. Samba then
    # moves the emptied directory to `<lock>/held` and reports success. Setting the timestamp of
    # the record asks the server instead of a cache.
    if not _fs._touch_owner_file_best_effort(held, owner_name):
        _try_rmdir_empty_lock(held)
        _abandon_vanished_stage(state)
        return "restage"
    return "committed"


def _handle_contention(
    state: _AcquireState,
) -> tuple[
    Literal["committed", "retry_now", "sleep"],
    _protocol._LockInspection,
    Literal["verified", "unverified", "dead", "unknown"] | None,
]:
    """Handle one contention cycle after `os.rename()` did not commit."""
    state.restage_retries = 0
    held = _protocol._held_dir(state.path)
    insp = _inspect_as_waiter(state)

    if _is_own_committed_inspection(state, insp):
        # Lost-reply `EEXIST`/`ENOTEMPTY`: our staged rename already committed at `<lock>/held`.
        return "committed", insp, None

    if insp.kind == "not_a_dir":
        raise NotADirectoryError(f"{insp.detail}: {state.path}")

    if insp.kind == "absent":
        state.retried_after_empty = False
        if time.monotonic() >= state.deadline:
            raise _build_timeout_error(state, insp) from None
        if not state.retried_after_absent:
            state.retried_after_absent = True
            return "retry_now", insp, None
        # `rename` found a lock twice in a row that inspection cannot see.
        _fs._revalidate_parent_dir(state.path.parent)
        _fs._drop_stale_dir_cache(state.path, held)
        return "sleep", insp, None

    state.retried_after_absent = False

    if insp.kind == "empty":
        # Guard #5 (platform-agnostic): remove unlocked empty `<lock>/held`. Retry immediately
        # only when removal succeeded (at most once consecutively before sleeping, matching
        # the `"absent"` branch); sleep if `rmdir` failed (e.g. `EBUSY` mount point or
        # Windows open handle) instead of spinning at 100% CPU.
        removed = _try_rmdir_empty_lock(held)
        if not removed:
            state.retried_after_empty = False
            # `rename` and `rmdir` both found a lock whose record inspection cannot see.
            _fs._drop_stale_dir_cache(state.path, held)
            return "sleep", insp, None
        if time.monotonic() < state.deadline:
            if not state.retried_after_empty:
                state.retried_after_empty = True
                return "retry_now", insp, None
            return "sleep", insp, None
        if state.post_deadline_empty_retries < 1:
            state.post_deadline_empty_retries += 1
            return "retry_now", insp, None
        return "sleep", insp, None

    state.retried_after_empty = False

    if insp.kind == "io_error":
        log.debug("Could not inspect lock path %s: %s", state.path, insp.detail)
        _fs._drop_stale_dir_cache(state.path, held)
        return "sleep", insp, None

    if insp.kind == "unexpected":
        log.debug("Refusing to reclaim lock path %s: %s", state.path, insp.detail)
        return "sleep", insp, None

    verdict: Literal["verified", "unverified", "dead", "unknown"] | None = None
    if state.reclaim_dead and insp.info is not None:
        verdict = _liveness._probe_owner_liveness_verdict(
            insp.info, lock_path=state.path, token=insp.token
        )
        if verdict == "dead" and _reclaim_dead_lock(state.path, insp, deadline=state.deadline):
            if time.monotonic() < state.deadline:
                return "retry_now", insp, verdict
            if state.post_deadline_reclaim_retries < 1:
                state.post_deadline_reclaim_retries += 1
                return "retry_now", insp, verdict

    return "sleep", insp, verdict


def acquire_xflock(
    lock_path: str | os.PathLike[str],
    *,
    timeout: float | None = DEFAULT_LOCK_TIMEOUT_S,
    poll_interval: float = DEFAULT_LOCK_POLL_INTERVAL_S,
    reclaim_dead: bool = True,
    make_parents: bool = False,
    fsync: bool = True,
    private: bool = False,
    cancel_event: threading.Event | None = None,
    on_contention: Callable[[LockInfo], None] | None = None,
) -> XfLock:
    """
    Acquire an exclusive directory lock at `lock_path` and return a bound `XfLock`.

    Initializes or verifies the self-contained `f02` container `<lock>/` (with its immutable
    0-byte `<lock>/.xflock-f02` marker), stages `<lock>/stage-<token>/owner-<token>.json`,
    flushes it to storage by default (`fsync=True`), publishes it to `<lock>/held/` in one
    same-directory atomic `os.rename()`, refreshes `<lock>/held/`'s mtime on commit, and
    periodically prunes expired protocol entries (skipped when `timeout=0`). The lock is not
    reentrant. For hot local state, prefer SQLite (WAL mode), another transactional database,
    or a single-writer daemon; see:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md

    Args:
        lock_path: Target directory path representing the mutex.
        timeout: Maximum seconds to wait in the contention loop before raising
            `LockTimeoutError` (finite and non-negative; `0` makes one attempt; `None`
            waits indefinitely while still honoring `cancel_event`). Bounds the contention
            retry loop, not a single blocked kernel or NFS/SMB syscall.
        poll_interval: Mean seconds to sleep between contention retries (jittered to
            0.5x–1.5x). Must be finite and non-negative. For long-wait NFS locks, consider
            `0.25`–`1.0` to avoid unnecessary metadata RPC load.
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
        private: When `True`, create newly created parent directories (`make_parents=True`),
            `<lock>/`, and `stage-<token>/` (`<lock>/held/`) with mode `0o700`, and newly
            created protocol files (`.xflock-f02`, `.init-<token>`, `owner-<token>.json`)
            with mode `0o600` on POSIX (masked by `umask`; no-op on Windows). Pre-existing
            directories are never `chmod`ed.
        cancel_event: Optional `threading.Event` for cooperative cancellation (for example,
            from `asyncio.to_thread` callers). Checked before mutating disk, on each loop
            iteration, during contention sleeps via `cancel_event.wait()`, and before
            returning a committed lock; rollback of any committed or unsettled token runs
            uninterruptibly before `LockCancelledError` propagates. Callers offloading to a
            thread should still release a returned handle if `cancel_event.set()` raced
            after `acquire_xflock()` returned.
        on_contention: Optional callback invoked at most once with a `LockInfo` snapshot
            right before the first contention sleep when waiting on another holder (never
            invoked on immediate acquisition, immediate dead-owner reclaim, or `timeout=0`).
            Built from the waiter's lightweight contention inspection without extra disk I/O;
            call `inspect_xflock()` when you need the full invalid-container breakdown
            (such as `foreign_entries` or `record_token` on unreadable records).

    Returns:
        An `XfLock` handle (`lock_path`, `token`, `released`) bound to this acquisition
        and process. Also usable directly as a `with lease:` context manager.

    Raises:
        LockNameError: If `lock_path` fails `XF-NAM-02` / `XF-NAM-04` validation
            (subclass of both `XfLockError` and `ValueError`).
        ValueError: On invalid `timeout` or `poll_interval`.
        TypeError: If `on_contention` is neither `None` nor callable.
        LockCancelledError: If `cancel_event` is set before acquisition returns.
        FileNotFoundError: If `<parent>` does not exist and `make_parents=False`.
        NotADirectoryError: If `lock_path` or `<lock>/held` is a symlink, NTFS
            junction/reparse point, or regular file.
        InvalidLockContainerError: If `lock_path` is a legacy `f01` lock directory, a
            non-empty unrelated directory without `.xflock-f02`, or has a non-regular or
            non-empty `.xflock-f02`.
        LockTimeoutError: If the lock remains contended, unreadable, or unexpected past
            `timeout`.
        PermissionError: On POSIX permission failure or sticky-parent ownership refusal.
        OSError: On other unrecoverable filesystem errors, and with `ENOTSUP` if the lock
            directory is on a FUSE mount on Linux.
    """
    path = _protocol._validate_lock_path(lock_path)
    _protocol._validate_timing(timeout, poll_interval)
    _validate_on_contention(on_contention)
    _raise_if_cancelled(path, cancel_event)
    deadline = math.inf if timeout is None else time.monotonic() + timeout
    state = _AcquireState(
        path=path,
        timeout=timeout,
        poll_interval=poll_interval,
        reclaim_dead=reclaim_dead,
        make_parents=make_parents,
        fsync=fsync,
        deadline=deadline,
        private=private,
        cancel_event=cancel_event,
        on_contention=on_contention,
    )

    while True:
        _raise_if_cancelled(path, cancel_event)
        try:
            _ensure_container_dir(
                path, make_parents=make_parents, private=private, deadline=deadline
            )
            state.container_verified = True
            break
        except _StageVanishedError as vanished:
            if not _fs._is_dir(path.parent):
                raise vanished.error from None
            state.stage_error = vanished.error
            break
        except _StickyOwnershipError as exc:
            raise PermissionError(exc.errno, exc.strerror, exc.filename) from None
        except PermissionError as exc:
            if sys.platform == "win32":
                raise
            raise _with_cross_user_hint(exc, f"cannot initialize lock {path}") from exc
        except OSError as exc:
            if _fs._is_linux_smb_transient_error(exc, path):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _build_timeout_error(
                        state, _protocol._LockInspection("io_error", detail=str(exc))
                    ) from None
                _fs._drop_stale_dir_cache(path.parent, path)
                _sleep_or_cancel(path, cancel_event, min(_fs._WIN_RETRY_POLL_S, remaining))
                continue
            raise

    try:
        while True:
            _raise_if_cancelled(path, cancel_event)
            outcome: Literal["committed", "contended", "restage", "retry_now", "sleep"] = "restage"
            insp: _protocol._LockInspection | None = None
            last_verdict: Literal["verified", "unverified", "dead", "unknown"] | None = None
            if _ensure_fresh_stage(state):
                outcome = _try_commit_stage(state)
                if outcome == "contended":
                    outcome, insp, last_verdict = _handle_contention(state)
            if outcome == "committed":
                _raise_if_cancelled(path, cancel_event)
                return _finish_acquisition(state)
            if outcome == "retry_now":
                continue
            remaining = state.deadline - time.monotonic()
            if remaining <= 0:
                if insp is None:  # Nothing has looked at `<lock>/held` after the last attempt.
                    insp = _inspect_as_waiter(state)
                    if _is_own_committed_inspection(state, insp):
                        _raise_if_cancelled(path, cancel_event)
                        return _finish_acquisition(state)
                raise _build_timeout_error(state, insp) from None
            if outcome == "restage":
                if state.restage_retries > 0:
                    _sleep_or_cancel(path, cancel_event, min(_fs._WIN_RETRY_POLL_S, remaining))
                state.restage_retries += 1
                continue
            if (
                state.on_contention is not None
                and not state.contention_notified
                and insp is not None
            ):
                state.contention_notified = True
                state.on_contention(_contention_lock_info(state, insp, last_verdict))
                _raise_if_cancelled(path, cancel_event)
                remaining = state.deadline - time.monotonic()
                if remaining <= 0:
                    fresh_insp = _inspect_as_waiter(state)
                    if _is_own_committed_inspection(state, fresh_insp):
                        _raise_if_cancelled(path, cancel_event)
                        return _finish_acquisition(state)
                    raise _build_timeout_error(state, fresh_insp) from None
            if state.poll_interval > 0:
                _sleep_or_cancel(
                    path,
                    cancel_event,
                    min(state.poll_interval * _poll_jitter(), remaining, threading.TIMEOUT_MAX),
                )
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


def _inspect_after_churn(path: Path) -> LockInfo:
    try:
        _fs._retry_eintr(os.lstat, path)
    except FileNotFoundError:
        return _inspect_unlocked_info(path)
    except OSError:
        pass
    try:
        _fs._retry_eintr(os.lstat, _protocol._held_dir(path))
    except FileNotFoundError:
        return LockInfo(lock_path=path, status="unlocked")
    except OSError:
        pass
    return LockInfo(
        lock_path=path,
        status="contended",
        detail="lock changed concurrently during inspection",
    )


def _inspect_unmarked_container(path: Path, entries: list[str]) -> LockInfo | Literal["retry"]:
    """Classify an unmarked `<lock>/` directory during read-only `inspect_xflock`."""
    if _protocol._MARKER_FILE_NAME in entries:
        return "retry"
    if not entries:
        return LockInfo(lock_path=path, status="unlocked")

    owner_matches: list[tuple[str, str]] = []
    raw_foreign: list[str] = []
    for name in entries:
        if (m_owner := _protocol._OWNER_FILE_RE.fullmatch(name)) is not None:
            owner_matches.append((name, m_owner.group(1)))
            continue
        if _protocol._INIT_ENTRY_RE.fullmatch(name) is None:
            raw_foreign.append(name)
            continue
        try:
            init_st = _fs._retry_eintr(os.lstat, path / name)
        except OSError as exc:
            if _is_missing_error(exc):
                return "retry"
            raise
        if (
            _fs._is_symlink_or_reparse_point(init_st)
            or not stat.S_ISREG(init_st.st_mode)
            or init_st.st_size != 0
        ):
            raw_foreign.append(name)

    if owner_matches:
        foreign_sorted = sorted(_protocol._sanitize_display_name(n) for n in raw_foreign)
        capped = tuple(foreign_sorted[: _protocol._MAX_INSPECT_FOREIGN_ENTRIES])
        rec_token = _verified_regular_owner_token(path, owner_matches, allow_retry=True)
        if rec_token == "retry":
            return "retry"
        return LockInfo(
            lock_path=path,
            status="invalid",
            invalid_reason="legacy_f01_lock",
            record_token=rec_token,
            foreign_entries=capped,
            detail=(
                "lock directory uses legacy xflock f01 format (missing .xflock-f02 marker): "
                "stop legacy f01 callers, release or clear the lock, and upgrade to xflock f02"
            ),
        )

    if not raw_foreign:
        return LockInfo(lock_path=path, status="unlocked")

    foreign_all = sorted(_protocol._sanitize_display_name(n) for n in raw_foreign)
    foreign_capped = tuple(foreign_all[: _protocol._MAX_INSPECT_FOREIGN_ENTRIES])
    truncated_note = (
        f" (showing {len(foreign_capped)} of {len(foreign_all)} foreign entries)"
        if len(foreign_all) > len(foreign_capped)
        else ""
    )
    noun = "entry" if len(foreign_all) == 1 else "entries"
    return LockInfo(
        lock_path=path,
        status="invalid",
        invalid_reason="not_a_lock",
        foreign_entries=foreign_capped,
        detail=(
            f"directory has no {_protocol._MARKER_FILE_NAME} marker and contains "
            f"{len(foreign_all)} unexpected {noun}{truncated_note}"
        ),
    )


def inspect_xflock(lock_path: str | os.PathLike[str]) -> LockInfo:
    """
    Inspect `lock_path` strictly read-only without mutating the filesystem.

    Never creates parent or container directories, never calls `rmdir`, `unlink`, `rename`,
    or `utime` (including during Linux SMB parent rechecks), and never reclaims dead
    holders. Obeys `XF-INS-05` unconditionally on Linux SMB mounts (returning
    `status="unlisted"` without listing `<lock>` or `<lock>/held` or opening owner files) and
    skips the Linux FUSE acquire refusal (`XF-NAM-05`) so operators can inspect any lock path.

    Note that on remote NFS mounts, a strictly read-only snapshot without timestamp
    refresh can reflect a stale client cache view.

    Args:
        lock_path: Directory lock path to inspect.

    Returns:
        A `LockInfo` snapshot describing the directory state, parsed owner metadata,
        evaluated Rule 6 liveness, `invalid_reason`, `record_token`, and any sorted
        `foreign_entries` (capped at 64).

    Raises:
        LockNameError: If `lock_path` fails `XF-NAM-02` or `XF-NAM-04`
            (subclass of both `XfLockError` and `ValueError`).
        NotADirectoryError: If `lock_path` is a symlink, reparse point, or non-directory
            (`XF-INS-01`).
        OSError: On operational filesystem errors (`EACCES`, `EIO`, `EMFILE`, etc.)
            (`XF-INS-04`).
    """
    path = _protocol._validate_lock_path(lock_path)
    held = _protocol._held_dir(path)
    for attempt in range(_INSPECT_TRANSITION_RETRIES):
        try:
            st = _retry_delete_pending(
                functools.partial(_fs._lstat_dir_or_recheck_smb, path, read_only=True)
            )
        except FileNotFoundError:
            return _inspect_unlocked_info(path)
        except NotADirectoryError:
            raise
        except OSError as exc:
            if exc.errno in _fs._NOFOLLOW_ERRNOS:
                raise NotADirectoryError(
                    errno.ENOTDIR, "lock path is a symlink", str(path)
                ) from exc
            if exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(path)
            raise
        if _fs._is_symlink_or_reparse_point(st):
            raise NotADirectoryError(
                errno.ENOTDIR, "lock path is a symlink or reparse point", str(path)
            )

        try:
            has_marker = _check_marker_regular(path, read_only=True)
        except InvalidLockContainerError as exc:
            return LockInfo(
                lock_path=path,
                status="invalid",
                invalid_reason="not_a_lock",
                foreign_entries=exc.entries,
                detail=str(exc),
            )
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(path)
            raise

        if not has_marker:
            if not _fs._may_look_into(path):
                return LockInfo(
                    lock_path=path,
                    status="unlisted",
                    detail="cannot list lock directory on this mount (XF-INS-05)",
                )
            try:
                container_entries = _retry_delete_pending(functools.partial(os.listdir, path))
            except FileNotFoundError:
                return _inspect_unlocked_info(path)
            except OSError as exc:
                if exc.errno == errno.ESTALE:
                    if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                        continue
                    return _inspect_after_churn(path)
                raise
            unmarked = _inspect_unmarked_container(path, container_entries)
            if unmarked == "retry":
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(path)
            return unmarked

        try:
            hst = _retry_delete_pending(
                functools.partial(_fs._lstat_dir_or_recheck_smb, held, read_only=True)
            )
        except FileNotFoundError:
            return LockInfo(lock_path=path, status="unlocked")
        except NotADirectoryError:
            return LockInfo(
                lock_path=path,
                status="invalid",
                invalid_reason="not_a_lock",
                foreign_entries=(_protocol._HELD_DIR_NAME,),
                detail=f"lock directory {_protocol._HELD_DIR_NAME!r} entry is not a directory",
            )
        except OSError as exc:
            if exc.errno in _fs._NOFOLLOW_ERRNOS:
                return LockInfo(
                    lock_path=path,
                    status="invalid",
                    invalid_reason="not_a_lock",
                    foreign_entries=(_protocol._HELD_DIR_NAME,),
                    detail=f"lock directory {_protocol._HELD_DIR_NAME!r} entry is a symlink",
                )
            if exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(path)
            raise
        if _fs._is_symlink_or_reparse_point(hst):
            return LockInfo(
                lock_path=path,
                status="invalid",
                invalid_reason="not_a_lock",
                foreign_entries=(_protocol._HELD_DIR_NAME,),
                detail=(
                    f"lock directory {_protocol._HELD_DIR_NAME!r} entry is a symlink or "
                    f"reparse point"
                ),
            )
        if not _fs._may_look_into(path):
            return LockInfo(
                lock_path=path,
                status="unlisted",
                detail="cannot list lock directory on this mount (XF-INS-05)",
            )
        try:
            entries = _retry_delete_pending(functools.partial(os.listdir, held))
        except FileNotFoundError:
            return LockInfo(lock_path=path, status="unlocked")
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(path)
            raise
        if not entries:
            return LockInfo(lock_path=path, status="empty")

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
                lock_path=path,
                status="invalid",
                invalid_reason="not_a_lock",
                foreign_entries=foreign_capped,
                detail=(
                    f"lock directory contains {len(foreign_all)} non-owner {noun} "
                    f"with no owner record{truncated_note}"
                ),
            )
        if len(owner_matches) > 1:
            extra = ""
            if foreign_all:
                noun = "entry" if len(foreign_all) == 1 else "entries"
                extra = f" and {len(foreign_all)} foreign {noun}"
            return LockInfo(
                lock_path=path,
                status="invalid",
                invalid_reason="multiple_owners",
                foreign_entries=foreign_capped,
                detail=(
                    f"lock directory contains {len(owner_matches)} owner records"
                    f"{extra}{truncated_note}"
                ),
            )

        entry_name, entry_token = owner_matches[0]
        try:
            read_kind, raw = _retry_delete_pending(
                functools.partial(
                    _fs._read_regular_file, held / entry_name, _protocol._MAX_OWNER_BYTES
                )
            )
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) or exc.errno == errno.ESTALE:
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(path)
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
                lock_path=path,
                status="invalid",
                invalid_reason=reason,
                record_token=record_token,
                foreign_entries=foreign_capped,
                detail=f"{parse_detail}{aside}{truncated_note}",
            )

        owner = _protocol._lock_owner_from_record(rec)
        verdict = _liveness._probe_owner_liveness_verdict(rec, lock_path=path, token=entry_token)
        if verdict == "dead":
            # Guard against reporting `dead` when the holder released normally between read and probe.
            if not _is_record_in_place(path, entry_name):
                if attempt + 1 < _INSPECT_TRANSITION_RETRIES:
                    continue
                return _inspect_after_churn(path)
            liveness_state: LockOwnerLiveness = "dead"
        elif verdict == "verified":
            liveness_state = "running"
        else:
            liveness_state = "unknown"

        if foreign_all:
            noun = "entry" if len(foreign_all) == 1 else "entries"
            return LockInfo(
                lock_path=path,
                status="invalid",
                holder_state=liveness_state,
                invalid_reason="foreign_entries",
                owner=owner,
                record_token=entry_token,
                foreign_entries=foreign_capped,
                detail=(
                    f"lock directory contains {len(foreign_all)} foreign {noun} "
                    f"alongside owner record{truncated_note}"
                ),
            )
        return LockInfo(
            lock_path=path,
            status="locked",
            holder_state=liveness_state,
            owner=owner,
            record_token=entry_token,
        )
    return _inspect_after_churn(path)  # pragma: no cover


def clean_xflock(lock_path: str | os.PathLike[str]) -> bool:
    """
    Offline cleanup of an unused `f02` lock container at `lock_path`.

    Call only when no process is acquiring, holding, or releasing `lock_path`. Because cleanup
    intentionally lists `lock_path`, on Linux SMB (`cifs`/`smb3`) mounts (`XF-INS-05`) run it
    strictly offline after every contender has stopped. Verifies that `lock_path` is a real
    non-symlink directory whose sole entry is the 0-byte regular non-symlink
    `<lock>/.xflock-f02` marker before unlinking the marker and calling non-recursive
    `os.rmdir(lock_path)`. If `os.rmdir(lock_path)` fails (for example, a concurrent caller
    raced into the container), best-effort recreates `.xflock-f02` so the container is not
    left unmarked, raising `InvalidLockContainerError(reason="not_empty")` on `ENOTEMPTY`.
    Never deletes held locks, in-flight stages, receipts, foreign files (such as `.DS_Store`),
    legacy `f01` locks, or unmarked directories.

    Returns:
        `True` if the verified empty container was removed; `False` if `lock_path` does not
        exist.

    Raises:
        LockNameError: If `lock_path` fails `XF-NAM-02` or `XF-NAM-04`
            (subclass of both `XfLockError` and `ValueError`).
        NotADirectoryError: If `lock_path` is a symlink, reparse point, or non-directory.
        InvalidLockContainerError: If `lock_path` is not a verified `f02` container (missing,
            non-regular, or non-empty `.xflock-f02`, including legacy `f01` lock directories)
            or if entries other than `.xflock-f02` remain inside `lock_path`
            (`reason="not_empty"`).
        PermissionError: On POSIX permission failure.
        OSError: On other filesystem errors.
    """
    path = _protocol._validate_lock_path(lock_path)
    try:
        try:
            st = _retry_delete_pending(functools.partial(_fs._lstat_dir_or_recheck_smb, path))
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno in _fs._NOFOLLOW_ERRNOS:
                raise NotADirectoryError(
                    errno.ENOTDIR, "lock path is a symlink", str(path)
                ) from exc
            raise
        if _fs._is_symlink_or_reparse_point(st):
            raise NotADirectoryError(
                errno.ENOTDIR, "lock path is a symlink or reparse point", str(path)
            )

        if not _check_marker_regular(path):
            # Classify unmarked directory cleanly (never mutating it).
            try:
                entries = _retry_delete_pending(functools.partial(os.listdir, path))
            except FileNotFoundError:
                return False
            owner_matches = [
                (name, m.group(1))
                for name in entries
                if (m := _protocol._OWNER_FILE_RE.fullmatch(name)) is not None
            ]
            shown = sorted(_protocol._sanitize_display_name(n) for n in entries)[
                : _protocol._MAX_INSPECT_FOREIGN_ENTRIES
            ]
            if owner_matches:
                rec_token = _verified_regular_owner_token(path, owner_matches, allow_retry=False)
                assert rec_token != "retry"
                raise InvalidLockContainerError(
                    f"cannot clean {path}: directory uses legacy xflock f01 format "
                    f"(missing {_protocol._MARKER_FILE_NAME} marker)",
                    lock_path=path,
                    reason="legacy_f01_lock",
                    record_token=rec_token,
                    entries=shown,
                )
            raise InvalidLockContainerError(
                f"cannot clean {path}: directory is not a verified xflock f02 container "
                f"(missing {_protocol._MARKER_FILE_NAME} marker)",
                lock_path=path,
                reason="not_a_lock",
                entries=shown,
            )

        try:
            entries = _retry_delete_pending(functools.partial(os.listdir, path))
        except FileNotFoundError:
            return False
        if entries != [_protocol._MARKER_FILE_NAME]:
            if _protocol._MARKER_FILE_NAME not in entries:
                raise InvalidLockContainerError(
                    f"cannot clean {path}: missing {_protocol._MARKER_FILE_NAME} marker",
                    lock_path=path,
                    reason="not_a_lock",
                    entries=sorted(_protocol._sanitize_display_name(n) for n in entries)[
                        : _protocol._MAX_INSPECT_FOREIGN_ENTRIES
                    ],
                )
            others = sorted(
                _protocol._sanitize_display_name(n)
                for n in entries
                if n != _protocol._MARKER_FILE_NAME
            )
            capped = others[: _protocol._MAX_INSPECT_FOREIGN_ENTRIES]
            listed = ", ".join(repr(n) for n in capped[:10])
            if len(others) > 10:
                listed += f" (+{len(others) - 10} more)"
            raise InvalidLockContainerError(
                f"cannot clean lock container {path}: directory contains entries other than "
                f"{_protocol._MARKER_FILE_NAME} ({listed})",
                lock_path=path,
                reason="not_empty",
                entries=capped,
            )

        with contextlib.suppress(FileNotFoundError):
            _fs._retry_win_permission(functools.partial(os.unlink, _protocol._marker_file(path)))
        try:
            _fs._retry_win_permission(functools.partial(os.rmdir, path))
        except FileNotFoundError:
            return True
        except OSError as exc:
            # Best-effort restore `.xflock-f02` so a failed rmdir never strands an unmarked dir.
            with contextlib.suppress(OSError):
                _create_empty_exclusive_file(_protocol._marker_file(path))
            is_not_empty = (
                exc.errno in {errno.ENOTEMPTY, errno.EEXIST}
                or getattr(exc, "winerror", None) == _fs._WIN_ERROR_DIR_NOT_EMPTY
            )
            if is_not_empty:
                rem: list[str] = []
                with contextlib.suppress(OSError):
                    rem = sorted(
                        _protocol._sanitize_display_name(n)
                        for n in _fs._retry_eintr(os.listdir, path)
                        if n != _protocol._MARKER_FILE_NAME
                    )[: _protocol._MAX_INSPECT_FOREIGN_ENTRIES]
                raise InvalidLockContainerError(
                    f"cannot clean lock container {path}: directory became non-empty during "
                    f"cleanup",
                    lock_path=path,
                    reason="not_empty",
                    entries=rem,
                ) from exc
            raise
        return True
    except PermissionError as exc:
        if sys.platform == "win32":
            raise
        raise _with_cross_user_hint(exc, f"cannot clean lock {path}") from exc


def _raise_if_legacy_f01_release_target(path: Path, token: str) -> None:
    """
    On a `release_xflock()` miss (`False`), check via `lstat` only (zero `listdir`, safe on
    Linux SMB) whether `<lock>/owner-<token>.json` is a legacy `f01` lock without `.xflock-f02`.
    """
    try:
        _fs._retry_eintr(os.lstat, _protocol._marker_file(path))
        return
    except FileNotFoundError:
        pass
    except OSError:
        return
    owner_name = _protocol._owner_filename(token)
    try:
        ost = _fs._retry_eintr(os.lstat, path / owner_name)
    except OSError:
        return
    if not _fs._is_symlink_or_reparse_point(ost) and stat.S_ISREG(ost.st_mode):
        raise InvalidLockContainerError(
            f"cannot release legacy xflock f01 lock {path} with xflock f02 ({owner_name}): "
            f"stop every v0.1/v0.2 (f01) caller on this lock, release the legacy lock with "
            f"v0.2 (or remove the stopped legacy lock and its sibling .locktmp directory), "
            f"upgrade to xflock f02, and retry",
            lock_path=path,
            reason="legacy_f01_lock",
            record_token=token,
            entries=(owner_name,),
        )


def release_xflock(lock_path: str | os.PathLike[str], *, token: str) -> bool:
    """
    Release the acquisition of `lock_path` identified by `token`.

    Use this for deliberate cross-process operator recovery after confirming out of band
    that the holder process named in `<lock_path>/held/owner-<token>.json` (or
    `LockTimeoutError.holder_token`) is no longer running. Always pass the token of the
    holder you verified—never a freshly re-read token.

    Moves `owner-<token>.json` out to `<lock_path>/retire-<attempt_id>.json` (or unlinks
    it in place if that fails with `ENOSPC` or `EDQUOT`), removes `<lock_path>/held` if
    empty, and unlinks the receipt. Stale, duplicate, or wrong-token calls return
    `False` without touching any successor. If `<lock_path>` holds a legacy `f01`
    `<lock_path>/owner-<token>.json` without `.xflock-f02`, raises
    `InvalidLockContainerError(reason="legacy_f01_lock")` instead of returning `False`.
    If unexpected foreign entries remain inside `<lock_path>/held`, `owner-<token>.json`
    is still retired cleanly before raising `ForeignEntriesLeftoverError` listing the
    leftovers. Full specification:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md

    Args:
        lock_path: Directory lock path to release.
        token: The acquisition token to release (required).

    Returns:
        `True` if this call retired `token`; `False` if `lock_path` no longer held it.

    Raises:
        LockNameError: If `lock_path` fails `XF-NAM-02` or `XF-NAM-04`
            (subclass of both `XfLockError` and `ValueError`).
        ValueError: If `token` fails the token grammar.
        NotADirectoryError: If `lock_path` or `<lock_path>/held` is a symlink, reparse
            point, or non-directory.
        InvalidLockContainerError: If `lock_path` holds a legacy `f01` record for `token`.
        PermissionError: On POSIX permission failure after bounded retry.
        ForeignEntriesLeftoverError: If `token` was retired, but foreign entries kept
            `<lock_path>/held` from being removed.
        OSError: On other filesystem failures or unexpected content.
    """
    path = _protocol._validate_lock_path(lock_path)
    if not _protocol._is_valid_token(token):
        raise ValueError(f"invalid lock token: {token!r}")
    released = _release_checked(path, token=token)
    if not released:
        _raise_if_legacy_f01_release_target(path, token)
    return released


def _release_by_token_hint(lease: XfLock) -> str:
    return (
        f"if the lock remains held, release it with "
        f"release_xflock({str(lease.lock_path)!r}, token={lease.token!r})"
    )


def _exit_lock_context(
    lease: XfLock,
    body_exc: BaseException | None,
    *,
    on_foreign_entries: ForeignEntriesPolicy = "raise",
) -> None:
    """Shared context-exit release handler for `xflock()` and `XfLock.__exit__()`."""
    if body_exc is not None:
        try:
            released = lease._release_for_context_exit(on_foreign_entries="raise")  # pyright: ignore[reportPrivateUsage]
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
        return

    try:
        released = lease._release_for_context_exit(on_foreign_entries=on_foreign_entries)  # pyright: ignore[reportPrivateUsage]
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


@contextlib.contextmanager
def xflock(
    lock_path: str | os.PathLike[str],
    *,
    timeout: float | None = DEFAULT_LOCK_TIMEOUT_S,
    poll_interval: float = DEFAULT_LOCK_POLL_INTERVAL_S,
    reclaim_dead: bool = True,
    make_parents: bool = False,
    fsync: bool = True,
    private: bool = False,
    on_foreign_entries: ForeignEntriesPolicy = "raise",
    cancel_event: threading.Event | None = None,
    on_contention: Callable[[LockInfo], None] | None = None,
) -> Generator[XfLock, None, None]:
    """
    Hold an exclusive advisory directory lock at `lock_path` for the `with` block.

    Built for everyday lower-bandwidth cross-process file locking in CLIs, developer
    tools, and coding-agent apps across local disks (including inside VMs and containers),
    SMB, FAT/exFAT, and default-option NFSv3/v4; for hot local
    state, prefer SQLite (WAL mode) or a transactional database. Yields an `XfLock`
    (`lock_path`, `token`, `released`, `release()`, `assert_owned()`,
    `is_acquiring_process()`); calling `release()` early inside the
    block (or from a same-thread signal handler) ends the critical section cleanly without
    a duplicate release or spurious `LockLostError` on block exit. A forked child skips
    release on block unwind, leaving the parent's lock intact. If the `with` body raises
    and release also fails with `OSError`, the body's exception propagates with a recovery
    note attached via `add_note()`. Full specification:
    https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md

    Args:
        lock_path: Target directory path representing the mutex.
        timeout: Maximum seconds to wait in the contention loop before raising
            `LockTimeoutError`, or `None` to wait indefinitely.
        poll_interval: Mean seconds to sleep between contention retries.
        reclaim_dead: Whether to automatically reclaim proven-dead local holders
            (default `True`). Pass `False` for operator-only mode, or whenever Windows
            VM clones without `sysprep` or live RAM-snapshot-cloned VMs / `CRIU` restores
            share a mount without unique machine IDs (or hostnames).
        make_parents: Whether to create missing parent directories (default `False`).
        fsync: Whether to flush staged files/directories before committing (default
            `True` for ext4 power-cut safety; pass `False` to opt out in try-lock loops).
        private: When `True`, create newly created directories (`0o700`) and protocol
            files (`0o600`) with owner-only permissions on POSIX (no-op on Windows).
        on_foreign_entries: How to handle `ForeignEntriesLeftoverError` on normal exit
            (`"raise"` default, or `"warn"` to log a warning and continue since the
            critical section succeeded and the owner token was retired).
        cancel_event: Optional `threading.Event` for cooperative acquisition cancellation.
        on_contention: Optional callback invoked at most once with a `LockInfo` snapshot
            right before the first contention sleep (reuses the waiter's lightweight
            inspection with zero extra disk I/O; call `inspect_xflock()` for the full
            invalid-container breakdown).

    Raises:
        LockNameError: If `lock_path` fails `XF-NAM-02` / `XF-NAM-04` validation.
        ValueError: On invalid `timeout`, `poll_interval`, or `on_foreign_entries`.
        TypeError: If `on_contention` is neither `None` nor callable.
        LockCancelledError: If `cancel_event` is set before acquisition returns.
        FileNotFoundError: If `<parent>` is missing and `make_parents=False`.
        NotADirectoryError: If `lock_path` or `<lock_path>/held` is a symlink, NTFS
            junction/reparse point, or regular file.
        InvalidLockContainerError: If `lock_path` is a legacy `f01` lock directory, a
            non-empty unrelated directory without `.xflock-f02`, or has a non-regular or
            non-empty `.xflock-f02`.
        LockTimeoutError: If acquisition times out.
        LockLostError: On normal exit if the lock was lost externally.
        ForeignEntriesLeftoverError: On normal exit with `on_foreign_entries="raise"` if
            the lock was released, but foreign entries kept `<lock_path>/held` from being
            removed.
        OSError: On other filesystem errors during acquisition or normal-exit release. A
            release error carries the same recovery note.
    """
    _validate_on_foreign_entries(on_foreign_entries)
    lease = acquire_xflock(
        lock_path,
        timeout=timeout,
        poll_interval=poll_interval,
        reclaim_dead=reclaim_dead,
        make_parents=make_parents,
        fsync=fsync,
        private=private,
        cancel_event=cancel_event,
        on_contention=on_contention,
    )
    try:
        yield lease
    except BaseException as body_exc:
        _exit_lock_context(lease, body_exc, on_foreign_entries="raise")
        raise
    _exit_lock_context(lease, None, on_foreign_entries=on_foreign_entries)
