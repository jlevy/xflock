"""
Layer 0 (`xflock` wire protocol): public types/constants, token grammar, and record validation.

Zero internal `xflock` imports and zero `ctypes` imports.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shlex
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

__all__ = (
    "DEFAULT_LOCK_POLL_INTERVAL_S",
    "DEFAULT_LOCK_TIMEOUT_S",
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
    "XfLockError",
    "format_release_command",
    "is_valid_lock_name",
    "_MAX_INSPECT_FOREIGN_ENTRIES",
    "_lock_owner_from_record",
    "_sanitize_display_name",
    "_CLEAN_ENTRY_RE",
    "_CROSS_USER_HINT",
    "_EARLIER_BOOT_MARGIN_S",
    "_GENERIC_HOST_NAMES",
    "_HELD_DIR_NAME",
    "_INIT_ENTRY_RE",
    "_INITIAL_PIDNS",
    "_LINUX_FUSE_FS_MAGIC",
    "_LINUX_LOCAL_FSTYPES",
    "_LINUX_LOCAL_FS_MAGICS",
    "_LINUX_MACHINE_ID_RE",
    "_LINUX_SMB_FS_MAGICS",
    "_LocalLivenessScope",
    "_LockInspection",
    "_MACHINE_ID_HEX_CHARS",
    "_MACHINE_ID_HMAC_MESSAGE",
    "_MACOS_LOCAL_FS_TYPES",
    "_MACOS_MNT_LOCAL",
    "_MARKER_FILE_NAME",
    "_MAX_OWNER_BYTES",
    "_MAX_POSIX_PID",
    "_MAX_RECORD_INT",
    "_MAX_WIN_PID",
    "_MIN_RECORD_FORMAT_NUM",
    "_OWNER_FILE_RE",
    "_PidIdentityVerdict",
    "_PlatformOS",
    "_REFERENCE_URL",
    "_RETIRE_ENTRY_RE",
    "_SIDECAR_RETENTION_S",
    "_STAGE_ENTRY_RE",
    "_START_TOLERANCE_MS",
    "_TIMENS_UNSUPPORTED",
    "_UNSUPPORTED_FORMAT_DETAIL",
    "_anchor_lock_path",
    "_evaluate_earlier_boot",
    "_evaluate_liveness_scope",
    "_evaluate_pid_probe",
    "_format_macos_machine_id",
    "_hash_machine_id",
    "_held_dir",
    "_is_linux_local_fs",
    "_is_macos_local_fs",
    "_is_valid_lock_name",
    "_is_valid_token",
    "_marker_file",
    "_mountinfo_covers_path",
    "_new_lock_token",
    "_normalize_boot_id",
    "_normalize_linux_machine_id",
    "_normalize_windows_machine_id",
    "_nstgid_names_only",
    "_owner_filename",
    "_parse_linux_btime",
    "_parse_linux_fdinfo_mnt_id",
    "_parse_linux_mountinfo_fstype",
    "_parse_linux_proc_stat",
    "_parse_owner_record",
    "_parse_owner_record_with_detail",
    "_parse_token_timestamp_utc",
    "_quote_windows_cli_arg",
    "_serialize_owner_record",
    "_unescape_mountinfo_path",
    "_validate_lock_path",
    "_validate_timing",
    "_win_split_root",
)

DEFAULT_LOCK_TIMEOUT_S: float = 30.0
"""Default maximum seconds to wait for lock acquisition before raising `LockTimeoutError`."""

DEFAULT_LOCK_POLL_INTERVAL_S: float = 0.05
"""Default seconds to sleep between contention retries."""

LOCK_OWNER_FILE_PREFIX: str = "owner-"
"""Filename prefix of the token-named owner record `<lock>/held/owner-<token>.json`."""

_SIDECAR_RETENTION_S = 3600.0
"""How old an entry of `<lock>/` must be before the holder of the lock prunes it."""

_RECORD_FORMAT = "f02"
_RECORD_FORMAT_NUM = 2
_MIN_RECORD_FORMAT_NUM = 2
_HELD_DIR_NAME = "held"
_MARKER_FILE_NAME = ".xflock-f02"
_RECORD_FORMAT_RE = re.compile(r"f(0[1-9]|[1-9][0-9]{1,3})")
_LOCK_NAME_RE = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,127}(?<!\.)")
_WINDOWS_DEVICE_RE = re.compile(r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|\Z)")
# One pattern per text field of a record. A value that is unknown is `null`.
_HOST_RE = re.compile(r"[A-Za-z0-9._-]{1,255}")
_RECORD_TEXT_FIELDS: dict[str, re.Pattern[str]] = {
    "host": _HOST_RE,
    "machine_id": re.compile(r"[0-9a-f]{32}"),
    "boot_id": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    "pidns": re.compile(r"pid:\[[0-9]{1,10}\]"),
    "timens": re.compile(r"time:\[[0-9]{1,10}\]"),
}
_MAX_RECORD_INT = 2**53 - 1
# The grammar of a record in every version (`XF-JSN-01`), on its bytes: a flat object whose values
# are strings of printable ASCII without `"` and `\`, integers without a sign, and `null`. A run of
# white space is always followed by a fixed token, so no input makes the match backtrack far.
_WS = rb"[ \t\n\r]*"
_STR = rb'"[ !#-\[\]-~]*"'
_MEMBER = _STR + _WS + b":" + _WS + b"(?:" + _STR + rb"|0|[1-9][0-9]{0,15}|null)" + _WS
_RECORD_RE = re.compile(
    _WS + rb"\{" + _WS + b"(?:" + _MEMBER + b"(?:," + _WS + _MEMBER + rb")*)?\}" + _WS
)

_UNSUPPORTED_FORMAT_DETAIL = "unsupported lock format"
_MAX_OWNER_BYTES = 4096

_BASE36_CHARS = "0123456789abcdefghijklmnopqrstuvwxyz"
_TOKEN_RAND_BITS = 96
_GENERATED_TOKEN_PAT = r"[0-9]{8}T[0-9]{6}Z-[0-9]{6}-[0-9a-z]{1,24}"
_GENERATED_TOKEN_RE = re.compile(rf"^{_GENERATED_TOKEN_PAT}$")
_OWNER_FILE_RE = re.compile(rf"^{re.escape(LOCK_OWNER_FILE_PREFIX)}({_GENERATED_TOKEN_PAT})\.json$")
_STAGE_ENTRY_RE = re.compile(rf"^stage-({_GENERATED_TOKEN_PAT})$")
_RETIRE_ENTRY_RE = re.compile(rf"^retire-({_GENERATED_TOKEN_PAT})\.json$")
_CLEAN_ENTRY_RE = re.compile(rf"^clean-({_GENERATED_TOKEN_PAT})$")
_INIT_ENTRY_RE = re.compile(rf"^\.init-({_GENERATED_TOKEN_PAT})$")

_CROSS_USER_HINT = (
    "every process sharing a lock must run as the same user, or share a group with "
    "umask 002 on a setgid, non-sticky directory"
)
_REFERENCE_URL = "https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md"

_MAX_POSIX_PID = 0x7FFF_FFFF
_MAX_WIN_PID = 0xFFFF_FFFF

# How far apart two readings of one start time may be, except on Linux, which counts exact ticks.
_START_TOLERANCE_MS = 1000
_EARLIER_BOOT_MARGIN_S = 60.0
# The grammar of `/proc` text is in "Text from `/proc`" in `conformance/fs-policy-matrix.md`.
_PROC_FIELD_RE = re.compile(r"[^ \t\n]+")
_PROC_NUMBER_RE = re.compile(r"0|[1-9][0-9]{0,15}")
# Generic node names shared by unrelated machines (never qualify for earlier-boot proof).
_GENERIC_HOST_NAMES = frozenset(
    {"localhost", "localhost.localdomain", "localhost6", "localhost6.localdomain6"}
)
# Fixed inode number for Linux's initial PID namespace (PROC_PID_INIT_INO / PID_NS_INIT_INO).
_INITIAL_PIDNS = f"pid:[{0xEFFFFFFC}]"
# Sentinel returned by `_local_timens()` when Linux reports ENOENT (kernel < 5.6, no timens).
_TIMENS_UNSUPPORTED = ""

# Keyed machine_id derivation (HMAC-SHA256 truncated to 32 lowercase hex digits).
_MACHINE_ID_HMAC_MESSAGE = b"xflock machine_id"
_MACHINE_ID_HEX_CHARS = 32
_LINUX_MACHINE_ID_RE = re.compile(rb"^[0-9a-f]{32}$")

# Strict allow-lists of verified local, non-shared filesystems for earlier-boot reclaim (Rule 6.2).
_LINUX_LOCAL_FS_MAGICS: frozenset[int] = frozenset(
    {
        0xEF53,  # ext2 / ext3 / ext4
        0x58465342,  # xfs
        0x9123683E,  # btrfs
        0x01021994,  # tmpfs
        0x2FC12FC1,  # zfs
        0xF2F52010,  # f2fs
        0xCA451A4E,  # bcachefs
        0x52654973,  # reiserfs
        0x3153464A,  # jfs
        0x3434,  # nilfs2
        0x42535041,  # apfs
    }
)
_LINUX_LOCAL_FSTYPES: frozenset[str] = frozenset(
    {
        "ext2",
        "ext3",
        "ext4",
        "xfs",
        "btrfs",
        "tmpfs",
        "zfs",
        "f2fs",
        "bcachefs",
        "reiserfs",
        "jfs",
        "nilfs2",
        "apfs",
    }
)
_LINUX_SMB_FS_MAGICS: frozenset[int] = frozenset(
    {
        0x517B,  # SMB_SUPER_MAGIC
        0xFF534D42,  # CIFS_SUPER_MAGIC
        0xFE534D42,  # SMB2_SUPER_MAGIC
    }
)
_LINUX_FUSE_FS_MAGIC = 0x65735546  # FUSE_SUPER_MAGIC, also of virtiofs
_MACOS_MNT_LOCAL = 0x0000_1000
_MACOS_LOCAL_FS_TYPES: frozenset[bytes] = frozenset(
    {b"apfs", b"hfs", b"ufs", b"msdos", b"exfat", b"tmpfs"}
)
# An absolute Windows path, written with `\`. A `:` may only follow the letter of the drive, and a
# path that starts with `\\.\` names a device.
_WIN_PATH_RE = re.compile(r"(?:(?:\\\\\?\\)?[A-Za-z]:\\|\\\\(?!\\*\.\\))[^:]*")
_MOUNTINFO_OCTAL_RE = re.compile(r"\\([0-7]{3})")

_PlatformOS = Literal["linux", "darwin", "win32", "other"]
_PidIdentityVerdict = Literal["verified", "unverified", "dead"] | None


LockHolderState = Literal["running", "contended", "unknown", "dead", "invalid"]
"""Diagnostic state of the lock path reported on `LockTimeoutError.holder_state`."""

LockStatus = Literal["unlocked", "empty", "locked", "unlisted", "contended", "invalid"]
"""Structural state of `<lock>` returned by `inspect_xflock()`."""

LockOwnerLiveness = Literal["running", "dead", "unknown"]
"""Evaluated Rule 6 liveness of a parsed owner record returned by `inspect_xflock()`."""

LockContainerInvalidReason = Literal["legacy_f01_lock", "not_a_lock", "not_empty"]
"""Machine-readable cause on `InvalidLockContainerError.reason`."""

ForeignEntriesPolicy = Literal["raise", "warn"]
"""Policy for `ForeignEntriesLeftoverError` on `XfLock.release()` and `xflock()` exit."""

LockInvalidReason = Literal[
    "foreign_entries",
    "unsupported_format",
    "unreadable_record",
    "multiple_owners",
    "not_a_lock",
    "legacy_f01_lock",
]
"""Machine-readable cause when `inspect_xflock()` reports `status == "invalid"`."""

_MAX_INSPECT_FOREIGN_ENTRIES = 64


class XfLockError(Exception):
    """
    Base class for `xflock` protocol errors.

    Operational OS/filesystem errors (`FileNotFoundError`, `NotADirectoryError`,
    `PermissionError`, `OSError`) and invalid-input errors (`ValueError`) remain
    standard Python exceptions; catch `(XfLockError, OSError)` when handling both.

    Attributes:
        lock_path: The absolute lock path involved in the error.
    """

    def __init__(self, message: str, *, lock_path: Path):
        super().__init__(message)
        self.lock_path: Path = lock_path

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(type(self), lock_path=self.lock_path)
        return rebuild, self.args, self.__dict__


class LockNameError(XfLockError, ValueError):  # pyright: ignore[reportUnsafeMultipleInheritance]
    """
    Raised when a lock path or final lock filename fails `XF-NAM-02` / `XF-NAM-04`
    validation (invalid characters, leading `-`, trailing `.`, length > 128, Windows
    device name such as `NUL`, or unsupported drive-relative / device Windows path).

    Inherits from both `XfLockError` and `ValueError` (cooperatively calling
    `super().__init__(message)` -> `ValueError.__init__(message)`) so callers using
    either `except XfLockError:` or `except ValueError:` catch invalid lock names
    uniformly.

    Attributes:
        lock_path: Best-effort `Path` constructed from the rejected raw input string
            (unvalidated and not anchored).
    """


class LockTimeoutError(XfLockError):
    """
    Raised when a lock cannot be acquired within the requested timeout.

    Inherits from `XfLockError` (not `OSError`/`TimeoutError`) so internal
    `except OSError:` handlers around filesystem calls never swallow a lock timeout.

    Attributes:
        lock_path: The absolute lock path that could not be acquired.
        holder_token: The token of the valid lock record observed at timeout, or `None`
            if the lock path was absent, empty, unexpected, or unreadable due to an I/O error,
            and always on a Linux SMB mount.
        holder_state: One of `"running"`, `"contended"`, `"unknown"`, `"dead"`, or
            `"invalid"`, so callers can choose between retrying and escalating without
            parsing the message. Inspection I/O errors (`EMFILE`, `EIO`, `EACCES`, etc.)
            report `"unknown"`, never `"invalid"`.
        holder_owner: Parsed `LockOwner` snapshot of the valid holder observed at timeout,
            or `None` when no valid owner record was observed (including on Linux SMB).
    """

    def __init__(
        self,
        message: str,
        *,
        lock_path: Path,
        holder_token: str | None = None,
        holder_state: LockHolderState = "unknown",
        holder_owner: LockOwner | None = None,
    ):
        super().__init__(message, lock_path=lock_path)
        self.holder_token: str | None = holder_token
        self.holder_state: LockHolderState = holder_state
        self.holder_owner: LockOwner | None = holder_owner

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(
            type(self),
            lock_path=self.lock_path,
            holder_token=self.holder_token,
            holder_state=self.holder_state,
            holder_owner=self.holder_owner,
        )
        return rebuild, self.args, self.__dict__


class LockLostError(XfLockError):
    """
    Raised by `xflock()` on a normal exit from its `with` block when the lock was
    no longer held by this acquisition at release time.

    The critical section may not have been exclusive. When the block itself raised,
    the loss is logged as a warning instead so the original exception propagates.

    Repeated wrong answers from a network filesystem can also cause this error. The lock may
    then still be held: `release_xflock(exc.lock_path, token=exc.token)` is safe to call
    either way.

    Attributes:
        lock_path: The absolute lock path.
        token: The token of the acquisition that was lost.
    """

    def __init__(self, message: str, *, lock_path: Path, token: str):
        super().__init__(message, lock_path=lock_path)
        self.token: str = token

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(type(self), lock_path=self.lock_path, token=self.token)
        return rebuild, self.args, self.__dict__


class LockCancelledError(XfLockError):
    """
    Raised by `acquire_xflock()` / `xflock()` when `cancel_event` is set before the lock
    acquisition completes and returns.

    Any staged directory is cleaned up and any already-committed or unsettled token from
    this call is retired uninterruptibly before `LockCancelledError` propagates.

    Attributes:
        lock_path: The absolute lock path whose acquisition was cancelled.
    """


class ForeignEntriesLeftoverError(XfLockError):
    """
    Raised when a release retired the owner record, but entries that `xflock` did not create
    kept it from removing `<lock>/held`.

    This is a partial-success condition: the caller's critical section completed under mutual
    exclusion, the owner token is retired, and the handle is marked released. Nobody can
    acquire the lock until the listed entries inside `<lock>/held` are gone, and `xflock`
    never deletes them itself. Pass `on_foreign_entries="warn"` to `xflock()` or
    `XfLock.release()` to log a warning and continue instead of raising.

    Attributes:
        lock_path: The absolute lock path.
        token: The token whose owner record was retired.
        entries: The names left inside `<lock>/held`, sorted in Unicode scalar order.
    """

    def __init__(
        self,
        message: str,
        *,
        lock_path: Path,
        token: str,
        entries: Iterable[str],
    ):
        super().__init__(message, lock_path=lock_path)
        self.token: str = token
        self.entries: tuple[str, ...] = tuple(entries)

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(
            type(self), lock_path=self.lock_path, token=self.token, entries=self.entries
        )
        return rebuild, self.args, self.__dict__


class InvalidLockContainerError(XfLockError):
    """
    Raised when `<lock>/` is not a valid `f02` container (for example, a legacy `f01` lock
    holding `owner-<token>.json` directly in `<lock>/`, an accidental non-empty directory,
    a non-regular or non-empty `.xflock-f02` marker, or a non-idle container passed to
    `clean_xflock()`).

    Attributes:
        lock_path: The absolute lock path involved in the error.
        reason: `"legacy_f01_lock"`, `"not_a_lock"`, or `"not_empty"` (from `clean_xflock()`
            when entries other than `.xflock-f02` remain in `<lock>/`).
        record_token: Extracted filename token when `reason == "legacy_f01_lock"` and a
            sole `owner-<token>.json` was found, otherwise `None`.
        entries: Sorted unexpected or remaining entry names observed in `<lock>/` (capped at 64).
    """

    def __init__(
        self,
        message: str,
        *,
        lock_path: Path,
        reason: LockContainerInvalidReason,
        record_token: str | None = None,
        entries: Iterable[str] = (),
    ):
        super().__init__(message, lock_path=lock_path)
        self.reason: LockContainerInvalidReason = reason
        self.record_token: str | None = record_token
        self.entries: tuple[str, ...] = tuple(entries)

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(
            type(self),
            lock_path=self.lock_path,
            reason=self.reason,
            record_token=self.record_token,
            entries=self.entries,
        )
        return rebuild, self.args, self.__dict__


class LockWrongProcessError(XfLockError):
    """
    Raised when `XfLock.release()` is called from a process other than the acquiring process
    (for example, a forked child).

    Attributes:
        lock_path: The absolute lock path.
        token: The token of the handle.
        owner_pid: The PID that acquired the lock.
        current_pid: The PID that attempted to release it.
    """

    def __init__(
        self,
        message: str,
        *,
        lock_path: Path,
        token: str,
        owner_pid: int,
        current_pid: int,
    ):
        super().__init__(message, lock_path=lock_path)
        self.token: str = token
        self.owner_pid: int = owner_pid
        self.current_pid: int = current_pid

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(
            type(self),
            lock_path=self.lock_path,
            token=self.token,
            owner_pid=self.owner_pid,
            current_pid=self.current_pid,
        )
        return rebuild, self.args, self.__dict__


@dataclass(frozen=True, slots=True)
class LockOwner:
    """Parsed owner record snapshot returned inside `LockInfo.owner`."""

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
    """
    Read-only diagnostic snapshot of a lock path returned by `inspect_xflock()`.

    Attributes:
        lock_path: Anchored absolute lock path.
        status: One of `"unlocked"`, `"empty"`, `"locked"`, `"unlisted"`, `"contended"`,
            or `"invalid"`.
        holder_state: Rule 6 liveness (`"running"`, `"dead"`, `"unknown"`) when `owner`
            was parsed, otherwise `None`.
        invalid_reason: Structured reason when `status == "invalid"`, otherwise `None`.
        owner: Parsed `LockOwner` record when a sole valid `owner-<token>.json` exists
            (including `"foreign_entries"` dirty locks), otherwise `None`.
        record_token: Filename token when `<lock>/held` contains a sole regular
            `owner-<token>.json`—even if unreadable or an unsupported format (`f01`,
            `f03+`)—or when an unmarked legacy `f01` directory contains a sole regular
            `owner-<token>.json` (`invalid_reason == "legacy_f01_lock"`). Note that a
            `legacy_f01_lock` token lives in `<lock>/` rather than `<lock>/held` and cannot
            be retired by `f02` `release_xflock()`. `None` for symlinks, FIFOs, multiple
            owners, or non-lock directories.
        foreign_entries: Sorted non-owner entry names (Unicode scalar order, capped at 64).
        detail: Optional human-readable diagnostic detail.
    """

    lock_path: Path
    status: LockStatus
    holder_state: LockOwnerLiveness | None = None
    invalid_reason: LockInvalidReason | None = None
    owner: LockOwner | None = None
    record_token: str | None = None
    foreign_entries: tuple[str, ...] = ()
    detail: str | None = None

    @property
    def token(self) -> str | None:
        """Verified owner token (`owner.token` when `owner` is parsed, otherwise `None`)."""
        return None if self.owner is None else self.owner.token

    def release_command(self) -> str | None:
        """
        Return a shell-quoted `xflock release` command for this snapshot when an operator
        release by token is safe and applicable, otherwise `None`.

        Returns a command only when `self.token` is present (`status == "locked"` or
        `invalid_reason == "foreign_entries"`), or when `invalid_reason == "unreadable_record"`
        with a regular `record_token`. Returns `None` for `"unsupported_format"` (where a newer
        version may own the lock) and `"legacy_f01_lock"` (whose `owner-*.json` sits in
        `<lock>/` rather than `<lock>/held` and cannot be retired by `f02` `release_xflock`).
        """
        if self.token is not None:
            return format_release_command(self.lock_path, token=self.token)
        if self.invalid_reason == "unreadable_record" and self.record_token is not None:
            return format_release_command(self.lock_path, token=self.record_token)
        return None


_WINDOWS_SHELL_META_RE = re.compile(r'[\s"&|<>^();,!%$\'`]')


def _quote_windows_cli_arg(arg: str) -> str:
    """
    Quote a CLI argument for Windows command lines (`cmd.exe` / PowerShell / CRT argv).

    Unlike `subprocess.list2cmdline`, which leaves shell metacharacters such as `&`, `|`, and `;`
    unquoted when no space is present, this always wraps arguments containing any whitespace or
    Windows shell metacharacter in double quotes using CRT backslash-escaping rules.
    """
    if not arg or _WINDOWS_SHELL_META_RE.search(arg) is not None:
        out = ['"']
        bs_count = 0
        for ch in arg:
            if ch == "\\":
                bs_count += 1
            elif ch == '"':
                out.append("\\" * (bs_count * 2 + 1))
                out.append('"')
                bs_count = 0
            else:
                if bs_count:
                    out.append("\\" * bs_count)
                    bs_count = 0
                out.append(ch)
        if bs_count:
            out.append("\\" * (bs_count * 2))
        out.append('"')
        return "".join(out)
    return arg


def format_release_command(lock_path: str | os.PathLike[str], *, token: str) -> str:
    """
    Format a shell-quoted operator recovery command:
    `xflock release --token <TOKEN> -- <LOCK_PATH>`.

    Validates `lock_path` (`XF-NAM-02` / `XF-NAM-04`, anchoring relative paths) and `token`
    (`XF-TOK-01`). Uses `shlex.join` on POSIX and metacharacter-aware double quoting on Windows
    (note: `cmd.exe` `%VAR%` and PowerShell `$var` expansion inside double quotes remain caller
    shell concerns).

    Raises:
        LockNameError: If `lock_path` fails `XF-NAM-02` or `XF-NAM-04`
            (subclass of both `XfLockError` and `ValueError`).
        ValueError: If `token` fails validation.
    """
    anchored = _validate_lock_path(lock_path)
    if not _is_valid_token(token):
        raise ValueError(f"invalid lock token: {token!r}")
    argv = ["xflock", "release", "--token", token, "--", str(anchored)]
    if os.name == "nt":
        return " ".join(_quote_windows_cli_arg(part) for part in argv)
    return shlex.join(argv)


def _lock_owner_from_record(rec: Mapping[str, Any]) -> LockOwner:
    return LockOwner(
        format=str(rec["xflock"]),
        token=str(rec["token"]),
        host=rec["host"],
        pid=int(rec["pid"]),
        machine_id=rec["machine_id"],
        boot_id=rec["boot_id"],
        pidns=rec["pidns"],
        timens=rec["timens"],
        start=rec["start"],
    )


def _sanitize_display_name(raw: str) -> str:
    """Replace any lone surrogates with U+FFFD so strings are valid Unicode."""
    try:
        raw.encode("utf-8")
        return raw
    except UnicodeEncodeError:
        if os.name != "nt":
            try:
                return os.fsencode(raw).decode("utf-8", errors="replace")
            except UnicodeEncodeError:
                pass
        return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in raw)


def _owner_filename(token: str) -> str:
    """Return the token-named owner record filename `owner-<token>.json`."""
    return f"{LOCK_OWNER_FILE_PREFIX}{token}.json"


def _held_dir(lock_path: Path) -> Path:
    """Return the active held-lock directory `<lock>/held`."""
    return lock_path / _HELD_DIR_NAME


def _marker_file(lock_path: Path) -> Path:
    """Return the immutable container marker path `<lock>/.xflock-f02`."""
    return lock_path / _MARKER_FILE_NAME


def _new_lock_token() -> str:
    """Return a UTC-timestamped base36 ID with 96 bits of entropy."""
    now = datetime.now(UTC)
    n = secrets.randbits(_TOKEN_RAND_BITS)
    if n == 0:
        b36 = "0"
    else:
        digits: list[str] = []
        while n > 0:
            n, rem = divmod(n, 36)
            digits.append(_BASE36_CHARS[rem])
        b36 = "".join(reversed(digits))
    return f"{now:%Y%m%dT%H%M%SZ}-{now.microsecond:06d}-{b36}"


def _parse_token_timestamp_utc(token: str) -> float | None:
    """Parse the UTC Unix timestamp embedded in a normative lock token, or `None`."""
    if not _is_valid_token(token):
        return None
    # Not `strptime()`: it imports a module on first use, and a lock operation must not import.
    year, month, day = int(token[:4]), int(token[4:6]), int(token[6:8])
    hour, minute, second = int(token[9:11]), int(token[11:13]), int(token[13:15])
    try:
        dt = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return None
    return dt.timestamp() + int(token[17:23]) / 1_000_000.0


#
# ---- Record Validation ----


def _is_valid_token(raw: object) -> bool:
    return isinstance(raw, str) and _GENERATED_TOKEN_RE.fullmatch(raw) is not None


def _is_valid_lock_name(raw: object) -> bool:
    """A small alphabet that means the same name on every system and server (`XF-NAM-02`)."""
    return (
        isinstance(raw, str)
        and _LOCK_NAME_RE.fullmatch(raw) is not None
        and _WINDOWS_DEVICE_RE.match(raw) is None
    )


def is_valid_lock_name(name: str) -> bool:
    """
    Return whether `name` is a valid final lock filename component under `XF-NAM-02`.

    Validates a single filename component (not a path; `/` and `\\` return `False`):
    1 to 128 ASCII letters, digits, `.`, `_`, or `-`, not starting with `-`, not ending
    with `.`, and whose stem before the first `.` is not a Windows device name
    (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
    """
    return _is_valid_lock_name(name)


def _win_split_root(path: str) -> tuple[str, str, str]:
    r"""
    Split a Windows path written with `\` into its drive or share, its root and the rest.

    A share without a name after it is all drive. The versions of Python do not agree on this in
    `ntpath` and `pathlib`.
    """
    if path.startswith("\\\\"):
        server = 8 if path[:8].upper() == "\\\\?\\UNC\\" else 2
        share = path.find("\\", server) + 1
        end = path.find("\\", share) if share else -1
        return (path, "", "") if end < 0 else (path[:end], "\\", path[end + 1 :])
    drive = path[:2] if path[1:2] == ":" and path[0] != "\\" else ""
    root = "\\" if path.startswith("\\", len(drive)) else ""
    return drive, root, path[len(drive + root) :]


def _invalid_lock_name(raw: str) -> LockNameError:
    return LockNameError(
        f"invalid lock path name: {raw!r} (the final component must be 1 to 128 ASCII letters, "
        f"digits, '_', '-' or '.', not start with '-', not end with '.', and not "
        f"be a Windows device name such as NUL)",
        lock_path=Path(raw),
    )


def _anchor_lock_path(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
    """
    Check the lock name in `raw` and anchor a relative path to `cwd()`, by the path rules of
    Windows if `win`, else of POSIX. Either set of rules can be evaluated on any host.

    `cwd` is not called for an absolute path, so that works in a deleted working directory.
    """
    text = raw.replace("/", "\\").rstrip("\\") if win else raw.rstrip("/")
    drive, root, rest = _win_split_root(text) if win else ("", "", text)
    name = rest[rest.rfind("\\" if win else "/") + 1 :]
    if not _is_valid_lock_name(name):
        raise _invalid_lock_name(raw)
    if not win:
        return text if text.startswith("/") else f"{cwd().rstrip('/')}/{text}"

    if bool(drive) != bool(root):
        # Such a path depends on the current drive, or on a working directory that Windows keeps
        # for each drive.
        raise LockNameError(
            f"unsupported lock path: {raw!r} (it is relative to a drive: pass an absolute path "
            f"with a drive, or a path relative to the working directory)",
            lock_path=Path(raw),
        )
    if not drive:
        base = cwd().replace("/", "\\").rstrip("\\")
        text = base + "\\" + re.sub(r"^(\.\\+)+", "", rest)
    if not _WIN_PATH_RE.fullmatch(text):
        raise LockNameError(
            f"unsupported lock path: {text!r} (it names a device, or has a ':' that does not follow "
            f"a drive letter from A to Z)",
            lock_path=Path(text),
        )
    return text


def _validate_lock_path(lock_path: str | os.PathLike[str]) -> Path:
    raw = os.fspath(lock_path)
    win = os.name == "nt"
    text = _anchor_lock_path(raw, cwd=os.getcwd, win=win)
    if win and text.startswith("\\\\"):
        # A repeated separator counts as one. `Path` does that only below the share. Before and in
        # the share it keeps them, or, in Python 3.11, loses the server.
        text = "\\\\" + re.sub(r"\\+", r"\\", text[2:].lstrip("\\"))
    path = Path(text)
    if not path.name:
        raise _invalid_lock_name(raw)
    return path


def _validate_timing(timeout: float | None, poll_interval: float) -> None:
    if timeout is not None and (
        isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout < 0
        or timeout > threading.TIMEOUT_MAX
    ):
        raise ValueError(
            f"timeout must be None or a finite non-negative number <= {threading.TIMEOUT_MAX}, "
            f"got {timeout!r}"
        )
    if (
        isinstance(poll_interval, bool)
        or not math.isfinite(poll_interval)
        or poll_interval < 0
        or poll_interval > threading.TIMEOUT_MAX
    ):
        raise ValueError(
            f"poll_interval must be a finite non-negative number <= {threading.TIMEOUT_MAX}, "
            f"got {poll_interval!r}"
        )


def _parse_record_format(raw: object) -> int | None:
    """Parse a canonical `xflock` format identifier (`^f(0[1-9]|[1-9][0-9]{1,3})$`)."""
    if not isinstance(raw, str):
        return None
    m = _RECORD_FORMAT_RE.fullmatch(raw)
    return None if m is None else int(m.group(1))


def _parse_owner_record_with_detail(
    raw: bytes,
    *,
    filename: str = "owner record",
    filename_token: str | None = None,
) -> tuple[dict[str, Any] | None, str]:
    """
    Read an owner record: the grammar of every version, the standard JSON parser, and then one
    check per member.

    Return the record, or `None` and the reason. Anything but a record of a known version is
    unreadable, and its lock counts as held.
    """
    unreadable = None, f"unreadable {filename}"
    if len(raw) > _MAX_OWNER_BYTES or not _RECORD_RE.fullmatch(raw):
        return unreadable
    rec: dict[str, Any] = json.loads(raw)
    if any(type(value) is int and value > _MAX_RECORD_INT for value in rec.values()):
        return unreadable
    raw_format = rec.get("xflock")
    ver = _parse_record_format(raw_format)
    if ver is None:
        return unreadable
    if ver < _MIN_RECORD_FORMAT_NUM or ver > _RECORD_FORMAT_NUM:
        return None, f"{_UNSUPPORTED_FORMAT_DETAIL}: {raw_format}"
    token, pid, start = rec.get("token"), rec.get("pid"), rec.get("start", False)
    if (
        not _is_valid_token(token)
        or filename_token not in {None, token}
        or not (type(pid) is int and 1 <= pid <= _MAX_WIN_PID)
        or not (start is None or type(start) is int)
    ):
        return unreadable
    for key, pattern in _RECORD_TEXT_FIELDS.items():
        value = rec.get(key, False)
        if not (value is None or isinstance(value, str) and pattern.fullmatch(value)):
            return unreadable
    return rec, ""


def _parse_owner_record(raw: bytes, *, filename_token: str | None = None) -> dict[str, Any] | None:
    info, _detail = _parse_owner_record_with_detail(raw, filename_token=filename_token)
    return info


def _serialize_owner_record(token: str, owner: Mapping[str, object]) -> bytes:
    """Write an owner record. Text that does not fit its member is written as `null`."""
    rec: dict[str, object] = {"xflock": _RECORD_FORMAT, "token": token, **owner}
    for key, pattern in _RECORD_TEXT_FIELDS.items():
        value = rec[key]
        rec[key] = value if isinstance(value, str) and pattern.fullmatch(value) else None
    start = rec["start"]
    rec["start"] = start if type(start) is int and 0 <= start <= _MAX_RECORD_INT else None
    return json.dumps(rec, separators=(",", ":")).encode("ascii") + b"\n"


@dataclass(frozen=True)
class _LockInspection:
    # "unlisted": a directory on a Linux SMB mount, whose content is not known.
    kind: Literal["absent", "empty", "valid", "unlisted", "not_a_dir", "unexpected", "io_error"]
    mtime: float = 0.0
    info: dict[str, Any] | None = None
    owner_file: str | None = None
    detail: str = ""

    @property
    def token(self) -> str | None:
        """The token in the name of the record that was found."""
        m = _OWNER_FILE_RE.fullmatch(self.owner_file or "")
        return None if m is None else m.group(1)


#
# ---- Pure Machine-ID HMAC, `/proc` & Mountinfo Parsers, and Local-FS Classification ----


def _hash_machine_id(platform_id: bytes) -> str:
    """First 32 lowercase hex digits of HMAC-SHA256(platform_id, b'xflock machine_id')."""
    digest = hmac.digest(platform_id, _MACHINE_ID_HMAC_MESSAGE, hashlib.sha256)
    return digest.hex()[:_MACHINE_ID_HEX_CHARS]


def _normalize_linux_machine_id(raw: bytes) -> bytes | None:
    """Normalize Linux `/etc/machine-id` bytes; return `None` if malformed or all zeros."""
    value = raw.strip()
    if _LINUX_MACHINE_ID_RE.fullmatch(value) and value.strip(b"0"):
        return value
    return None


def _format_macos_machine_id(uuid_bytes: bytes) -> bytes | None:
    """Format 16-byte macOS `gethostuuid()` output as uppercase hyphenated ASCII UUID bytes."""
    if len(uuid_bytes) != 16 or not any(uuid_bytes):
        return None
    h = uuid_bytes.hex().upper()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}".encode("ascii")


def _normalize_windows_machine_id(raw: str) -> bytes | None:
    """
    Strip trailing NULs and surrounding ASCII whitespace from Windows `MachineGuid`; return
    `None` if nothing is left or if it is not valid Unicode (an unpaired surrogate).
    """
    stripped = raw.rstrip("\x00").strip(" \t\r\n\x0b\x0c")
    try:
        return stripped.encode("utf-8") or None
    except UnicodeEncodeError:
        return None


def _normalize_boot_id(raw: str) -> str | None:
    """Return a boot UUID in the form of a record, or `None` for anything else."""
    value = raw.strip().lower()
    return value if _RECORD_TEXT_FIELDS["boot_id"].fullmatch(value) else None


def _proc_fields(text: str) -> list[str]:
    """Split `/proc` text at spaces, tabs and LF only (`str.split()` has other separators too)."""
    return _PROC_FIELD_RE.findall(text)


def _proc_number(field: str) -> int | None:
    """Return the number that `field` spells as the kernel would, else `None`."""
    value = int(field) if _PROC_NUMBER_RE.fullmatch(field) else None
    return None if value is None or value > _MAX_RECORD_INT else value


def _nstgid_names_only(status: str, pid: int) -> bool | None:
    """Return whether `NStgid:` in `/proc/self/status` lists exactly `[str(pid)]`, else `None`."""
    for line in status.split("\n"):
        if line.startswith("NStgid:"):
            return _proc_fields(line) == ["NStgid:", str(pid)]
    return None


def _parse_linux_btime(proc_stat: str) -> int | None:
    """Extract `btime` Unix seconds from `/proc/stat` text (strict LF-only split)."""
    for line in proc_stat.split("\n"):
        if line.startswith("btime "):
            fields = _proc_fields(line)
            return _proc_number(fields[1]) if len(fields) > 1 else None
    return None


def _parse_linux_proc_stat(raw: str) -> tuple[bool, int | None] | None:
    """Parse `/proc/<pid>/stat` into `(alive, start)`, with the start in clock ticks."""
    rparen = raw.rfind(")")
    fields = _proc_fields(raw[rparen + 1 :])
    if rparen < 0 or len(fields) < 20:
        return None
    if fields[0] in {"X", "x"}:
        return False, None
    if fields[0] == "Z":
        # State `Z` describes the thread-group leader only; `num_threads > 1` is still alive.
        num_threads = _proc_number(fields[17])
        if num_threads is None:
            return None
        if num_threads <= 1:
            return False, None
    return True, _proc_number(fields[19])


def _unescape_mountinfo_path(raw: str) -> str:
    """Decode octal escapes (e.g. `\\040`) used in `/proc/self/mountinfo` mount points."""
    return _MOUNTINFO_OCTAL_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def _mountinfo_covers_path(mountinfo: str, target_posix: str) -> bool:
    """Return `True` if any mount point in `/proc/self/mountinfo` matches `target_posix`."""
    for line in mountinfo.split("\n"):
        if not line:
            continue
        fields = line.split(" ", 5)
        if len(fields) < 5:
            continue
        mp = fields[4]
        if mp == target_posix or _unescape_mountinfo_path(mp) == target_posix:
            return True
    return False


def _parse_linux_fdinfo_mnt_id(fdinfo: str) -> str | None:
    """Extract `mnt_id` from `/proc/self/fdinfo/<fd>` text (strict LF-only split)."""
    for line in fdinfo.split("\n"):
        key, colon, value = line.partition(":")
        if colon and key == "mnt_id":
            return value.strip(" \t") or None
    return None


def _parse_linux_mountinfo_fstype(mountinfo: str, mount_id: str) -> str | None:
    """Look up filesystem type for `mount_id` in `/proc/self/mountinfo` (strict LF-only split)."""
    if not mount_id:
        return None
    for line in mountinfo.split("\n"):
        # mount_id parent_id major:minor root mount_point options [opt...] - fstype source opts
        fields, _, source = line.partition(" - ")
        if fields.split(" ", 1)[0] == mount_id:
            return source.split(" ", 1)[0] or None
    return None


def _is_linux_local_fs(fs_magic: int | None, fstype: str | None) -> bool:
    """Return `True` iff both Linux `statfs` magic and `mountinfo` fstype are local-only."""
    return fs_magic in _LINUX_LOCAL_FS_MAGICS and fstype in _LINUX_LOCAL_FSTYPES


def _is_macos_local_fs(f_flags: int, raw_fstype: bytes) -> bool:
    """Return `True` iff macOS `statfs` flags include `MNT_LOCAL` and fstype is local-only."""
    if not (f_flags & _MACOS_MNT_LOCAL):
        return False
    fstype = raw_fstype.split(b"\x00", 1)[0].lower()
    return fstype in _MACOS_LOCAL_FS_TYPES


#
# ---- Two-Stage Lazy Pure Rule 6 Liveness Evaluator ----


@dataclass(frozen=True)
class _LocalLivenessScope:
    """Pure snapshot of local scope inputs for Stage 1 Rule 6 evaluation."""

    platform: _PlatformOS
    host: str
    machine_id: str | None
    pidns: str | None = None
    boot_id: str | None = None
    # Linux only: "time:[...]" | _TIMENS_UNSUPPORTED ("") on ENOENT | None on error/EACCES.
    timens: str | None = None


def _evaluate_liveness_scope(
    owner: Mapping[str, Any],
    local: _LocalLivenessScope,
    *,
    token_utc: float | None = None,
) -> Literal["unknown", "need_earlier_boot_check", "need_pid_probe"]:
    """
    Stage 1 pure Rule 6 scope evaluator (zero OS syscalls) for a record that a reader accepted.

    Decides whether `owner` fails closed (`"unknown"`), requires the verified-local-FS +
    boot-time check (`"need_earlier_boot_check"`), or qualifies for a local PID probe
    (`"need_pid_probe"`).
    """
    linux, windows = local.platform == "linux", local.platform == "win32"
    if (
        owner["host"] is None
        or owner["host"] != local.host
        or owner["machine_id"] != local.machine_id
        or owner["pidns"] != local.pidns
        or (linux and local.pidns is None)
        or (windows and local.machine_id is None)
    ):
        return "unknown"
    if windows:
        return "need_pid_probe"
    if owner["boot_id"] is None or local.boot_id is None:
        return "unknown"
    if owner["boot_id"] != local.boot_id:
        proof_is_possible = (
            local.machine_id is not None
            and local.host.lower() not in _GENERIC_HOST_NAMES
            and (not linux or local.pidns == _INITIAL_PIDNS)
            and token_utc is not None
        )
        return "need_earlier_boot_check" if proof_is_possible else "unknown"
    if linux and (local.timens is None or owner["timens"] != (local.timens or None)):
        return "unknown"
    return "need_pid_probe" if owner["pid"] <= _MAX_POSIX_PID else "unknown"


def _evaluate_earlier_boot(
    *,
    is_verified_local_fs: bool,
    boot_time_utc: float | None,
    token_utc: float | None,
) -> Literal["dead", "unknown"]:
    """Stage 2a pure Rule 6.2 decision after checking local FS and current boot time."""
    if not is_verified_local_fs or boot_time_utc is None or token_utc is None:
        return "unknown"
    return "dead" if token_utc < (boot_time_utc - _EARLIER_BOOT_MARGIN_S) else "unknown"


def _evaluate_pid_probe(
    platform: _PlatformOS,
    state: Literal["alive", "dead", "unknown"],
    *,
    actual_start: int | None,
    expected_start: int | None,
) -> _PidIdentityVerdict:
    """
    Stage 2b pure Rule 6.3 / 6.4 PID-identity classifier.

    Returns `"verified"` (alive and start time matched), `"unverified"` (alive without two start
    times to compare), `"dead"` (proven dead or PID reused), or `None` (`unknown`).
    """
    if state == "unknown":
        return None
    if state == "dead":
        return "dead"
    if expected_start is None or actual_start is None:
        return "unverified"
    if abs(expected_start - actual_start) <= (0 if platform == "linux" else _START_TOLERANCE_MS):
        return "verified"
    return "dead" if expected_start < actual_start else None
