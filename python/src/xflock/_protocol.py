"""
Layer 0 (`xflock/v1.0` wire protocol): public types/constants, token grammar, and record validation.

Zero internal `xflock` imports and zero `ctypes` imports.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

__all__ = (
    "DEFAULT_LOCK_POLL_INTERVAL_S",
    "DEFAULT_LOCK_TIMEOUT_S",
    "LOCK_FORMAT_VERSION",
    "LOCK_OWNER_FILE_PREFIX",
    "LockHolderState",
    "LockLostError",
    "LockTimeoutError",
    "_BOOT_FALLBACK_TOLERANCE_S",
    "_BOOT_PREFIX",
    "_CLEAN_ENTRY_RE",
    "_CREATE_TIME_TOLERANCE_S",
    "_CROSS_USER_HINT",
    "_EARLIER_BOOT_MARGIN_S",
    "_EXACT_BOOT_ID_RE",
    "_GENERIC_HOST_NAMES",
    "_INITIAL_PIDNS",
    "_LINUX_LOCAL_FSTYPES",
    "_LINUX_LOCAL_FS_MAGICS",
    "_LINUX_MACHINE_ID_RE",
    "_LINUX_SMB_FS_MAGICS",
    "_LivenessScopeDecision",
    "_LocalLivenessScope",
    "_LockInspection",
    "_MACHINE_ID_HEX_CHARS",
    "_MACHINE_ID_HMAC_MESSAGE",
    "_MACOS_LOCAL_FS_TYPES",
    "_MACOS_MNT_LOCAL",
    "_MAX_OWNER_BYTES",
    "_MAX_POSIX_PID",
    "_MAX_WIN_PID",
    "_OWNER_FILE_RE",
    "_PidIdentityVerdict",
    "_PidProbeOutcome",
    "_PlatformOS",
    "_REFERENCE_URL",
    "_RETIRE_ENTRY_RE",
    "_SIDECAR_RETENTION_S",
    "_STAGE_ENTRY_RE",
    "_TIMENS_UNSUPPORTED",
    "_UNSUPPORTED_FORMAT_DETAIL",
    "_anchor_lock_path",
    "_boot_ids_match",
    "_earlier_boot_preconditions_met",
    "_evaluate_earlier_boot",
    "_evaluate_liveness_scope",
    "_evaluate_pid_probe",
    "_format_macos_machine_id",
    "_hash_machine_id",
    "_is_exact_boot_id_for_os",
    "_is_linux_local_fs",
    "_is_macos_local_fs",
    "_is_host",
    "_is_valid_create_time",
    "_is_valid_lock_name",
    "_is_valid_pid_for_os",
    "_is_valid_token",
    "_locktmp_dir",
    "_mountinfo_covers_path",
    "_need_create_time_for_probe",
    "_new_lock_token",
    "_normalize_linux_machine_id",
    "_normalize_windows_machine_id",
    "_nstgid_names_only",
    "_owner_filename",
    "_owner_pid_probe_args",
    "_parse_linux_btime",
    "_parse_linux_fdinfo_mnt_id",
    "_parse_linux_mountinfo_fstype",
    "_parse_linux_proc_stat",
    "_parse_owner_record",
    "_parse_owner_record_with_detail",
    "_parse_token_timestamp_utc",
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
"""Filename prefix of the token-named owner record `<lock>/owner-<token>.json`."""

LOCK_FORMAT_VERSION: str = "xflock/v1.0"
"""Self-identifying wire format version for `owner-<token>.json` records (Spec v1.0)."""

_SIDECAR_RETENTION_S = 300.0
"""Minimum seconds to retain abandoned sidecars inside `.<name>.locktmp/` before pruning."""

_RECORD_VERSION = 1
_LOCK_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}(?<!\.)")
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

_LOCKTMP_SUFFIX = ".locktmp"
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

_CROSS_USER_HINT = (
    "every process sharing a lock must run as the same user, or share a group with "
    "umask 002 on a setgid, non-sticky parent directory"
)
_REFERENCE_URL = "https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md"

_MAX_POSIX_PID = 0x7FFF_FFFF
_MAX_WIN_PID = 0xFFFF_FFFF
_MAX_START_TICKS = 0xFFFF_FFFF_FFFF_FFFF

# Scoped process-liveness constants (Rule 6: Linux / macOS / Windows).
_CREATE_TIME_TOLERANCE_S = 1.0
_BOOT_FALLBACK_TOLERANCE_S = 5
_EARLIER_BOOT_MARGIN_S = 60.0
_BOOT_PREFIX = "boot:"
# At most 15 digits, so that every implementation can hold the value exactly in its native number.
_BOOT_SECONDS_RE = re.compile(r"0|[1-9][0-9]{0,14}")
# The grammar of `/proc` text is in "Text from `/proc`" in `conformance/fs-policy-matrix.md`.
_PROC_FIELD_RE = re.compile(r"[^ \t\n]+")
_PROC_NUMBER_RE = re.compile(r"0|[1-9][0-9]{0,19}")
# Case-insensitive hyphenated RFC 4122 UUID for exact kernel boot IDs (Linux / macOS).
_EXACT_BOOT_ID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
# Generic node names shared by unrelated machines (never qualify for earlier-boot proof).
_GENERIC_HOST_NAMES = frozenset(
    {"localhost", "localhost.localdomain", "localhost6", "localhost6.localdomain6", "(none)"}
)
# Fixed inode number for Linux's initial PID namespace (PROC_PID_INIT_INO / PID_NS_INIT_INO).
_INITIAL_PIDNS = f"pid:[{0xEFFFFFFC}]"
# Sentinel returned by `_local_timens()` when Linux reports ENOENT (kernel < 5.6, no timens).
_TIMENS_UNSUPPORTED = ""

# Keyed machine_id derivation (HMAC-SHA256 truncated to 32 lowercase hex digits).
_MACHINE_ID_HMAC_MESSAGE = b"xflock/v1.0 machine_id"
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


class LockTimeoutError(RuntimeError):
    """
    Raised when a lock cannot be acquired within the requested timeout.

    Inherits from `RuntimeError` rather than `OSError`/`TimeoutError` so internal
    `except OSError:` handlers around filesystem calls never swallow a lock timeout.

    Attributes:
        lock_path: The absolute lock path that could not be acquired.
        holder_token: The token of the valid lock record observed at timeout, or `None`
            if the lock path was absent, empty, unexpected, or unreadable due to an I/O error.
        holder_state: One of `"running"`, `"contended"`, `"unknown"`, `"dead"`, or
            `"invalid"`, so callers can choose between retrying and escalating without
            parsing the message. Inspection I/O errors (`EMFILE`, `EIO`, `EACCES`, etc.)
            report `"unknown"`, never `"invalid"`.
    """

    def __init__(
        self,
        message: str,
        *,
        lock_path: Path,
        holder_token: str | None = None,
        holder_state: LockHolderState = "unknown",
    ):
        super().__init__(message)
        self.lock_path: Path = lock_path
        self.holder_token: str | None = holder_token
        self.holder_state: LockHolderState = holder_state

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(
            type(self),
            lock_path=self.lock_path,
            holder_token=self.holder_token,
            holder_state=self.holder_state,
        )
        return rebuild, self.args, self.__dict__


class LockLostError(RuntimeError):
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
        super().__init__(message)
        self.lock_path: Path = lock_path
        self.token: str = token

    def __reduce__(self) -> tuple[object, ...]:
        rebuild = functools.partial(type(self), lock_path=self.lock_path, token=self.token)
        return rebuild, self.args, self.__dict__


def _owner_filename(token: str) -> str:
    """Return the token-named owner record filename `owner-<token>.json`."""
    return f"{LOCK_OWNER_FILE_PREFIX}{token}.json"


def _locktmp_dir(lock_path: Path) -> Path:
    return lock_path.parent / f".{lock_path.name}{_LOCKTMP_SUFFIX}"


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
# ---- Strict Record Validation (`xflock/v1.x`) ----


def _is_int(raw: object) -> bool:
    return isinstance(raw, int) and not isinstance(raw, bool)


def _is_host(raw: object) -> bool:
    """Whether `raw` is a node name that a record can hold."""
    return isinstance(raw, str) and _HOST_RE.fullmatch(raw) is not None


def _is_valid_create_time(raw: object) -> bool:
    """Process start time: finite number of Unix seconds `> 0` (bools excluded)."""
    return _is_int(raw) or isinstance(raw, float) and math.isfinite(raw) and raw > 0


def _is_valid_token(raw: object) -> bool:
    return isinstance(raw, str) and _GENERATED_TOKEN_RE.fullmatch(raw) is not None


def _is_valid_lock_name(raw: str) -> bool:
    """A small alphabet that means the same name on every system and server (`XF-NAM-02`)."""
    return _LOCK_NAME_RE.fullmatch(raw) is not None and _WINDOWS_DEVICE_RE.match(raw) is None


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


def _invalid_lock_name(raw: str) -> ValueError:
    return ValueError(
        f"invalid lock path name: {raw!r} (the final component must be 1 to 128 ASCII letters, "
        f"digits, '_', '-' or '.', not start with '-' or '.', not end with '.', and not be a "
        f"Windows device name such as NUL)"
    )


def _anchor_lock_path(raw: str, *, cwd: Callable[[], str], win: bool) -> str:
    """
    Check the lock name in `raw` and anchor a relative path to `cwd()`, by the path rules of
    Windows if `win`, else of POSIX. Either set of rules can be evaluated on any host.

    `cwd` is not called for an absolute path, so that works in a deleted working directory. The
    result is not absolute only for a Windows path relative to another drive (`D:app.lock`).
    """
    text = raw.replace("/", "\\").rstrip("\\") if win else raw.rstrip("/")
    drive, root, rest = _win_split_root(text) if win else ("", "", text)
    name = rest[rest.rfind("\\" if win else "/") + 1 :]
    if not _is_valid_lock_name(name):
        raise _invalid_lock_name(raw)
    if not win:
        return text if text.startswith("/") else f"{cwd().rstrip('/')}/{text}"

    # A path without a drive is checked as one on `C:`.
    if not _WIN_PATH_RE.fullmatch(f"{drive or 'C:'}\\{rest}"):
        raise ValueError(
            f"unsupported lock path: {raw!r} (it names a device, or has a ':' that does not follow "
            f"a drive letter from A to Z)"
        )
    if drive and root:
        return text
    base = cwd().replace("/", "\\")
    if not _WIN_PATH_RE.fullmatch(base):
        raise ValueError(
            f"unsupported lock path: {raw!r} (the working directory {base!r} is not an absolute "
            f"path on a share or on a drive with a letter from A to Z)"
        )
    cwd_drive, _, cwd_rest = _win_split_root(base.rstrip("\\"))
    if root:
        return f"{cwd_drive}\\{rest}"
    if drive.upper() not in {"", cwd_drive.upper()}:
        return text
    rest = re.sub(r"^(\.\\+)+", "", rest)
    return "\\".join(part for part in (cwd_drive, cwd_rest, rest) if part)


def _validate_lock_path(lock_path: str | os.PathLike[str]) -> Path:
    raw = os.fspath(lock_path)
    win = os.name == "nt"
    text = _anchor_lock_path(raw, cwd=os.getcwd, win=win)
    if win and text.startswith("\\\\"):
        # A repeated separator counts as one. `Path` does that only below the share. Before and in
        # the share it keeps them, or, in Python 3.11, loses the server.
        text = "\\\\" + re.sub(r"\\+", r"\\", text[2:].lstrip("\\"))
    path = Path(text)
    if not path.is_absolute():
        # Only Windows knows the working directory of another drive.
        path = Path(os.path.abspath(raw))
    if not path.name:
        raise _invalid_lock_name(raw)
    return path


def _validate_timing(timeout: float, poll_interval: float) -> None:
    if (
        isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout < 0
        or timeout > threading.TIMEOUT_MAX
    ):
        raise ValueError(
            f"timeout must be a finite non-negative number <= {threading.TIMEOUT_MAX}, "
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


def _on_linux() -> bool:
    return sys.platform.startswith("linux")


def _parse_owner_record_with_detail(
    raw: bytes,
    *,
    filename: str = "owner record",
    filename_token: str | None = None,
) -> tuple[dict[str, object] | None, str]:
    """
    Read an owner record: the standard JSON parser, then one check per field.

    Anything that is not a record of this version or an older one is unreadable, so the lock
    counts as held. `start` is the holder's start time in the unit of this system: clock ticks
    since boot on Linux, milliseconds since 1970 elsewhere.
    """
    try:
        rec = cast(object, json.loads(raw))
    except (ValueError, RecursionError):
        return None, f"invalid {filename}"
    if type(rec) is not dict:
        return None, f"invalid {filename}"
    rec = cast("dict[str, object]", rec)
    version = rec.get("xflock")
    if type(version) is not int or version < 1:
        return None, f"invalid {filename}"
    if version > _RECORD_VERSION:
        return None, f"{_UNSUPPORTED_FORMAT_DETAIL}: record version {version}"
    tok = rec.get("token")
    if not _is_valid_token(tok):
        return None, f"invalid token in {filename}"
    if filename_token is not None and tok != filename_token:
        return None, f"token mismatch in {filename}"
    owner: dict[str, object] = {}
    for key, pattern in _RECORD_TEXT_FIELDS.items():
        if key not in rec:
            return None, f"invalid owner in {filename}"
        value = rec[key]
        if value is not None and not (isinstance(value, str) and pattern.fullmatch(value)):
            return None, f"invalid owner in {filename}"
        owner[key] = value
    pid, start = rec.get("pid"), rec.get("start", False)
    if type(pid) is not int or not 1 <= pid <= _MAX_WIN_PID:
        return None, f"invalid owner in {filename}"
    if start is not None and not (type(start) is int and 0 <= start <= _MAX_RECORD_INT):
        return None, f"invalid owner in {filename}"
    owner["pid"] = pid
    linux = _on_linux()
    owner["start_ticks"] = start if linux else None
    owner["create_time"] = None if linux or start is None else start / 1000.0
    return {"xflock": version, "token": tok, "owner": owner}, ""


def _parse_owner_record(
    raw: bytes, *, filename_token: str | None = None
) -> dict[str, object] | None:
    info, _detail = _parse_owner_record_with_detail(raw, filename_token=filename_token)
    return info


def _serialize_owner_record(token: str, owner: Mapping[str, object]) -> bytes:
    """Write an owner record. A value that does not fit its field is written as `null`."""
    rec: dict[str, object] = {"xflock": _RECORD_VERSION, "token": token}
    for key, pattern in _RECORD_TEXT_FIELDS.items():
        value = owner.get(key)
        if key == "boot_id" and isinstance(value, str):
            value = value.lower()
        rec[key] = value if isinstance(value, str) and pattern.fullmatch(value) else None
        if key == "host":
            rec["pid"] = owner["pid"]
    ticks, created = owner.get("start_ticks"), owner.get("create_time")
    if _on_linux():
        start = ticks if _is_int(ticks) else None
    else:
        start = round(cast(float, created) * 1000) if _is_valid_create_time(created) else None
    rec["start"] = start if start is not None and 0 <= cast(int, start) <= _MAX_RECORD_INT else None
    return json.dumps(rec, separators=(",", ":")).encode("ascii") + b"\n"


@dataclass(frozen=True)
class _LockInspection:
    kind: Literal["absent", "empty", "valid", "unread", "not_a_dir", "unexpected", "io_error"]
    dev: int = 0
    ino: int = 0
    mtime: float = 0.0
    info: dict[str, object] | None = None
    owner_file: str | None = None
    detail: str = ""
    uid: int = -1
    gid: int = -1

    @property
    def token(self) -> str | None:
        raw = self.info.get("token") if self.info is not None else None
        return raw if isinstance(raw, str) else None

    @property
    def owner(self) -> dict[str, object] | None:
        owner = self.info.get("owner") if self.info is not None else None
        return cast("dict[str, object]", owner) if isinstance(owner, dict) else None


#
# ---- Pure Machine-ID HMAC, `/proc` & Mountinfo Parsers, and Local-FS Classification ----


def _hash_machine_id(platform_id: bytes) -> str:
    """First 32 lowercase hex digits of HMAC-SHA256(platform_id, b'xflock/v1.0 machine_id')."""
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


def _is_exact_boot_id_for_os(value: str, platform: _PlatformOS) -> bool:
    """Return `True` iff `value` is a case-insensitive RFC 4122 boot UUID on Linux or macOS."""
    if platform in {"linux", "darwin"}:
        return _EXACT_BOOT_ID_RE.fullmatch(value) is not None
    return False


def _parse_boot_seconds(digits: str) -> int | None:
    return int(digits) if _BOOT_SECONDS_RE.fullmatch(digits) else None


def _boot_fallback_seconds(boot_id: str) -> int | None:
    """Return `<seconds>` of a grammatical `boot:<seconds>` value, else `None`."""
    if not boot_id.startswith(_BOOT_PREFIX):
        return None
    return _parse_boot_seconds(boot_id[len(_BOOT_PREFIX) :])


def _boot_ids_match(recorded: str | None, current: str | None) -> bool:
    """
    Compare two boot IDs: identical strings, exact UUIDs ignoring case, or two
    `boot:<seconds>` values within ±5 s.
    """
    if recorded is None or current is None:
        return False
    if recorded == current:
        return True
    if _EXACT_BOOT_ID_RE.fullmatch(recorded) and _EXACT_BOOT_ID_RE.fullmatch(current):
        return recorded.lower() == current.lower()
    recorded_s, current_s = _boot_fallback_seconds(recorded), _boot_fallback_seconds(current)
    if recorded_s is None or current_s is None:
        return False
    return abs(recorded_s - current_s) <= _BOOT_FALLBACK_TOLERANCE_S


def _proc_fields(text: str) -> list[str]:
    """Split `/proc` text at spaces, tabs and LF only (`str.split()` has other separators too)."""
    return _PROC_FIELD_RE.findall(text)


def _proc_number(field: str) -> int | None:
    """Return the number that `field` spells as the kernel would, else `None`."""
    value = int(field) if _PROC_NUMBER_RE.fullmatch(field) else None
    return None if value is None or value > _MAX_START_TICKS else value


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
            return _parse_boot_seconds(fields[1]) if len(fields) > 1 else None
    return None


def _parse_linux_proc_stat(
    raw: str, *, clk_tck: int, boot_time_s: int | None
) -> tuple[bool, float | None, int | None] | None:
    """Parse `/proc/<pid>/stat` into `(alive, create_time_s, start_ticks)`."""
    rparen = raw.rfind(")")
    fields = _proc_fields(raw[rparen + 1 :])
    if rparen < 0 or len(fields) < 20:
        return None
    if fields[0] in {"X", "x"}:
        return False, None, None
    if fields[0] == "Z":
        # State `Z` describes the thread-group leader only; `num_threads > 1` is still alive.
        num_threads = _proc_number(fields[17])
        if num_threads is None:
            return None
        if num_threads <= 1:
            return False, None, None
    ticks = _proc_number(fields[19])
    if ticks is None or boot_time_s is None or clk_tck <= 0:
        return True, None, ticks
    # `ticks / clk_tck` would be exact for integers, but the other languages divide floats.
    return True, boot_time_s + float(ticks) / clk_tck, ticks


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


def _owner_pid_probe_args(owner: Mapping[str, object]) -> dict[str, Any]:
    """Return `_pid_identity()` / `_probe_local_pid()` keyword arguments for a validated owner."""
    raw_ticks = owner.get("start_ticks")
    raw_ct = owner.get("create_time")
    expected_ct: float | None = None
    if isinstance(raw_ct, (int, float)) and not isinstance(raw_ct, bool):
        with contextlib.suppress(OverflowError):
            expected_ct = float(raw_ct)
    return {
        "expected_create_time": expected_ct,
        "expected_start_ticks": (
            raw_ticks if isinstance(raw_ticks, int) and not isinstance(raw_ticks, bool) else None
        ),
    }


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


@dataclass(frozen=True)
class _LivenessScopeDecision:
    """Stage 1 Rule 6 output instructing Layer 2 which OS probe (if any) to run."""

    action: Literal["unknown", "need_earlier_boot_check", "need_pid_probe"]
    need_create_time: bool = False


@dataclass(frozen=True)
class _PidProbeOutcome:
    """Pure OS PID probe result passed to Stage 2b `_evaluate_pid_probe`."""

    state: Literal["alive", "dead", "unknown"]
    actual_create_time: float | None = None
    actual_start_ticks: int | None = None


def _is_valid_pid_for_os(pid: object, platform: _PlatformOS) -> bool:
    """Validate that `pid` is a non-bool integer within the platform's legal PID range."""
    if isinstance(pid, bool) or not isinstance(pid, int):
        return False
    max_pid = _MAX_WIN_PID if platform == "win32" else _MAX_POSIX_PID
    return 0 < pid <= max_pid


def _need_create_time_for_probe(
    platform: _PlatformOS,
    *,
    expected_start_ticks: int | None,
    expected_create_time: float | None,
) -> bool:
    """Return whether Layer 2 must compute wall-clock `create_time` (lazy `/proc/stat` btime)."""
    return platform != "linux" or (
        expected_start_ticks is None and expected_create_time is not None
    )


def _earlier_boot_preconditions_met(
    *,
    platform: _PlatformOS,
    host: str,
    machine_id: str | None,
    pidns: str | None,
    recorded_boot_id: str,
    current_boot_id: str,
    token_utc: float | None,
) -> bool:
    """Pure Rule 6.2 preconditions checked before any filesystem or boot-time OS probe."""
    if not _is_host(host) or machine_id is None or host.lower() in _GENERIC_HOST_NAMES:
        return False
    if platform == "linux" and pidns != _INITIAL_PIDNS:
        return False
    if not (
        _is_exact_boot_id_for_os(recorded_boot_id, platform)
        and _is_exact_boot_id_for_os(current_boot_id, platform)
    ):
        return False
    if recorded_boot_id.lower() == current_boot_id.lower():
        return False
    return token_utc is not None and math.isfinite(token_utc)


def _evaluate_liveness_scope(
    owner: Mapping[str, object],
    local: _LocalLivenessScope,
    *,
    token_utc: float | None = None,
) -> _LivenessScopeDecision:
    """
    Stage 1 pure Rule 6 scope evaluator (zero OS syscalls).

    Decides whether `owner` fails closed (`"unknown"`), requires the verified-local-FS +
    boot-time check (`"need_earlier_boot_check"`), or qualifies for a local PID probe
    (`"need_pid_probe"` with `need_create_time` indicating lazy `btime` requirement).
    """
    if not _is_host(local.host):
        return _LivenessScopeDecision("unknown")
    rec_host = owner.get("host")
    if not (
        isinstance(rec_host, str)
        and rec_host == local.host
        and owner.get("machine_id") == local.machine_id
    ):
        return _LivenessScopeDecision("unknown")
    linux = local.platform == "linux"
    raw_pidns = owner.get("pidns")
    if raw_pidns is not None and not isinstance(raw_pidns, str):
        return _LivenessScopeDecision("unknown")
    rec_pidns = raw_pidns
    if linux:
        if rec_pidns is None or local.pidns is None or rec_pidns != local.pidns:
            return _LivenessScopeDecision("unknown")
    elif rec_pidns != local.pidns:
        return _LivenessScopeDecision("unknown")
    if local.platform == "win32":
        if local.machine_id is None:
            return _LivenessScopeDecision("unknown")
        if not _is_valid_pid_for_os(owner.get("pid"), local.platform):
            return _LivenessScopeDecision("unknown")
        return _LivenessScopeDecision("need_pid_probe", need_create_time=True)
    raw_boot = owner.get("boot_id")
    rec_boot = raw_boot if isinstance(raw_boot, str) else None
    if local.boot_id is None or rec_boot is None:
        return _LivenessScopeDecision("unknown")
    if not _boot_ids_match(rec_boot, local.boot_id):
        if _earlier_boot_preconditions_met(
            platform=local.platform,
            host=rec_host,
            machine_id=local.machine_id,
            pidns=local.pidns,
            recorded_boot_id=rec_boot,
            current_boot_id=local.boot_id,
            token_utc=token_utc,
        ):
            return _LivenessScopeDecision("need_earlier_boot_check")
        return _LivenessScopeDecision("unknown")
    if linux:
        if local.timens is None:
            return _LivenessScopeDecision("unknown")
        expected_timens = None if local.timens == _TIMENS_UNSUPPORTED else local.timens
        if owner.get("timens") != expected_timens:
            return _LivenessScopeDecision("unknown")
    if not _is_valid_pid_for_os(owner.get("pid"), local.platform):
        return _LivenessScopeDecision("unknown")
    args = _owner_pid_probe_args(owner)
    return _LivenessScopeDecision(
        "need_pid_probe",
        need_create_time=_need_create_time_for_probe(local.platform, **args),
    )


def _evaluate_earlier_boot(
    *,
    is_verified_local_fs: bool,
    boot_time_utc: float | None,
    token_utc: float | None,
) -> Literal["dead", "unknown"]:
    """Stage 2a pure Rule 6.2 decision after checking local FS and current boot time."""
    if (
        not is_verified_local_fs
        or boot_time_utc is None
        or token_utc is None
        or not (math.isfinite(boot_time_utc) and math.isfinite(token_utc))
    ):
        return "unknown"
    return "dead" if token_utc < (boot_time_utc - _EARLIER_BOOT_MARGIN_S) else "unknown"


def _evaluate_pid_probe(
    platform: _PlatformOS,
    outcome: _PidProbeOutcome,
    *,
    expected_create_time: float | None = None,
    expected_start_ticks: int | None = None,
) -> _PidIdentityVerdict:
    """
    Stage 2b pure Rule 6.3 / 6.4 PID-identity classifier.

    Returns `"verified"` (alive and start identity matched), `"unverified"` (alive without
    comparable start identity), `"dead"` (proven dead or PID reused), or `None` (`unknown`).
    """
    if outcome.state == "unknown":
        return None
    if outcome.state == "dead":
        return "dead"
    if expected_start_ticks is not None and outcome.actual_start_ticks is not None:
        if expected_start_ticks == outcome.actual_start_ticks:
            return "verified"
        return "dead" if expected_start_ticks < outcome.actual_start_ticks else None
    if expected_create_time is not None and outcome.actual_create_time is not None:
        if not (math.isfinite(expected_create_time) and math.isfinite(outcome.actual_create_time)):
            return None
        if abs(expected_create_time - outcome.actual_create_time) <= _CREATE_TIME_TOLERANCE_S:
            return "verified"
        if platform == "linux":
            # On Linux `actual_ct = btime + start_ticks / CLK_TCK`, and `/proc/stat` `btime`
            # shifts with forward NTP/wall-clock steps. Without `start_ticks`, a `create_time`
            # mismatch can never prove a live Linux process dead; fail closed (`None` / unknown).
            return None
        if expected_create_time < outcome.actual_create_time - _CREATE_TIME_TOLERANCE_S:
            return "dead"
        return None
    return "unverified"
