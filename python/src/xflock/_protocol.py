"""
Layer 0 (`xflock/v1.0` wire protocol): public types/constants, token grammar, and record validation.

Zero internal `xflock` imports and zero `ctypes` imports.
"""

from __future__ import annotations

import functools
import json
import math
import os
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast

__all__ = (
    "DEFAULT_LOCK_POLL_INTERVAL_S",
    "DEFAULT_LOCK_TIMEOUT_S",
    "LOCK_FORMAT_VERSION",
    "LOCK_OWNER_FILE_PREFIX",
    "LockHolderState",
    "LockLostError",
    "LockTimeoutError",
    "_CLEAN_ENTRY_RE",
    "_CROSS_USER_HINT",
    "_LockInspection",
    "_MAX_OWNER_BYTES",
    "_MAX_POSIX_PID",
    "_MAX_WIN_PID",
    "_OWNER_FILE_RE",
    "_REFERENCE_URL",
    "_RETIRE_ENTRY_RE",
    "_SIDECAR_RETENTION_S",
    "_STAGE_ENTRY_RE",
    "_UNKNOWN_HOST_FALLBACK",
    "_UNSUPPORTED_FORMAT_DETAIL",
    "_is_text_field",
    "_is_valid_create_time",
    "_is_valid_token",
    "_locktmp_dir",
    "_new_lock_token",
    "_optional_text_or_none",
    "_owner_filename",
    "_parse_owner_record",
    "_parse_owner_record_with_detail",
    "_parse_token_timestamp_utc",
    "_validate_lock_path",
    "_validate_timing",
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

_LOCK_FORMAT_MAJOR = 1
_LOCK_FORMAT_RE = re.compile(r"^xflock/v([1-9][0-9]{0,8})\.([0-9]{1,9})$")
_MAX_TEXT_FIELD_CHARS = 255
# Fixed code-point ban so the text rule never depends on the interpreter's Unicode database:
# C0 controls, DEL and C1 controls, surrogates, line/paragraph separators, and bidi controls.
_FORBIDDEN_TEXT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)
_WINDOWS_RESERVED_NAME_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *(?:\.|$)",
    re.IGNORECASE,
)
_REQUIRED_OWNER_KEYS = frozenset({"host", "pid"})
_OPTIONAL_OWNER_TEXT_KEYS = ("machine_id", "boot_id", "pidns", "timens")
_UNKNOWN_HOST_FALLBACK = "(none)"

_LOCKTMP_SUFFIX = ".locktmp"
# Case-insensitive volumes treat `.x.LOCKTMP` as `.x.locktmp`, so the reserved suffix is
# matched after folding case: ASCII letters plus U+212A KELVIN SIGN.
_LOCKTMP_CASE_FOLD = str.maketrans(
    {**{chr(cp): chr(cp + 32) for cp in range(ord("A"), ord("Z") + 1)}, "\u212a": "k"}
)
_UNSUPPORTED_FORMAT_DETAIL = "unsupported lock format"
_MAX_OWNER_BYTES = 65_536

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


def _parse_format_version(raw: object) -> tuple[int, int] | None:
    """Parse `xflock/v<MAJOR>.<MINOR>` into `(major, minor)`, or `None` if invalid."""
    if not isinstance(raw, str):
        return None
    m = _LOCK_FORMAT_RE.fullmatch(raw)
    if m is None:
        return None
    try:
        return int(m.group(1)), int(m.group(2))
    except ValueError:
        return None


def _new_lock_token() -> str:
    """Return a `strif`-style UTC-timestamped base36 ID with 96 bits of entropy."""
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
    try:
        dt = datetime.strptime(token[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        usec = int(token[17:23])
    except ValueError:
        return None
    return dt.timestamp() + usec / 1_000_000.0


#
# ---- Strict Record Validation (`xflock/v1.x`) ----


def _is_int(raw: object) -> bool:
    return isinstance(raw, int) and not isinstance(raw, bool)


def _is_text_field(raw: object, *, allow_empty: bool) -> bool:
    """Bounded text: at most 255 code points with no forbidden control/surrogate/bidi chars."""
    return (
        isinstance(raw, str)
        and (allow_empty or bool(raw))
        and len(raw) <= _MAX_TEXT_FIELD_CHARS
        and _FORBIDDEN_TEXT_RE.search(raw) is None
    )


def _is_optional_text_field(raw: object) -> bool:
    return raw is None or _is_text_field(raw, allow_empty=False)


def _optional_text_or_none(raw: str | None) -> str | None:
    return raw if raw is not None and _is_text_field(raw, allow_empty=False) else None


def _is_valid_create_time(raw: object) -> bool:
    """Process start time: finite number of Unix seconds `> 0` (bools excluded)."""
    if not (_is_int(raw) or isinstance(raw, float)):
        return False
    try:
        value = float(cast(float, raw))
    except OverflowError:
        return False
    return math.isfinite(value) and value > 0


def _is_valid_token(raw: object) -> bool:
    return isinstance(raw, str) and _GENERATED_TOKEN_RE.fullmatch(raw) is not None


def _validate_owner(raw_owner: object) -> dict[str, object] | None:
    """
    Validate an `xflock/v1.x` `"owner"` object, returning a normalized copy or `None`.

    Required keys: `host` (non-empty text) and `pid` (`int` in `[1, 2**32 - 1]`).
    Optional nullable keys default to `None` when omitted (`machine_id`, `boot_id`,
    `pidns`, `timens`, `start_ticks`, `create_time`) and are strictly type/format-checked
    whenever present and non-null. Unknown extra keys are ignored for `v1.x` compatibility.
    """
    if not isinstance(raw_owner, dict):
        return None
    owner = {str(k): v for k, v in cast("dict[object, object]", raw_owner).items()}
    if not _REQUIRED_OWNER_KEYS <= owner.keys():
        return None
    pid = owner["pid"]
    if not _is_int(pid) or not 1 <= cast(int, pid) <= _MAX_WIN_PID:
        return None
    if not _is_text_field(owner["host"], allow_empty=False):
        return None
    for key in _OPTIONAL_OWNER_TEXT_KEYS:
        val = owner.get(key)
        if not _is_optional_text_field(val):
            return None
        owner.setdefault(key, None)
    create_time = owner.get("create_time")
    if create_time is not None and not _is_valid_create_time(create_time):
        return None
    owner.setdefault("create_time", None)
    start_ticks = owner.get("start_ticks")
    if start_ticks is not None and not (
        _is_int(start_ticks) and 0 <= cast(int, start_ticks) <= _MAX_START_TICKS
    ):
        return None
    owner.setdefault("start_ticks", None)
    return owner


def _is_valid_lock_name(raw: object) -> bool:
    """
    Normative lock basename grammar shared across POSIX, macOS, and Windows:
    non-empty text (`<= 255` code points), not `.` or `..`, no `/` or `\\`, no trailing
    `.` or `' '` (ASCII space), no Windows DOS reserved device names (`CON`, `PRN`, `AUX`,
    `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, bare or followed by optional ASCII spaces before
    the first `.`), and not shaped like `.<name>.locktmp` under ASCII case folding plus
    U+212A.
    """
    if not _is_text_field(raw, allow_empty=False):
        return False
    assert isinstance(raw, str)
    if raw in {".", ".."} or "/" in raw or "\\" in raw:
        return False
    if raw.endswith((".", " ")):
        return False
    if _WINDOWS_RESERVED_NAME_RE.match(raw) is not None:
        return False
    return not (raw.startswith(".") and raw.translate(_LOCKTMP_CASE_FOLD).endswith(_LOCKTMP_SUFFIX))


def _validate_lock_path(lock_path: str | os.PathLike[str]) -> Path:
    raw = os.fspath(lock_path)
    if not raw:
        raise ValueError(f"invalid lock path name: {raw!r}")
    seps = os.sep + (os.altsep or "")
    trimmed = raw.rstrip(seps)
    if not trimmed:
        raise ValueError(f"invalid lock path name: {raw!r}")
    last_sep = max((trimmed.rfind(sep) for sep in seps), default=-1)
    raw_tail = trimmed[last_sep + 1 :]
    if raw_tail in {".", ".."}:
        raise ValueError(f"invalid lock path name: {raw!r}")
    path = Path(raw)
    if not _is_valid_lock_name(path.name):
        raise ValueError(
            f"invalid lock path name: {raw!r} (the final component must be at most "
            f"{_MAX_TEXT_FIELD_CHARS} characters with no control, line or paragraph "
            f"separator, bidirectional formatting, '/', or '\\' characters, no trailing '.' "
            f"or ' ', no Windows reserved device name, and must not match the reserved "
            f"'.<name>{_LOCKTMP_SUFFIX}' administration-directory pattern in any letter case)"
        )
    if not path.is_absolute():
        anchored = Path(os.getcwd()) / path
        path = anchored if anchored.is_absolute() else Path(os.path.abspath(raw))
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


def _reject_json_constant(token: str) -> object:
    """Reject non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`) per RFC 8259."""
    raise ValueError(f"Non-standard JSON constant: {token!r}")


def _parse_owner_record_with_detail(
    raw: bytes,
    *,
    filename: str = "owner record",
    filename_token: str | None = None,
) -> tuple[dict[str, object] | None, str]:
    """
    Parse and validate an `xflock/v1.x` owner JSON record.

    `lock_name` is informational and optional on read (emitted by writers for human
    readability, never a reason to reject a record if missing or renamed).
    """
    try:
        decoded = cast(
            object, json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, f"invalid {filename}"
    if not isinstance(decoded, dict):
        return None, f"invalid {filename}"
    info = {str(k): v for k, v in cast("dict[object, object]", decoded).items()}
    raw_fmt = info.get("format")
    parsed_fmt = _parse_format_version(raw_fmt)
    if parsed_fmt is None:
        if isinstance(raw_fmt, str) and raw_fmt:
            shown = raw_fmt if len(raw_fmt) <= 64 else f"{raw_fmt[:61]}..."
            return None, f"{_UNSUPPORTED_FORMAT_DETAIL} {shown!r}"
        return None, f"missing or invalid lock format in {filename}"
    if parsed_fmt[0] != _LOCK_FORMAT_MAJOR:
        return None, f"{_UNSUPPORTED_FORMAT_DETAIL} {raw_fmt!r}"
    tok = info.get("token")
    if not _is_valid_token(tok):
        return None, f"invalid token in {filename}"
    if filename_token is not None and tok != filename_token:
        return None, f"token mismatch in {filename}"
    validated_owner = _validate_owner(info.get("owner"))
    if validated_owner is None:
        return None, f"invalid owner in {filename}"
    info["owner"] = validated_owner
    return info, ""


def _parse_owner_record(
    raw: bytes, *, filename_token: str | None = None
) -> dict[str, object] | None:
    info, _detail = _parse_owner_record_with_detail(raw, filename_token=filename_token)
    return info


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
        return _validate_owner(self.info.get("owner")) if self.info is not None else None
