"""
Layer 2 (scoped process liveness, Rule 6): fork generation & identity cache, host/machine/boot
identity, Linux namespace & process probing, and Rule 6 owner liveness evaluation.

Imports only `xflock._protocol` and `xflock._fs`. Accesses `_fs` via module-qualified
attributes so monkeypatching `_fs.<attr>` intercepts every call.
"""

from __future__ import annotations

import contextlib
import errno
import functools
import hashlib
import hmac
import os
import platform
import re
import socket
import stat
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import xflock._fs as _fs
import xflock._protocol as _protocol

__all__ = (
    "_build_owner_identity",
    "_fork_generation",
    "_on_fork_in_child",
    "_owner_pid_probe_args",
    "_pid_identity",
    "_probe_owner_liveness",
)

# Process-local fork generation token. Rotating `_fork_generation` in forked children
# invalidates inherited `XfLock` handles and per-process identity caches even when a PID-1
# process forks into a new PID namespace (child PID == 1).
_fork_generation: object = object()

# Scoped process-liveness constants (Linux / macOS / Windows).
_CREATE_TIME_TOLERANCE_S = 1.0
_BOOT_FALLBACK_TOLERANCE_S = 5
_EARLIER_BOOT_MARGIN_S = 60.0
_BOOT_PREFIX = "boot:"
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
_LINUX_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_LINUX_PROC_PATH = Path("/proc")

# Keyed machine_id derivation (HMAC-SHA256 truncated to 32 lowercase hex digits).
_MACHINE_ID_HMAC_MESSAGE = b"xflock/v1.0 machine_id"
_MACHINE_ID_HEX_CHARS = 32
_LINUX_MACHINE_ID_PATHS = ("/etc/machine-id", "/var/lib/dbus/machine-id")
_LINUX_MACHINE_ID_RE = re.compile(rb"^[0-9a-f]{32}$")
_WIN_MACHINE_GUID_KEY = r"SOFTWARE\Microsoft\Cryptography"

# macOS proc_pidinfo(PROC_PIDTBSDINFO=3) fills a 136-byte struct proc_bsdinfo
# on both arm64 and x86_64: pbi_status @ 4 (uint32, SZOMB=5),
# pbi_start_tvsec @ 120 (uint64), pbi_start_tvusec @ 128 (uint64).
_MACOS_PROC_PIDTBSDINFO = 3
_MACOS_PROC_BSDINFO_SIZE = 136
_MACOS_SZOMB = 5

# Windows OpenProcess / WaitForSingleObject / FILETIME constants.
_WIN_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WIN_SYNCHRONIZE = 0x0010_0000
_WIN_WAIT_OBJECT_0 = 0x0000_0000
_WIN_STILL_ACTIVE = 259
_WIN_FILETIME_TICKS_PER_S = 10_000_000.0
_WIN_EPOCH_OFFSET_S = 11644473600.0


def _clear_identity_cache() -> None:
    """Clear the per-process constant identity snapshot cache."""
    global _self_identity_cache
    _self_identity_cache = None


def _on_fork_in_child() -> None:
    """Rotate `_fork_generation` and clear `_self_identity_cache` in a forked child."""
    global _fork_generation
    _fork_generation = object()
    _clear_identity_cache()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_on_fork_in_child)


#
# ---- Host, Machine, and Boot Identity ----


def _linux_boot_id_is_authentic(boot_id_path: Path) -> bool:
    """
    Return `True` iff `boot_id_path` is a regular file on `/proc`'s filesystem and is not
    covered by a mount point in `/proc/self/mountinfo`.
    """
    try:
        st = os.lstat(boot_id_path)
        if not stat.S_ISREG(st.st_mode) or st.st_dev != os.stat(_LINUX_PROC_PATH).st_dev:
            return False
        mountinfo = _fs._LINUX_MOUNTINFO_PATH.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return False
    target = boot_id_path.as_posix()
    for line in mountinfo.split("\n"):
        if not line:
            continue
        fields = line.split(" ", 5)
        if len(fields) < 5:
            continue
        mp = fields[4]
        if mp == target or _fs._unescape_mountinfo_path(mp) == target:
            return False
    return True


@functools.lru_cache(maxsize=1)
def _local_boot_id() -> str | None:
    """Return an identifier for the current OS boot session, or `None` if unavailable."""
    if sys.platform.startswith("linux"):
        if not _linux_boot_id_is_authentic(_LINUX_BOOT_ID_PATH):
            return None
        with contextlib.suppress(OSError):
            return _LINUX_BOOT_ID_PATH.read_text(encoding="utf-8").strip() or None
        return None
    if sys.platform == "darwin":
        ct = _fs._import_ctypes()
        libc = _fs._macos_libc()
        if ct is None or libc is None:
            return None
        sz = ct.c_size_t(0)
        if (
            libc.sysctlbyname(b"kern.bootsessionuuid", None, ct.byref(sz), None, 0) == 0
            and sz.value > 0
        ):
            buf = ct.create_string_buffer(sz.value)
            if libc.sysctlbyname(b"kern.bootsessionuuid", buf, ct.byref(sz), None, 0) == 0:
                if val := buf.value.decode("utf-8", errors="replace").strip():
                    return val
        tv, tv_sz = ct.create_string_buffer(16), ct.c_size_t(16)
        if (
            libc.sysctlbyname(b"kern.boottime", tv, ct.byref(tv_sz), None, 0) == 0
            and tv_sz.value >= 8
        ):
            return f"{_BOOT_PREFIX}{struct.unpack_from('@q', tv, 0)[0]}"
        return None
    if sys.platform == "win32":
        k32 = _fs._win_kernel32()
        if k32 is not None:
            with contextlib.suppress(OSError, AttributeError):
                return f"{_BOOT_PREFIX}{int(time.time() - float(k32.GetTickCount64()) / 1000.0)}"
    return None


def _platform_machine_id() -> bytes | None:
    """
    Return this machine's platform identifier with surrounding whitespace stripped,
    or `None` if unavailable: `/etc/machine-id` (else `/var/lib/dbus/machine-id`) on Linux,
    the hardware UUID (`gethostuuid()`) as an uppercase hyphenated UUID on macOS, and
    `MachineGuid` under `HKLM\\SOFTWARE\\Microsoft\\Cryptography` (64-bit view) on Windows.
    """
    if sys.platform.startswith("linux"):
        for raw_path in _LINUX_MACHINE_ID_PATHS:
            with contextlib.suppress(OSError):
                value = Path(raw_path).read_bytes().strip()
                if _LINUX_MACHINE_ID_RE.fullmatch(value) and value.strip(b"0"):
                    return value
        return None
    if sys.platform == "darwin":
        ct = _fs._import_ctypes()
        libc = _fs._macos_libc()
        if ct is None or libc is None:
            return None
        uuid_buf = ct.create_string_buffer(16)
        wait = (ct.c_long * 2)(1, 0)  # struct timespec: wait at most one second
        with contextlib.suppress(AttributeError, OSError):
            if libc.gethostuuid(uuid_buf, wait) == 0 and any(uuid_buf.raw):
                h = uuid_buf.raw.hex().upper()
                return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}".encode("ascii")
        return None
    if sys.platform == "win32":
        with contextlib.suppress(ImportError, OSError):
            import winreg

            access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _WIN_MACHINE_GUID_KEY, 0, access) as key:
                value, _kind = winreg.QueryValueEx(key, "MachineGuid")
            if isinstance(value, str) and (stripped := value.strip()):
                return stripped.encode("utf-8")
    return None


def _hash_machine_id(platform_id: bytes) -> str:
    """First 32 lowercase hex digits of HMAC-SHA256(platform_id, b'xflock/v1.0 machine_id')."""
    digest = hmac.digest(platform_id, _MACHINE_ID_HMAC_MESSAGE, hashlib.sha256)
    return digest.hex()[:_MACHINE_ID_HEX_CHARS]


def _local_machine_id() -> str | None:
    """
    Return this machine's keyed `machine_id`, or `None` if unavailable.

    Read live rather than cached per process so daemons running across a VM snapshot
    restore immediately pick up a rotated `/etc/machine-id` / `MachineGuid`.
    """
    platform_id = _platform_machine_id()
    return _hash_machine_id(platform_id) if platform_id else None


def _is_exact_boot_id(value: str) -> bool:
    """
    Return `True` if `value` is a case-insensitive hyphenated RFC 4122 boot UUID on Linux
    or macOS. `boot:<seconds>` fallbacks, non-UUID strings, and Windows never qualify.
    """
    if sys.platform.startswith("linux") or sys.platform == "darwin":
        return _EXACT_BOOT_ID_RE.fullmatch(value) is not None
    return False


def _boot_ids_match(recorded: str | None, current: str | None) -> bool:
    """Compare two boot IDs: case-insensitive exact UUIDs, or `boot:<int>` within ±5s."""
    if recorded is None or current is None:
        return False
    if recorded == current:
        return True
    if _EXACT_BOOT_ID_RE.fullmatch(recorded) and _EXACT_BOOT_ID_RE.fullmatch(current):
        return recorded.lower() == current.lower()
    if recorded.startswith(_BOOT_PREFIX) and current.startswith(_BOOT_PREFIX):
        with contextlib.suppress(ValueError):
            delta = abs(int(recorded[len(_BOOT_PREFIX) :]) - int(current[len(_BOOT_PREFIX) :]))
            return delta <= _BOOT_FALLBACK_TOLERANCE_S
    return False


def _get_current_boot_time_utc() -> float | None:
    """Return this host's current boot time as UTC Unix seconds, or `None` if unavailable."""
    if sys.platform.startswith("linux"):
        btime = _linux_boot_time_s()
        return float(btime) if btime is not None else None

    if sys.platform == "darwin":
        ct = _fs._import_ctypes()
        libc = _fs._macos_libc()
        if ct is None or libc is None:
            return None
        tv_size = struct.calcsize("@li")
        buf_size = max(16, tv_size)
        tv = ct.create_string_buffer(buf_size)
        sz = ct.c_size_t(buf_size)
        if (
            libc.sysctlbyname(b"kern.boottime", tv, ct.byref(sz), None, 0) == 0
            and sz.value >= tv_size
        ):
            sec, usec = struct.unpack_from("@li", tv, 0)
            if sec > 0 and 0 <= usec < 1_000_000:
                return float(sec) + float(usec) / 1_000_000.0
        return None

    if sys.platform == "win32":
        k32 = _fs._win_kernel32()
        if k32 is not None:
            with contextlib.suppress(OSError, AttributeError):
                return time.time() - float(k32.GetTickCount64()) / 1000.0

    return None


def _is_earlier_boot_of_this_machine(
    host: str,
    machine_id: str | None,
    pidns: str | None,
    recorded: str,
    current: str,
    *,
    lock_path: Path | None = None,
    token: str | None = None,
) -> bool:
    """
    Return `True` if a record matching this host, machine ID, and PID namespace (initial
    only on Linux) was written in an earlier boot of this machine (Rule 6.2).

    To stop cloned VMs with a baked machine ID (`/etc/machine-id`) from reclaiming each
    other's live locks on shared mounts, earlier-boot deadness additionally requires BOTH:
    1. `lock_path` resides on a verified local, non-shared filesystem, AND
    2. the lock token's embedded UTC acquisition timestamp strictly precedes this machine's
       current boot time by at least `_EARLIER_BOOT_MARGIN_S` (60 s).
    """
    if (
        not _protocol._is_text_field(host, allow_empty=False)
        or machine_id is None
        or host.lower() in _GENERIC_HOST_NAMES
    ):
        return False
    if sys.platform.startswith("linux") and pidns != _INITIAL_PIDNS:
        return False
    if not (_is_exact_boot_id(recorded) and _is_exact_boot_id(current)):
        return False
    if recorded.lower() == current.lower():
        return False
    if lock_path is None or not _fs._is_verified_local_filesystem(lock_path):
        return False
    if token is None:
        return False
    token_utc = _protocol._parse_token_timestamp_utc(token)
    my_boot_time = _get_current_boot_time_utc()
    if token_utc is None or my_boot_time is None:
        return False
    return token_utc < (my_boot_time - _EARLIER_BOOT_MARGIN_S)


#
# ---- Linux Namespaces & Process Probing ----


def _nstgid_names_only(status: str, pid: int) -> bool | None:
    """Return whether `NStgid:` in `/proc/self/status` lists exactly `[str(pid)]`, else `None`."""
    for line in status.split("\n"):
        if line.startswith("NStgid:"):
            return line.split()[1:] == [str(pid)]
    return None


def _procfs_is_own_pidns() -> bool:
    """Return `True` if `/proc` belongs to this process's own PID namespace."""
    pid = os.getpid()
    try:
        fd = os.open("/proc/self/status", os.O_RDONLY | _fs._O_CLOEXEC)
        try:
            status = os.read(fd, 1 << 16).decode("utf-8", errors="replace")
        finally:
            os.close(fd)
        own = _nstgid_names_only(status, pid)
        return own if own is not None else os.readlink("/proc/self") == str(pid)
    except OSError:
        return False


def _local_pidns(*, procfs_known_own: bool = False) -> str | None:
    """Return the current Linux PID namespace identifier when `/proc` is ours, else `None`."""
    if sys.platform.startswith("linux"):
        with contextlib.suppress(OSError):
            if not procfs_known_own and not _procfs_is_own_pidns():
                return None
            return os.readlink("/proc/self/ns/pid") or None
    return None


def _local_timens() -> str | None:
    """
    Return the current Linux time namespace identifier (`"time:[...]"`),
    `_TIMENS_UNSUPPORTED` (`""`) on kernels without time namespaces (`ENOENT`),
    or `None` on non-Linux platforms or when reading the namespace fails (`EACCES`, etc.).
    """
    if not sys.platform.startswith("linux"):
        return None
    for ns_path in ("/proc/thread-self/ns/time", "/proc/self/ns/time"):
        try:
            return os.readlink(ns_path) or None
        except FileNotFoundError:
            continue
        except OSError:
            return None
    return _TIMENS_UNSUPPORTED


def _linux_boot_time_s() -> int | None:
    """Read `btime` from `/proc/stat` without caching so NTP steps are reflected."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        for line in Path("/proc/stat").read_text(encoding="utf-8", errors="replace").split("\n"):
            if line.startswith("btime "):
                return int(line.split()[1])
    return None


def _parse_linux_proc_stat(
    raw: str, *, clk_tck: int, boot_time_s: int | None
) -> tuple[bool, float | None, int | None] | None:
    """Parse `/proc/<pid>/stat` into `(alive, create_time_s, start_ticks)`."""
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) < 20:
        return None
    if fields[0] in {"X", "x"}:
        return False, None, None
    if fields[0] == "Z":
        # State `Z` describes the thread-group leader only; `num_threads > 1` is still alive.
        try:
            if int(fields[17]) <= 1:
                return False, None, None
        except ValueError:
            return None
    try:
        ticks = int(fields[19])
    except ValueError:
        return True, None, None
    ct = (boot_time_s + ticks / clk_tck) if (boot_time_s is not None and clk_tck > 0) else None
    return True, ct, ticks


def _platform_pid_info(
    pid: int, *, procfs_known_own: bool = False, need_create_time: bool = True
) -> tuple[bool, float | None, int | None] | None:
    """Query platform process state as `(alive, create_time_s, start_ticks)`, or `None`."""
    if sys.platform.startswith("linux"):
        if not procfs_known_own and not _cached_procfs_is_own_pidns():
            return None
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, ProcessLookupError):
            # Fall through to os.kill(pid, 0) for /proc hidepid=2 safety.
            return None
        except OSError:
            return None
        if not need_create_time:
            return _parse_linux_proc_stat(raw, clk_tck=0, boot_time_s=None)
        sysconf = getattr(os, "sysconf", None)
        try:
            clk = int(sysconf("SC_CLK_TCK")) if sysconf is not None else 0
        except (ValueError, OSError, AttributeError):
            clk = 0
        return _parse_linux_proc_stat(raw, clk_tck=clk, boot_time_s=_linux_boot_time_s())

    if sys.platform == "darwin":
        ct = _fs._import_ctypes()
        libc = _fs._macos_libc()
        if ct is None or libc is None:
            return None
        buf = ct.create_string_buffer(_MACOS_PROC_BSDINFO_SIZE)
        ct.set_errno(0)
        if (
            int(libc.proc_pidinfo(pid, _MACOS_PROC_PIDTBSDINFO, 0, buf, _MACOS_PROC_BSDINFO_SIZE))
            >= _MACOS_PROC_BSDINFO_SIZE
        ):
            if struct.unpack_from("@I", buf, 4)[0] == _MACOS_SZOMB:
                return False, None, None
            sec, usec = struct.unpack_from("@QQ", buf, 120)
            return True, float(sec) + float(usec) / 1_000_000.0, None
        err = ct.get_errno()
        if err == errno.ESRCH:
            return False, None, None
        if err == errno.EPERM:
            return True, None, None
        return None

    if sys.platform == "win32":
        ct = _fs._import_ctypes()
        k32 = _fs._win_kernel32()
        set_last_error = getattr(ct, "set_last_error", None) if ct is not None else None
        get_last_error = getattr(ct, "get_last_error", None) if ct is not None else None
        if ct is None or k32 is None or set_last_error is None or get_last_error is None:
            return None
        set_last_error(0)
        has_sync = True
        handle = k32.OpenProcess(_WIN_PROCESS_QUERY_LIMITED_INFORMATION | _WIN_SYNCHRONIZE, 0, pid)
        if not handle:
            err = int(get_last_error())
            if err == _fs._WIN_ERROR_ACCESS_DENIED:
                has_sync = False
                set_last_error(0)
                handle = k32.OpenProcess(_WIN_PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
                if not handle:
                    err = int(get_last_error())
                    if err == _fs._WIN_ERROR_ACCESS_DENIED:
                        return True, None, None
                    if err == _fs._WIN_ERROR_INVALID_PARAMETER:
                        return False, None, None
                    return None
            elif err == _fs._WIN_ERROR_INVALID_PARAMETER:
                return False, None, None
            else:
                return None
        try:
            # A signaled process handle proves exit even if the literal exit code is 259 (STILL_ACTIVE).
            if has_sync and int(k32.WaitForSingleObject(handle, 0)) == _WIN_WAIT_OBJECT_0:
                return False, None, None
            code = ct.c_uint32(0)
            if not k32.GetExitCodeProcess(handle, ct.byref(code)):
                return True, None, None
            if code.value != _WIN_STILL_ACTIVE:
                return False, None, None
            c_ft, e_ft, k_ft, u_ft = (ct.c_uint64(0) for _ in range(4))
            if k32.GetProcessTimes(
                handle,
                ct.byref(c_ft),
                ct.byref(e_ft),
                ct.byref(k_ft),
                ct.byref(u_ft),
            ):
                return (
                    True,
                    c_ft.value / _WIN_FILETIME_TICKS_PER_S - _WIN_EPOCH_OFFSET_S,
                    None,
                )
            return True, None, None
        finally:
            k32.CloseHandle(handle)

    return None


def _process_identity_times(
    pid: int, *, procfs_known_own: bool = False
) -> tuple[float | None, int | None]:
    """Return `(create_time_s, start_ticks)` for a live local PID, or `(None, None)`."""
    info = _platform_pid_info(pid, procfs_known_own=procfs_known_own)
    return (info[1], info[2]) if (info is not None and info[0]) else (None, None)


def _pid_identity(
    pid: object,
    *,
    expected_create_time: float | None = None,
    expected_start_ticks: int | None = None,
) -> Literal["verified", "unverified", "dead"] | None:
    """Classify `pid` against recorded start times (Rules 6.3 and 6.4)."""
    if isinstance(pid, bool) or not isinstance(pid, int):
        return None
    max_pid = _protocol._MAX_WIN_PID if sys.platform == "win32" else _protocol._MAX_POSIX_PID
    if pid <= 0 or pid > max_pid:
        return None
    # On Linux, compare `start_ticks` directly without reading `/proc/stat` `btime`; only
    # compute `create_time` when `expected_start_ticks` is absent and `expected_create_time` is set.
    need_ct = not sys.platform.startswith("linux") or (
        expected_start_ticks is None and expected_create_time is not None
    )
    info = _platform_pid_info(pid, need_create_time=need_ct)
    if info is None:
        if sys.platform.startswith("linux") or sys.platform == "darwin":
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return "dead"
            except PermissionError:
                return "unverified"
            except OSError:
                return None
            return "unverified"
        return None
    alive, actual_ct, actual_ticks = info
    if not alive:
        return "dead"
    if expected_start_ticks is not None and actual_ticks is not None:
        if expected_start_ticks == actual_ticks:
            return "verified"
        return "dead" if expected_start_ticks < actual_ticks else None
    if expected_create_time is not None and actual_ct is not None:
        if abs(expected_create_time - actual_ct) <= _CREATE_TIME_TOLERANCE_S:
            return "verified"
        if sys.platform.startswith("linux"):
            # On Linux `actual_ct = btime + start_ticks / CLK_TCK`, and `/proc/stat` `btime`
            # shifts with forward NTP/wall-clock steps. Without `start_ticks`, a `create_time`
            # mismatch can never prove a live Linux process dead; fail closed (`None` / unknown).
            return None
        if expected_create_time < actual_ct - _CREATE_TIME_TOLERANCE_S:
            return "dead"
        return None
    return "unverified"


def _probe_local_pid(
    pid: object,
    *,
    expected_create_time: float | None = None,
    expected_start_ticks: int | None = None,
) -> bool | None:
    """Return `True` if alive/not proven reused, `False` if strictly dead/reused, `None` if unknown."""
    identity = _pid_identity(
        pid, expected_create_time=expected_create_time, expected_start_ticks=expected_start_ticks
    )
    return None if identity is None else identity != "dead"


def _owner_pid_probe_args(owner: dict[str, object]) -> dict[str, Any]:
    """Return `_pid_identity()` / `_probe_local_pid()` keyword arguments for a validated owner."""
    raw_ticks = owner.get("start_ticks")
    raw_ct = owner.get("create_time")
    return {
        "expected_create_time": float(raw_ct) if isinstance(raw_ct, (int, float)) else None,
        "expected_start_ticks": (
            raw_ticks if isinstance(raw_ticks, int) and not isinstance(raw_ticks, bool) else None
        ),
    }


#
# ---- Process Identity Cache & Rule 6 Evaluator ----


@dataclass(frozen=True)
class _LocalProcessIdentity:
    """
    Truly immutable per-process identity fields cached per `(_fork_generation, pid, platform)`.

    Mutable host fields (`host`, `machine_id`) are deliberately NOT cached here so
    processes running across a VM snapshot restore or hostname change pick up rotated
    identities immediately.
    """

    pid: int
    boot_id: str | None
    boot_id_field: str | None
    procfs_own: bool
    pidns: str | None
    pidns_field: str | None
    timens: str | None
    timens_field: str | None
    start_ticks: int | None
    create_time: float | None


_self_identity_cache: tuple[tuple[object, int, str], _LocalProcessIdentity] | None = None
_ORIG_PLATFORM_NODE = platform.node
_ORIG_OS_OPEN = os.open
_ORIG_OS_READLINK = os.readlink
_ORIG_PATH_READ_TEXT = Path.read_text
_ORIG_LOCAL_BOOT_ID = _local_boot_id
_ORIG_LOCAL_PIDNS = _local_pidns
_ORIG_LOCAL_TIMENS = _local_timens
_ORIG_PROCFS_IS_OWN_PIDNS = _procfs_is_own_pidns
_ORIG_PROCESS_IDENTITY_TIMES = _process_identity_times
_ORIG_PLATFORM_PID_INFO = _platform_pid_info


def _local_host() -> str:
    """
    Return this machine's current node name without Python's `platform._uname_cache`.

    `platform.node()` caches `uname()` for the lifetime of the process, so a process
    running before a VM snapshot or hostname change would keep the old hostname forever.
    Calling `os.uname().nodename` (POSIX) or `socket.gethostname()` (Windows) reads the
    live kernel hostname while honoring `platform.node` monkeypatches in tests.
    """
    if platform.node is not _ORIG_PLATFORM_NODE:
        return platform.node()
    uname_fn = getattr(os, "uname", None)
    if uname_fn is not None:
        return str(uname_fn().nodename)
    return socket.gethostname()


def _identity_hooks_unpatched() -> bool:
    """Return `True` when none of the cached identity-probing callables are monkeypatched."""
    return (
        os.open is _ORIG_OS_OPEN
        and os.readlink is _ORIG_OS_READLINK
        and Path.read_text is _ORIG_PATH_READ_TEXT
        and _local_boot_id is _ORIG_LOCAL_BOOT_ID
        and _local_pidns is _ORIG_LOCAL_PIDNS
        and _local_timens is _ORIG_LOCAL_TIMENS
        and _procfs_is_own_pidns is _ORIG_PROCFS_IS_OWN_PIDNS
        and _process_identity_times is _ORIG_PROCESS_IDENTITY_TIMES
        and _platform_pid_info is _ORIG_PLATFORM_PID_INFO
    )


def _compute_local_process_identity(pid: int) -> _LocalProcessIdentity:
    """Read this process's constant identity fields once for the current `(fork_gen, pid)`."""
    linux = sys.platform.startswith("linux")
    procfs_own = _procfs_is_own_pidns() if linux else True
    if linux and not procfs_own:
        create_time, start_ticks, pidns = None, None, None
    else:
        create_time, start_ticks = _process_identity_times(pid, procfs_known_own=True)
        pidns = _local_pidns(procfs_known_own=True)
    boot_id = _local_boot_id()
    timens = _local_timens()
    valid_ticks = start_ticks if start_ticks is not None and start_ticks >= 0 else None
    valid_ct = create_time if _protocol._is_valid_create_time(create_time) else None
    if linux and valid_ticks is None:
        # Never emit `create_time` alone on Linux; readers require `start_ticks` for reuse proof.
        valid_ct = None
    return _LocalProcessIdentity(
        pid=pid,
        boot_id=boot_id,
        boot_id_field=_protocol._optional_text_or_none(boot_id),
        procfs_own=procfs_own,
        pidns=pidns,
        pidns_field=_protocol._optional_text_or_none(pidns),
        timens=timens,
        timens_field=_protocol._optional_text_or_none(timens),
        start_ticks=valid_ticks,
        create_time=valid_ct,
    )


def _get_local_process_identity() -> _LocalProcessIdentity:
    """Return this process's cached constant identity, recomputing after fork or PID change."""
    global _self_identity_cache
    pid = os.getpid()
    key = (_fork_generation, pid, sys.platform)
    cached = _self_identity_cache
    if cached is not None and cached[0] == key:
        return cached[1]
    ident = _compute_local_process_identity(pid)
    _self_identity_cache = (key, ident)
    return ident


def _cached_procfs_is_own_pidns() -> bool:
    """Return cached `_procfs_is_own_pidns()` when unpatched, else probe directly."""
    if _identity_hooks_unpatched():
        return _get_local_process_identity().procfs_own
    return _procfs_is_own_pidns()


def _build_owner_identity() -> dict[str, object]:
    """
    Build the current process's `owner` object with all eight `xflock/v1.0` keys.

    Process-constant fields (`boot_id`, `pidns`, `timens`, `start_ticks`, `create_time`)
    are cached per `(_fork_generation, os.getpid())`, while `host` and `machine_id` are
    read live so processes running across a VM snapshot restore or hostname change pick up
    rotated identities immediately. If the OS returns an empty or text-invalid node name,
    `host` is recorded as `"(none)"`, and any invalid optional field becomes `None` so every
    written record passes validation.
    """
    ident = (
        _get_local_process_identity()
        if _identity_hooks_unpatched()
        else _compute_local_process_identity(os.getpid())
    )
    host = _local_host()
    machine_id = _local_machine_id()
    return {
        "host": (
            host
            if _protocol._is_text_field(host, allow_empty=False)
            else _protocol._UNKNOWN_HOST_FALLBACK
        ),
        "pid": ident.pid,
        "machine_id": _protocol._optional_text_or_none(machine_id),
        "boot_id": ident.boot_id_field,
        "pidns": ident.pidns_field,
        "timens": ident.timens_field,
        "start_ticks": ident.start_ticks,
        "create_time": ident.create_time,
    }


def _probe_owner_liveness(
    owner: dict[str, object],
    *,
    lock_path: Path | None = None,
    token: str | None = None,
) -> bool | None:
    """
    Evaluate scoped local process liveness (Rule 6) for a validated `"owner"` object.

    Returns `True` (alive/unverified), `False` (strictly proven dead), or `None` (unknown /
    out of scope). Any missing, remote, generic, or mismatched scope fails closed (`None`).
    """
    cached_ident = _get_local_process_identity() if _identity_hooks_unpatched() else None
    local_host = _local_host()
    if not _protocol._is_text_field(local_host, allow_empty=False):
        return None
    host = owner.get("host")
    machine_id = _local_machine_id()
    if not (isinstance(host, str) and host == local_host and owner.get("machine_id") == machine_id):
        return None
    linux = sys.platform.startswith("linux")
    cur_pidns = cached_ident.pidns if cached_ident is not None else _local_pidns()
    raw_pidns = owner.get("pidns")
    rec_pidns = raw_pidns if isinstance(raw_pidns, str) else None
    if linux:
        if rec_pidns is None or cur_pidns is None or rec_pidns != cur_pidns:
            return None
    elif rec_pidns != cur_pidns:
        return None
    if sys.platform == "win32":
        # Windows has no exact boot ID; absolute creation times + known machine_id scope the probe.
        if machine_id is None:
            return None
    else:
        cur_boot = cached_ident.boot_id if cached_ident is not None else _local_boot_id()
        raw_boot = owner.get("boot_id")
        rec_boot = raw_boot if isinstance(raw_boot, str) else None
        if cur_boot is None or rec_boot is None:
            return None
        if not _boot_ids_match(rec_boot, cur_boot):
            earlier = _is_earlier_boot_of_this_machine(
                host,
                machine_id,
                cur_pidns,
                rec_boot,
                cur_boot,
                lock_path=lock_path,
                token=token,
            )
            return False if earlier else None
        if linux:
            local_timens = cached_ident.timens if cached_ident is not None else _local_timens()
            if local_timens is None:
                return None
            expected_timens = None if local_timens == _TIMENS_UNSUPPORTED else local_timens
            if owner.get("timens") != expected_timens:
                return None
    return _probe_local_pid(owner.get("pid"), **_owner_pid_probe_args(owner))
