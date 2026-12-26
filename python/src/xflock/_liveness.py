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
import os
import platform
import socket
import stat
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import xflock._fs as _fs
import xflock._protocol as _protocol

__all__ = (
    "_build_owner_identity",
    "_fork_generation",
    "_is_earlier_boot_of_this_machine",
    "_is_exact_boot_id",
    "_on_fork_in_child",
    "_owner_pid_probe_args",
    "_pid_identity",
    "_probe_owner_liveness",
)

# Process-local fork generation token. Rotating `_fork_generation` in forked children
# invalidates inherited `XfLock` handles and per-process identity caches even when a PID-1
# process forks into a new PID namespace (child PID == 1).
_fork_generation: object = object()

# Scoped process-liveness constants and pure parsers live in `xflock._protocol`;
# re-exported here for backwards-compatible test and caller access.
_BOOT_PREFIX = _protocol._BOOT_PREFIX
_INITIAL_PIDNS = _protocol._INITIAL_PIDNS
_TIMENS_UNSUPPORTED = _protocol._TIMENS_UNSUPPORTED
_hash_machine_id = _protocol._hash_machine_id
_boot_ids_match = _protocol._boot_ids_match
_nstgid_names_only = _protocol._nstgid_names_only
_parse_linux_proc_stat = _protocol._parse_linux_proc_stat
_owner_pid_probe_args = _protocol._owner_pid_probe_args

_LINUX_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_LINUX_PROC_PATH = Path("/proc")
_LINUX_MACHINE_ID_PATHS = ("/etc/machine-id", "/var/lib/dbus/machine-id")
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


def _current_platform_os() -> _protocol._PlatformOS:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform == "win32":
        return "win32"
    return "other"


def _linux_boot_id_is_authentic(boot_id_path: Path) -> bool:
    """
    Return `True` iff `boot_id_path` is a regular file on `/proc`'s filesystem and is not
    covered by a mount point in `/proc/self/mountinfo`.
    """
    try:
        st = _fs._retry_eintr(os.lstat, boot_id_path)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_dev != _fs._retry_eintr(os.stat, _LINUX_PROC_PATH).st_dev
        ):
            return False
        mountinfo = _fs._LINUX_MOUNTINFO_PATH.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return False
    return not _protocol._mountinfo_covers_path(mountinfo, boot_id_path.as_posix())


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
                value = _protocol._normalize_linux_machine_id(Path(raw_path).read_bytes())
                if value is not None:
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
            if libc.gethostuuid(uuid_buf, wait) == 0:
                return _protocol._format_macos_machine_id(uuid_buf.raw)
        return None
    if sys.platform == "win32":
        with contextlib.suppress(ImportError, OSError):
            import winreg

            access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _WIN_MACHINE_GUID_KEY, 0, access) as key:
                value, _kind = winreg.QueryValueEx(key, "MachineGuid")
            if isinstance(value, str):
                return _protocol._normalize_windows_machine_id(value)
    return None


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
    return _protocol._is_exact_boot_id_for_os(value, _current_platform_os())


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
    token_utc = _protocol._parse_token_timestamp_utc(token) if token is not None else None
    if not _protocol._earlier_boot_preconditions_met(
        platform=_current_platform_os(),
        host=host,
        machine_id=machine_id,
        pidns=pidns,
        recorded_boot_id=recorded,
        current_boot_id=current,
        token_utc=token_utc,
    ):
        return False
    if lock_path is None or not _fs._is_verified_local_filesystem(lock_path):
        return False
    return (
        _protocol._evaluate_earlier_boot(
            is_verified_local_fs=True,
            boot_time_utc=_get_current_boot_time_utc(),
            token_utc=token_utc,
        )
        == "dead"
    )


#
# ---- Linux Namespaces & Process Probing ----


def _procfs_is_own_pidns() -> bool:
    """Return `True` if `/proc` belongs to this process's own PID namespace."""
    pid = os.getpid()
    try:
        fd = _fs._retry_eintr(os.open, "/proc/self/status", os.O_RDONLY | _fs._O_CLOEXEC)
        try:
            status = _fs._retry_eintr(os.read, fd, 1 << 16).decode("utf-8", errors="replace")
        finally:
            _fs._close(fd)
        own = _nstgid_names_only(status, pid)
        return own if own is not None else _fs._retry_eintr(os.readlink, "/proc/self") == str(pid)
    except OSError:
        return False


def _local_pidns(*, procfs_known_own: bool = False) -> str | None:
    """Return the current Linux PID namespace identifier when `/proc` is ours, else `None`."""
    if sys.platform.startswith("linux"):
        with contextlib.suppress(OSError):
            if not procfs_known_own and not _procfs_is_own_pidns():
                return None
            return _fs._retry_eintr(os.readlink, "/proc/self/ns/pid") or None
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
            return _fs._retry_eintr(os.readlink, ns_path) or None
        except FileNotFoundError:
            continue
        except OSError:
            return None
    return _TIMENS_UNSUPPORTED


def _linux_boot_time_s() -> int | None:
    """Read `btime` from `/proc/stat` without caching so NTP steps are reflected."""
    with contextlib.suppress(OSError):
        return _protocol._parse_linux_btime(
            Path("/proc/stat").read_text(encoding="utf-8", errors="replace")
        )
    return None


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
    plat = _current_platform_os()
    if not _protocol._is_valid_pid_for_os(pid, plat):
        return None
    assert isinstance(pid, int)
    need_ct = _protocol._need_create_time_for_probe(
        plat,
        expected_start_ticks=expected_start_ticks,
        expected_create_time=expected_create_time,
    )
    info = _platform_pid_info(pid, need_create_time=need_ct)
    if info is None:
        if plat in {"linux", "darwin"}:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                outcome = _protocol._PidProbeOutcome("dead")
            except PermissionError:
                outcome = _protocol._PidProbeOutcome("alive")
            except OSError:
                outcome = _protocol._PidProbeOutcome("unknown")
            else:
                outcome = _protocol._PidProbeOutcome("alive")
        else:
            outcome = _protocol._PidProbeOutcome("unknown")
    else:
        alive, actual_ct, actual_ticks = info
        outcome = (
            _protocol._PidProbeOutcome(
                "alive",
                actual_create_time=actual_ct,
                actual_start_ticks=actual_ticks,
            )
            if alive
            else _protocol._PidProbeOutcome("dead")
        )
    return _protocol._evaluate_pid_probe(
        plat,
        outcome,
        expected_create_time=expected_create_time,
        expected_start_ticks=expected_start_ticks,
    )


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
    plat = _current_platform_os()
    cached_ident = _get_local_process_identity() if _identity_hooks_unpatched() else None
    local_host = _local_host()
    if not _protocol._is_text_field(local_host, allow_empty=False):
        return None
    host = owner.get("host")
    machine_id = _local_machine_id()
    if not (isinstance(host, str) and host == local_host and owner.get("machine_id") == machine_id):
        return None
    cur_pidns = cached_ident.pidns if cached_ident is not None else _local_pidns()
    raw_pidns = owner.get("pidns")
    if raw_pidns is not None and not isinstance(raw_pidns, str):
        return None
    if plat == "linux":
        if raw_pidns is None or cur_pidns is None or raw_pidns != cur_pidns:
            return None
    elif raw_pidns != cur_pidns:
        return None
    cur_boot = (
        None
        if plat == "win32"
        else (cached_ident.boot_id if cached_ident is not None else _local_boot_id())
    )
    # Keep `_local_timens()` strictly lazy: only probe on Linux after pidns and boot_id match.
    local_timens: str | None = None
    raw_boot = owner.get("boot_id")
    if (
        plat == "linux"
        and cur_pidns is not None
        and owner.get("pidns") == cur_pidns
        and cur_boot is not None
        and isinstance(raw_boot, str)
        and _boot_ids_match(raw_boot, cur_boot)
    ):
        local_timens = cached_ident.timens if cached_ident is not None else _local_timens()
    token_utc = _protocol._parse_token_timestamp_utc(token) if token is not None else None
    decision = _protocol._evaluate_liveness_scope(
        owner,
        _protocol._LocalLivenessScope(
            platform=plat,
            host=local_host,
            machine_id=machine_id,
            pidns=cur_pidns,
            boot_id=cur_boot,
            timens=local_timens,
        ),
        token_utc=token_utc,
    )
    if decision.action == "unknown":
        return None
    if decision.action == "need_earlier_boot_check":
        if lock_path is None or not _fs._is_verified_local_filesystem(lock_path):
            return None
        verdict = _protocol._evaluate_earlier_boot(
            is_verified_local_fs=True,
            boot_time_utc=_get_current_boot_time_utc(),
            token_utc=token_utc,
        )
        return False if verdict == "dead" else None
    return _probe_local_pid(owner.get("pid"), **_owner_pid_probe_args(owner))
