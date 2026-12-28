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
import socket
import stat
import struct
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import xflock._fs as _fs
import xflock._protocol as _protocol

__all__ = (
    "_build_owner_identity",
    "_fork_generation",
    "_on_fork_in_child",
    "_pid_identity",
    "_probe_owner_liveness",
    "_probe_owner_liveness_verdict",
)

# Process-local fork generation token. Rotating `_fork_generation` in forked children
# invalidates inherited `XfLock` handles and per-process identity caches even when a PID-1
# process forks into a new PID namespace (child PID == 1).
_fork_generation: object = object()

# Scoped process-liveness constants and pure parsers live in `xflock._protocol`;
# re-exported here for backwards-compatible test and caller access.
_INITIAL_PIDNS = _protocol._INITIAL_PIDNS
_TIMENS_UNSUPPORTED = _protocol._TIMENS_UNSUPPORTED
_hash_machine_id = _protocol._hash_machine_id
_nstgid_names_only = _protocol._nstgid_names_only
_parse_linux_proc_stat = _protocol._parse_linux_proc_stat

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
_WIN_FILETIME_TICKS_PER_MS = 10_000
_WIN_EPOCH_OFFSET_MS = 11_644_473_600_000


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
    """Return the UUID of the current OS boot, or `None` if unavailable, as on Windows."""
    if sys.platform.startswith("linux"):
        if not _linux_boot_id_is_authentic(_LINUX_BOOT_ID_PATH):
            return None
        with contextlib.suppress(OSError):
            return _protocol._normalize_boot_id(_LINUX_BOOT_ID_PATH.read_text(encoding="utf-8"))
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
                return _protocol._normalize_boot_id(buf.value.decode("utf-8", errors="replace"))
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


def _get_current_boot_time_utc() -> float | None:
    """Return when this Linux or macOS host booted, as UTC Unix seconds, or `None`."""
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


def _local_pidns() -> str | None:
    """Return the Linux PID namespace identifier, or `None`. Call it only if `/proc` is ours."""
    if sys.platform.startswith("linux"):
        with contextlib.suppress(OSError):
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


def _start_ms(ms: int) -> int | None:
    """Return a start time in milliseconds since 1970, or `None` if a record cannot hold it."""
    return ms if 0 <= ms <= _protocol._MAX_RECORD_INT else None


def _platform_pid_info(pid: int) -> tuple[bool, int | None] | None:
    """
    Query platform process state as `(alive, start)`, or `None`.

    The unit of `start` is that of an owner record: clock ticks since boot on Linux, milliseconds
    since 1970 elsewhere. On Linux, call this only if `/proc` is ours.
    """
    if sys.platform.startswith("linux"):
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            # With `hidepid=2` a live process of another user has no entry: ask `os.kill(pid, 0)`.
            return None
        return _parse_linux_proc_stat(raw)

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
                return False, None
            sec, usec = struct.unpack_from("@QQ", buf, 120)
            return True, _start_ms(sec * 1000 + usec // 1000)
        err = ct.get_errno()
        if err == errno.ESRCH:
            return False, None
        if err == errno.EPERM:
            return True, None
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
                        return True, None
                    if err == _fs._WIN_ERROR_INVALID_PARAMETER:
                        return False, None
                    return None
            elif err == _fs._WIN_ERROR_INVALID_PARAMETER:
                return False, None
            else:
                return None
        try:
            # A signaled process handle proves exit even if the literal exit code is 259 (STILL_ACTIVE).
            if has_sync and int(k32.WaitForSingleObject(handle, 0)) == _WIN_WAIT_OBJECT_0:
                return False, None
            code = ct.c_uint32(0)
            if not k32.GetExitCodeProcess(handle, ct.byref(code)):
                return True, None
            if code.value != _WIN_STILL_ACTIVE:
                return False, None
            c_ft, e_ft, k_ft, u_ft = (ct.c_uint64(0) for _ in range(4))
            if k32.GetProcessTimes(
                handle,
                ct.byref(c_ft),
                ct.byref(e_ft),
                ct.byref(k_ft),
                ct.byref(u_ft),
            ):
                ms = c_ft.value // _WIN_FILETIME_TICKS_PER_MS - _WIN_EPOCH_OFFSET_MS
                return True, _start_ms(ms)
            return True, None
        finally:
            k32.CloseHandle(handle)

    return None


def _pid_identity(pid: int, expected_start: int | None) -> _protocol._PidIdentityVerdict:
    """Classify `pid` against a recorded start time (Rules 6.3 and 6.4)."""
    plat = _current_platform_os()
    info = _platform_pid_info(pid)
    state: Literal["alive", "dead", "unknown"] = "unknown"
    if info is not None:
        state = "alive" if info[0] else "dead"
    elif plat in {"linux", "darwin"}:
        try:
            os.kill(pid, 0)
            state = "alive"
        except ProcessLookupError:
            state = "dead"
        except PermissionError:
            state = "alive"
        except OSError:
            pass
    return _protocol._evaluate_pid_probe(
        plat,
        state,
        actual_start=None if info is None else info[1],
        expected_start=expected_start,
    )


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
    pidns: str | None
    timens: str | None
    start: int | None


_self_identity_cache: tuple[tuple[object, int, str], _LocalProcessIdentity] | None = None


def _local_host() -> str:
    """
    Return this machine's current node name without Python's `platform._uname_cache`.

    `platform.node()` caches `uname()` for the lifetime of the process, so a process
    running before a VM snapshot or hostname change would keep the old hostname forever.
    Calling `os.uname().nodename` (POSIX) or `socket.gethostname()` (Windows) reads the
    live kernel hostname.
    """
    uname_fn = getattr(os, "uname", None)
    if uname_fn is not None:
        return str(uname_fn().nodename)
    return socket.gethostname()


def _compute_local_process_identity(pid: int) -> _LocalProcessIdentity:
    """Read this process's constant identity fields once for the current `(fork_gen, pid)`."""
    # `/proc` of another PID namespace shows other processes under our PIDs.
    foreign_procfs = sys.platform.startswith("linux") and not _procfs_is_own_pidns()
    info = None if foreign_procfs else _platform_pid_info(pid)
    return _LocalProcessIdentity(
        pid=pid,
        boot_id=_local_boot_id(),
        pidns=None if foreign_procfs else _local_pidns(),
        timens=_local_timens(),
        start=None if info is None else info[1],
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


def _build_owner_identity() -> dict[str, object]:
    """
    Build the members of an owner record that describe the current process.

    `boot_id`, `pidns`, `timens`, and `start` are constant and cached per
    `(_fork_generation, os.getpid())`, while `host` and `machine_id` are read live, so a process
    that runs across a VM snapshot restore or a change of host name picks up the new ones.
    """
    ident = _get_local_process_identity()
    return {
        "host": _local_host(),
        "pid": ident.pid,
        "machine_id": _local_machine_id(),
        "boot_id": ident.boot_id,
        "pidns": ident.pidns,
        "timens": ident.timens or None,
        "start": ident.start,
    }


_LivenessVerdict = Literal["verified", "unverified", "dead", "unknown"]


def _probe_owner_liveness_verdict(
    owner: Mapping[str, Any],
    *,
    lock_path: Path | None = None,
    token: str | None = None,
) -> _LivenessVerdict:
    """
    Single-probe Rule 6 liveness classification returning `"verified"`, `"unverified"`,
    `"dead"`, or `"unknown"`.

    Any missing, remote, generic, or mismatched scope fails closed (`"unknown"`).
    """
    ident = _get_local_process_identity()
    token_utc = _protocol._parse_token_timestamp_utc(token) if token is not None else None
    decision = _protocol._evaluate_liveness_scope(
        owner,
        _protocol._LocalLivenessScope(
            platform=_current_platform_os(),
            host=_local_host(),
            machine_id=_local_machine_id(),
            pidns=ident.pidns,
            boot_id=ident.boot_id,
            timens=ident.timens,
        ),
        token_utc=token_utc,
    )
    if decision == "unknown":
        return "unknown"
    if decision == "need_earlier_boot_check":
        if lock_path is None or not _fs._is_verified_local_filesystem(lock_path):
            return "unknown"
        verdict = _protocol._evaluate_earlier_boot(
            is_verified_local_fs=True,
            boot_time_utc=_get_current_boot_time_utc(),
            token_utc=token_utc,
        )
        return "dead" if verdict == "dead" else "unknown"
    identity = _pid_identity(owner["pid"], owner["start"])
    if identity in {"verified", "unverified", "dead"}:
        return identity
    return "unknown"


def _probe_owner_liveness(
    owner: Mapping[str, Any],
    *,
    lock_path: Path | None = None,
    token: str | None = None,
) -> bool | None:
    """
    Evaluate scoped local process liveness (Rule 6) for a record that a reader accepted.

    Returns `True` (alive/unverified), `False` (strictly proven dead), or `None` (unknown /
    out of scope). Any missing, remote, generic, or mismatched scope fails closed (`None`).
    """
    verdict = _probe_owner_liveness_verdict(owner, lock_path=lock_path, token=token)
    if verdict == "unknown":
        return None
    return verdict != "dead"
