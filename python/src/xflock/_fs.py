"""
Layer 1 (OS/filesystem primitives): `ctypes` FFI loaders, non-blocking regular-file
reads, filesystem classification, mountinfo parsing, and directory/durability helpers.

Imports only `xflock._protocol`. Works without `ctypes`, which some Python builds lack.
"""

from __future__ import annotations

import codecs
import contextlib
import errno
import functools
import itertools
import logging
import math
import os
import platform
import stat
import struct
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal, ParamSpec, TypeVar

import xflock._protocol as _protocol

try:
    # Never import inside a lock operation. A fork while another thread is importing leaves the
    # child with an import lock that nothing releases, so its next import never returns.
    import ctypes as _ctypes_module
except ImportError:
    _ctypes_module = None
# The first use of a codec imports it, and not every locale makes Python use UTF-8 at startup.
codecs.lookup("utf-8")

__all__ = (
    "_LINUX_MOUNTINFO_PATH",
    "_NOFOLLOW_ERRNOS",
    "_NOFOLLOW_OR_NONREG_ERRNOS",
    "_O_BINARY",
    "_O_CLOEXEC",
    "_O_NOFOLLOW",
    "_WIN_ERROR_ACCESS_DENIED",
    "_WIN_ERROR_DIR_NOT_EMPTY",
    "_WIN_ERROR_INVALID_PARAMETER",
    "_WIN_RETRY_POLL_S",
    "_WIN_RETRY_S",
    "_assert_owner_file_live",
    "_close",
    "_drop_stale_dir_cache",
    "_fsync_dir_if_supported",
    "_fsync_if_supported",
    "_import_ctypes",
    "_is_dir",
    "_is_linux_fuse_mount",
    "_is_linux_smb_filesystem",
    "_is_linux_smb_transient_error",
    "_is_symlink_or_reparse_point",
    "_is_verified_local_filesystem",
    "_linux_mount_kind",
    "_lstat_dir_or_recheck_smb",
    "_lstat_regular_or_recheck_smb",
    "_macos_libc",
    "_may_look_into",
    "_mkdir_parents",
    "_read_regular_file",
    "_rename_file_exclusive_on_win32",
    "_retry_eintr",
    "_retry_win_permission",
    "_revalidate_parent_dir",
    "_scan_dir_names",
    "_touch_dir_nofollow",
    "_touch_owner_file_best_effort",
    "_unescape_mountinfo_path",
    "_win_kernel32",
)

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)

_NOFOLLOW_ERRNOS: frozenset[int] = frozenset(
    e for e in (errno.ELOOP, errno.EMLINK, getattr(errno, "EFTYPE", None)) if e is not None
)
_RECORD_UNREACHABLE_ERRNOS: frozenset[int] = _NOFOLLOW_ERRNOS | {
    errno.ENOENT,
    errno.ENOTDIR,
    errno.ESTALE,
}
_NOFOLLOW_OR_NONREG_ERRNOS: frozenset[int] = _NOFOLLOW_ERRNOS | frozenset(
    {errno.ENOTDIR, errno.EISDIR}
)

_WIN_RETRY_S = 1.0
_WIN_RETRY_POLL_S = 0.01
# Default `cifs.ko` `actimeo` is 1 s; heavy SMB contention can hit 2–3 consecutive stale
# `S_IFREG`/`ENOTDIR` windows (~2.0–3.2 s) before revalidation clears, so wait up to 4 s.
_SMB_NOT_A_DIR_RECHECK_S = 4.0
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

# Strict allow-lists of verified local, non-shared filesystems for earlier-boot reclaim (Rule 6.2).
# Pure constants and parsers live in `xflock._protocol`; re-exported here for test compatibility.
_LINUX_LOCAL_FS_MAGICS = _protocol._LINUX_LOCAL_FS_MAGICS
_LINUX_SMB_FS_MAGICS = _protocol._LINUX_SMB_FS_MAGICS

_MACOS_MNT_LOCAL = _protocol._MACOS_MNT_LOCAL
_MACOS_STATFS64_SIZE = 2168
_MACOS_STATFS64_FLAGS_OFFSET = 64
_MACOS_STATFS64_FSTYPE_OFFSET = 72
_MACOS_STATFS64_FSTYPE_LEN = 16

_WIN_ERROR_DIR_NOT_EMPTY = 145
_WIN_GENERIC_READ = 0x8000_0000
_WIN_FILE_WRITE_ATTRIBUTES = 0x0000_0100
_WIN_DELETE = 0x0001_0000
_WIN_FILE_SHARE_READ_WRITE = 0x0000_0001 | 0x0000_0002
_WIN_FILE_SHARE_ALL = 0x0000_0001 | 0x0000_0002 | 0x0000_0004
_WIN_OPEN_EXISTING = 3
_WIN_FILE_FLAG_OPEN_REPARSE_POINT = 0x0020_0000
_WIN_FILE_FLAG_BACKUP_SEMANTICS = 0x0200_0000
_WIN_FILE_ATTRIBUTE_DIRECTORY = 0x0000_0010
_WIN_FILE_RENAME_INFO_CLASS = 3
_WIN_ERROR_INVALID_FUNCTION = 1
_WIN_ERROR_FILE_NOT_FOUND = 2
_WIN_ERROR_PATH_NOT_FOUND = 3
_WIN_ERROR_ACCESS_DENIED = 5
_WIN_ERROR_SHARING_VIOLATION = 32
_WIN_ERROR_NOT_SUPPORTED = 50
_WIN_ERROR_FILE_EXISTS = 80
_WIN_ERROR_INVALID_PARAMETER = 87
_WIN_ERROR_DISK_FULL = 112
_WIN_ERROR_ALREADY_EXISTS = 183
_WIN_ERROR_DIRECTORY = 267
_OWNER_LOST_ERRNOS: frozenset[int] = _NOFOLLOW_ERRNOS | frozenset(
    {errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.ESTALE, errno.ENXIO}
)

log = logging.getLogger(__name__)

_LINUX_MOUNTINFO_PATH = Path("/proc/self/mountinfo")
_unescape_mountinfo_path = _protocol._unescape_mountinfo_path

_FSYNC_UNSUPPORTED_ERRNOS = frozenset(
    {errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP, getattr(errno, "ENOSYS", errno.EINVAL)}
)
_DIR_OPEN_UNSUPPORTED_ERRNOS = _FSYNC_UNSUPPORTED_ERRNOS | frozenset({errno.EISDIR})
_WIN_FLUSH_UNSUPPORTED_ERRORS = frozenset({_WIN_ERROR_INVALID_FUNCTION, _WIN_ERROR_NOT_SUPPORTED})

_P = ParamSpec("_P")
_T = TypeVar("_T")


#
# ---- Interrupted System Calls (`EINTR`) ----


def _retry_eintr(op: Callable[_P, _T], *args: _P.args, **kwargs: _P.kwargs) -> _T:
    """
    Return `op(*args, **kwargs)`, issuing the call again at once while it fails with `EINTR`.

    Every call on a lock path goes through here, except `close`. An interrupted call may have
    taken effect. Its repeat then fails with another error (such as `ENOENT` for `rename`), and
    that error takes the caller's normal path. A Python signal handler that raises still ends the
    loop, because Python runs it before it raises `InterruptedError`.
    """
    while True:
        try:
            return op(*args, **kwargs)
        except InterruptedError:
            continue


def _close(fd: int) -> None:
    """Close `fd` once. `EINTR` means that it is closed, and its number may be in use again."""
    with contextlib.suppress(InterruptedError):
        os.close(fd)


#
# ---- `ctypes` FFI Loaders ----


def _import_ctypes() -> Any | None:
    """Return `ctypes`, or `None` if this Python build lacks it."""
    return _ctypes_module


@functools.lru_cache(maxsize=1)
def _macos_libc() -> Any | None:
    if sys.platform != "darwin":
        return None
    ct = _import_ctypes()
    if ct is None:
        return None
    try:
        libc = ct.CDLL(None, use_errno=True)
        c_size_p = ct.POINTER(ct.c_size_t)
        libc.sysctlbyname.argtypes = [
            ct.c_char_p,
            ct.c_void_p,
            c_size_p,
            ct.c_void_p,
            ct.c_size_t,
        ]
        libc.sysctlbyname.restype = ct.c_int
        libc.proc_pidinfo.argtypes = [
            ct.c_int,
            ct.c_int,
            ct.c_uint64,
            ct.c_void_p,
            ct.c_int,
        ]
        libc.proc_pidinfo.restype = ct.c_int
        libc.gethostuuid.argtypes = [ct.c_void_p, ct.c_void_p]
        libc.gethostuuid.restype = ct.c_int
        return libc
    except (OSError, AttributeError, TypeError):
        return None


@functools.lru_cache(maxsize=1)
def _win_kernel32() -> Any | None:
    if sys.platform != "win32":
        return None
    ct = _import_ctypes()
    if ct is None:
        return None
    win_dll = getattr(ct, "WinDLL", None)
    if win_dll is None:
        return None
    try:
        k32 = win_dll("kernel32", use_last_error=True)
        c_uint32_p = ct.POINTER(ct.c_uint32)
        c_uint64_p = ct.POINTER(ct.c_uint64)
        k32.OpenProcess.argtypes = [ct.c_uint32, ct.c_int, ct.c_uint32]
        k32.OpenProcess.restype = ct.c_void_p
        k32.WaitForSingleObject.argtypes = [ct.c_void_p, ct.c_uint32]
        k32.WaitForSingleObject.restype = ct.c_uint32
        k32.GetExitCodeProcess.argtypes = [ct.c_void_p, c_uint32_p]
        k32.GetExitCodeProcess.restype = ct.c_int
        k32.GetProcessTimes.argtypes = [
            ct.c_void_p,
            c_uint64_p,
            c_uint64_p,
            c_uint64_p,
            c_uint64_p,
        ]
        k32.GetProcessTimes.restype = ct.c_int
        k32.CreateFileW.argtypes = [
            ct.c_wchar_p,
            ct.c_uint32,
            ct.c_uint32,
            ct.c_void_p,
            ct.c_uint32,
            ct.c_uint32,
            ct.c_void_p,
        ]
        k32.CreateFileW.restype = ct.c_void_p
        k32.GetFileInformationByHandle.argtypes = [ct.c_void_p, ct.c_void_p]
        k32.GetFileInformationByHandle.restype = ct.c_int
        if hasattr(k32, "SetFileInformationByHandle"):
            k32.SetFileInformationByHandle.argtypes = [
                ct.c_void_p,
                ct.c_int,
                ct.c_void_p,
                ct.c_uint32,
            ]
            k32.SetFileInformationByHandle.restype = ct.c_int
        k32.ReadFile.argtypes = [
            ct.c_void_p,
            ct.c_void_p,
            ct.c_uint32,
            c_uint32_p,
            ct.c_void_p,
        ]
        k32.ReadFile.restype = ct.c_int
        k32.CloseHandle.argtypes = [ct.c_void_p]
        k32.CloseHandle.restype = ct.c_int
        k32.FlushFileBuffers.argtypes = [ct.c_void_p]
        k32.FlushFileBuffers.restype = ct.c_int
        if hasattr(k32, "SetFileTime"):
            k32.SetFileTime.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.c_void_p]
            k32.SetFileTime.restype = ct.c_int
        return k32
    except (OSError, AttributeError, TypeError):
        return None


@functools.lru_cache(maxsize=1)
def _win_by_handle_file_info_cls() -> Any:
    """Lazily define Win32 `BY_HANDLE_FILE_INFORMATION` (52 bytes, 4-byte aligned DWORDs)."""
    ct = _import_ctypes()
    assert ct is not None

    class _ByHandleFileInformation(ct.Structure):
        _fields_: list[tuple[str, Any]] = [
            ("dwFileAttributes", ct.c_uint32),
            ("ftCreationTime_low", ct.c_uint32),
            ("ftCreationTime_high", ct.c_uint32),
            ("ftLastAccessTime_low", ct.c_uint32),
            ("ftLastAccessTime_high", ct.c_uint32),
            ("ftLastWriteTime_low", ct.c_uint32),
            ("ftLastWriteTime_high", ct.c_uint32),
            ("dwVolumeSerialNumber", ct.c_uint32),
            ("nFileSizeHigh", ct.c_uint32),
            ("nFileSizeLow", ct.c_uint32),
            ("nNumberOfLinks", ct.c_uint32),
            ("nFileIndexHigh", ct.c_uint32),
            ("nFileIndexLow", ct.c_uint32),
        ]

    return _ByHandleFileInformation


def _win_error_to_oserror(err: int, path: Path) -> OSError:
    """Map a Win32 error code from `GetLastError()` to the matching Python `OSError` subclass."""
    if err in {_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND}:
        return FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
    if err in {_WIN_ERROR_ACCESS_DENIED, _WIN_ERROR_SHARING_VIOLATION}:
        return PermissionError(errno.EACCES, f"Win32 error {err}", str(path))
    if err in {_WIN_ERROR_FILE_EXISTS, _WIN_ERROR_ALREADY_EXISTS}:
        return FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(path))
    if err == _WIN_ERROR_DISK_FULL:
        return OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), str(path))
    return OSError(None, f"Win32 error {err}", str(path), err)


@functools.lru_cache(maxsize=1)
def _warn_retire_rename_not_exclusive(cause: str) -> None:
    """Log the degraded Windows retire rename once per process."""
    log.warning(
        "xflock cannot call SetFileInformationByHandle (%s), so lock releases use a plain "
        "rename. If two processes release the same lock at once, both may be told that they "
        "released it.",
        cause,
    )


def _rename_file_exclusive_on_win32(src: Path, dst: Path) -> None:
    """
    Non-replacing single-winner file rename for Rule 4 retirement (`owner -> retire`).

    On Windows, `MoveFileExW` (CPython `os.rename`) opens `src` with `FILE_SHARE_DELETE`
    before calling `NtSetInformationFile(FileRenameInformation)`. Two processes racing to
    retire the same `owner-<token>.json` to distinct `retire-<attempt>.json` destinations
    can both open `src`, causing the second process to rename the already-moved MFT record
    from `retire-A.json` to `retire-B.json` and both callers to observe success.

    Opening `src` with `DELETE` access and `FILE_SHARE_READ | FILE_SHARE_WRITE` (omitting
    `FILE_SHARE_DELETE`) serializes concurrent retirers in the NT kernel (`ERROR_SHARING_VIOLATION`)
    while remaining non-blocking to `_win_read_regular_file` readers (`FILE_SHARE_ALL`), and
    `SetFileInformationByHandle(FileRenameInfo)` with `ReplaceIfExists = 0` performs the
    non-replacing rename atomically.

    Off Windows this is `os.rename`. On Windows without that call it is too, with one warning
    per process: failing instead would strand every lock.
    """
    if sys.platform != "win32":
        _retry_eintr(os.rename, src, dst)
        return
    ct = _import_ctypes()
    k32 = _win_kernel32()
    set_last_error = getattr(ct, "set_last_error", None)
    get_last_error = getattr(ct, "get_last_error", None)
    if (
        ct is None
        or not hasattr(k32, "SetFileInformationByHandle")
        or set_last_error is None
        or get_last_error is None
    ):
        if ct is None or set_last_error is None or get_last_error is None:
            cause = "ctypes is unavailable"
        elif k32 is None:
            cause = "kernel32 could not be loaded"
        else:
            cause = "kernel32 does not have this function"
        _warn_retire_rename_not_exclusive(cause)
        _retry_eintr(os.rename, src, dst)
        return
    assert k32 is not None

    invalid_handle = ct.c_void_p(-1).value
    set_last_error(0)
    handle = k32.CreateFileW(
        os.path.abspath(os.fspath(src)),
        _WIN_DELETE,
        _WIN_FILE_SHARE_READ_WRITE,
        None,
        _WIN_OPEN_EXISTING,
        _WIN_FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if not handle or handle == invalid_handle:
        raise _win_error_to_oserror(int(get_last_error()), src)
    try:
        dst_abs = os.path.abspath(os.fspath(dst))
        dst_utf16 = dst_abs.encode("utf-16-le")
        code_units = len(dst_utf16) // 2

        class _FileRenameInfo(ct.Structure):
            _fields_: list[tuple[str, Any]] = [
                ("ReplaceIfExists", ct.c_uint32),
                ("RootDirectory", ct.c_void_p),
                ("FileNameLength", ct.c_uint32),
                ("FileName", ct.c_uint16 * (code_units + 1)),
            ]

        info = _FileRenameInfo()
        info.ReplaceIfExists = 0
        info.RootDirectory = None
        info.FileNameLength = len(dst_utf16)
        ct.memmove(ct.addressof(info.FileName), dst_utf16, len(dst_utf16))
        set_last_error(0)
        if not k32.SetFileInformationByHandle(
            handle, _WIN_FILE_RENAME_INFO_CLASS, ct.byref(info), ct.sizeof(info)
        ):
            raise _win_error_to_oserror(int(get_last_error()), src)
    finally:
        k32.CloseHandle(handle)


#
# ---- Safe Non-Blocking Regular-File Reads ----


def _win_read_regular_file(
    path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
    """
    Read a regular, non-reparse file `<= max_bytes` on Windows using `CreateFileW` with
    `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` and
    `FILE_FLAG_OPEN_REPARSE_POINT`, verifying `GetFileInformationByHandle` on the open
    handle. Falls back to `os.lstat` + `open("rb")` off Windows or without `ctypes`.
    """
    if sys.platform == "win32":
        ct = _import_ctypes()
        k32 = _win_kernel32()
        set_last_error = getattr(ct, "set_last_error", None) if ct is not None else None
        get_last_error = getattr(ct, "get_last_error", None) if ct is not None else None
        if (
            ct is not None
            and k32 is not None
            and set_last_error is not None
            and get_last_error is not None
        ):
            invalid_handle = ct.c_void_p(-1).value
            set_last_error(0)
            handle = k32.CreateFileW(
                str(path),
                _WIN_GENERIC_READ,
                _WIN_FILE_SHARE_ALL,
                None,
                _WIN_OPEN_EXISTING,
                _WIN_FILE_FLAG_OPEN_REPARSE_POINT | _WIN_FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
            if not handle or handle == invalid_handle:
                raise _win_error_to_oserror(int(get_last_error()), path)
            try:
                info = _win_by_handle_file_info_cls()()
                set_last_error(0)
                if not k32.GetFileInformationByHandle(handle, ct.byref(info)):
                    raise _win_error_to_oserror(int(get_last_error()), path)
                attrs = int(info.dwFileAttributes)
                if attrs & (_FILE_ATTRIBUTE_REPARSE_POINT | _WIN_FILE_ATTRIBUTE_DIRECTORY):
                    return "invalid", None
                size = (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow)
                if size > max_bytes:
                    return "oversized", None
                raw = bytearray()
                while len(raw) <= max_bytes:
                    to_read = max_bytes + 1 - len(raw)
                    buf = ct.create_string_buffer(to_read)
                    nread = ct.c_uint32(0)
                    set_last_error(0)
                    if not k32.ReadFile(handle, buf, to_read, ct.byref(nread), None):
                        raise _win_error_to_oserror(int(get_last_error()), path)
                    if nread.value == 0:
                        break
                    raw.extend(buf.raw[: nread.value])
                if len(raw) > max_bytes:
                    return "oversized", None
                return "ok", bytes(raw)
            finally:
                k32.CloseHandle(handle)

    rst = _retry_eintr(os.lstat, path)
    if _is_symlink_or_reparse_point(rst) or not stat.S_ISREG(rst.st_mode):
        return "invalid", None
    if rst.st_size > max_bytes:
        return "oversized", None
    with path.open("rb") as fh:
        raw_bytes = fh.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        return "oversized", None
    return "ok", raw_bytes


def _read_regular_file(
    path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
    """
    Read a regular, non-symlink/non-reparse file `<= max_bytes` without blocking on FIFOs.

    Uses Win32 `CreateFileW` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `GetFileInformationByHandle`
    on Windows, and `os.open(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` +
    `stat.S_ISREG(os.fstat(fd).st_mode)` on POSIX.
    """
    if sys.platform == "win32":
        return _win_read_regular_file(path, max_bytes)
    try:
        fd = _retry_eintr(os.open, path, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno in _NOFOLLOW_OR_NONREG_ERRNOS:
            return "invalid", None
        raise
    try:
        st = _retry_eintr(os.fstat, fd)
        if not stat.S_ISREG(st.st_mode):
            return "invalid", None
        if st.st_size > max_bytes:
            return "oversized", None
        raw = bytearray()
        while len(raw) <= max_bytes and (
            chunk := _retry_eintr(os.read, fd, max_bytes + 1 - len(raw))
        ):
            raw.extend(chunk)
        if len(raw) > max_bytes:
            return "oversized", None
        return "ok", bytes(raw)
    finally:
        _close(fd)


#
# ---- Filesystem Classification & Mountinfo ----


def _decode_linux_statfs_type(
    raw: bytes, *, machine: str, byteorder: Literal["little", "big"], word_size: int
) -> int:
    """
    Decode the 32-bit magic number in `f_type`, the first field of Linux `struct statfs`.

    `f_type` is a native word, except on s390x, where it has 32 bits and `f_bsize` follows.
    """
    width = 4 if machine == "s390x" else word_size
    return int.from_bytes(raw[:width], byteorder) & 0xFFFFFFFF


_linux_statfs_cache: tuple[object, Any] | None = None


def _linux_statfs_fn(ct: Any) -> Any | None:
    """Return cached libc `statfs`/`statfs64` callable for `ct`, avoiding per-call `CDLL(None)`."""
    global _linux_statfs_cache
    cached = _linux_statfs_cache
    if cached is not None and cached[0] is ct:
        return cached[1]
    libc = ct.CDLL(None, use_errno=True)
    statfs_fn = (
        getattr(libc, "statfs64", None)
        if ct.sizeof(ct.c_void_p) == 4
        else getattr(libc, "statfs", None)
    ) or getattr(libc, "statfs", None)
    if statfs_fn is None:
        return None
    statfs_fn.argtypes = [ct.c_char_p, ct.c_void_p]
    statfs_fn.restype = ct.c_int
    _linux_statfs_cache = (ct, statfs_fn)
    return statfs_fn


def _linux_statfs_magic(path: Path) -> int | None:
    """Return Linux `struct statfs.f_type` magic for `path`, or `None` if unavailable."""
    if not sys.platform.startswith("linux"):
        return None
    ct = _import_ctypes()
    if ct is None:
        return None
    try:
        statfs_fn = _linux_statfs_fn(ct)
        if statfs_fn is None:
            return None
        # Far larger than the 120-byte Linux struct: a test that fakes `sys.platform` on macOS gets
        # the 2168-byte macOS struct here, which must not overflow the buffer.
        buf = ct.create_string_buffer(4096)
        while statfs_fn(os.fsencode(path), buf) != 0:
            if ct.get_errno() != errno.EINTR:
                return None
        return _decode_linux_statfs_type(
            buf[:8],
            machine=platform.machine(),
            byteorder=sys.byteorder,
            word_size=ct.sizeof(ct.c_long),
        )
    except (OSError, AttributeError, TypeError, ValueError):
        return None


def _macos_statfs(path: Path) -> tuple[int, bytes] | None:
    """Return macOS `struct statfs` `(f_flags, f_fstypename)` for `path`, or `None`."""
    if sys.platform != "darwin":
        return None
    ct = _import_ctypes()
    if ct is None:
        return None
    libc = _macos_libc()
    if libc is None:
        return None
    try:
        # Prefer 64-bit-inode statfs (`statfs$INODE64` on x86_64, `statfs64`/`statfs` on arm64).
        statfs_fn = (
            getattr(libc, "statfs$INODE64", None)
            or getattr(libc, "statfs64", None)
            or getattr(libc, "statfs", None)
        )
        if statfs_fn is None:
            return None
        statfs_fn.argtypes = [ct.c_char_p, ct.c_void_p]
        statfs_fn.restype = ct.c_int
        buf = ct.create_string_buffer(_MACOS_STATFS64_SIZE)
        while statfs_fn(os.fsencode(path), buf) != 0:
            if ct.get_errno() != errno.EINTR:
                return None
        f_flags = struct.unpack_from("@I", buf, _MACOS_STATFS64_FLAGS_OFFSET)[0]
        raw_fstype = buf.raw[
            _MACOS_STATFS64_FSTYPE_OFFSET : _MACOS_STATFS64_FSTYPE_OFFSET
            + _MACOS_STATFS64_FSTYPE_LEN
        ]
        return f_flags, raw_fstype
    except (OSError, AttributeError, ValueError, struct.error):
        return None


def _linux_mount_kind(path: Path) -> Literal["other", "linux_smb", "unknown"]:
    """
    Classify `path`'s Linux filesystem without following a symlink at `path` and without letting
    a non-SMB `path.parent` override a failed `statfs(path)` on an existing path (for example,
    an SMB mount point whose `statfs` fails while reconnecting remains `"unknown"`, never
    inheriting a local parent's `"other"`). If `path.parent` is itself confirmed Linux SMB, a
    failed `statfs(path)` (e.g. a stale-cached `held` child under `cifs.ko`) stays `"linux_smb"`.
    """
    if not sys.platform.startswith("linux"):
        return "other"
    try:
        st = _retry_eintr(os.lstat, path)
    except (FileNotFoundError, NotADirectoryError):
        magic = _linux_statfs_magic(path.parent)
    except OSError:
        magic = _linux_statfs_magic(path)
        if magic is None:
            parent_magic = _linux_statfs_magic(path.parent)
            return "linux_smb" if parent_magic in _LINUX_SMB_FS_MAGICS else "unknown"
    else:
        if _is_symlink_or_reparse_point(st):
            magic = _linux_statfs_magic(path.parent)
        else:
            magic = _linux_statfs_magic(path)
            if magic is None:
                parent_magic = _linux_statfs_magic(path.parent)
                if parent_magic in _LINUX_SMB_FS_MAGICS:
                    return "linux_smb"
                # Only fall back to a non-SMB parent if `path` vanished between lstat and statfs.
                try:
                    _retry_eintr(os.lstat, path)
                except (FileNotFoundError, NotADirectoryError):
                    magic = parent_magic
                except OSError:
                    return "unknown"
                else:
                    return "unknown"
    if magic is None:
        return "unknown"
    return "linux_smb" if magic in _LINUX_SMB_FS_MAGICS else "other"


def _is_linux_smb_filesystem(path: Path) -> bool:
    """Return `True` iff `path`'s filesystem is confirmed Linux CIFS/SMB."""
    return _linux_mount_kind(path) == "linux_smb"


def _may_look_into(path: Path) -> bool:
    """
    Return whether the verified non-symlink lock container `path` (and `<lock>/held`) may be
    listed, and a record in it opened. Not on a Linux SMB (`cifs`/`smb3`) mount (`XF-INS-05`),
    and not on Linux if `statfs` fails, as it can on a soft SMB mount while it reconnects.
    """
    return _linux_mount_kind(path) == "other"


def _is_linux_fuse_mount(directory: Path) -> bool:
    """Return `True` iff `directory` is on a Linux FUSE mount."""
    return _linux_statfs_magic(directory) == _protocol._LINUX_FUSE_FS_MAGIC


def _is_linux_smb_transient_error(exc: OSError, path: Path) -> bool:
    """Return `True` when `exc` is a Linux CIFS/SMB transient `EIO` share/delete collision."""
    return exc.errno == errno.EIO and _is_linux_smb_filesystem(path)


def _read_proc_mountinfo() -> str | None:
    """Read `/proc/self/mountinfo` on Linux, returning `None` if unavailable."""
    try:
        # Decode bytes: text mode would turn a carriage return in a mount path into a newline.
        raw = _LINUX_MOUNTINFO_PATH.read_bytes()
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def _linux_mount_id(path: Path) -> str | None:
    """Return the ID of the mount holding `path`, from `/proc/self/fdinfo`, or `None`."""
    try:
        fd = _retry_eintr(os.open, path, getattr(os, "O_PATH", os.O_RDONLY) | _O_CLOEXEC)
    except OSError:
        return None
    try:
        info = Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    finally:
        _close(fd)
    return _protocol._parse_linux_fdinfo_mnt_id(info)


def _linux_mount_fstype(path: Path) -> str | None:
    """
    Return the filesystem type of the mount holding `path`, or `None` if unresolved.

    Matches `/proc/self/mountinfo` by mount ID, not `st_dev`: btrfs reports a private `st_dev`
    for each subvolume, which mountinfo does not list.
    """
    if not sys.platform.startswith("linux"):
        return None
    mount_id = _linux_mount_id(path)
    raw = _read_proc_mountinfo()
    if mount_id is None or raw is None:
        return None
    return _protocol._parse_linux_mountinfo_fstype(raw, mount_id)


def _is_verified_local_filesystem(path: Path) -> bool:
    """
    Return `True` iff `path` is proven to reside on a local, non-shared filesystem.

    Used to gate earlier-boot reclaim (Rule 6.2): cloned VMs sharing a baked machine ID
    (e.g. `/etc/machine-id`) can only collide across boots on a shared/network mount.
    Fails closed (`False`) on any unrecognized filesystem type, passthrough mount
    (such as `9p` forwarding the host's `statfs` magic), or OS error. Always `False` on
    Windows: it has no boot ID and so no earlier-boot reclaim, and `_revalidate_parent_dir()`
    may list a local directory there.
    """
    ct = _import_ctypes()
    if ct is None:
        return False

    if sys.platform.startswith("linux"):
        fs_magic = _linux_statfs_magic(path)
        if fs_magic not in _LINUX_LOCAL_FS_MAGICS:
            return False
        return _protocol._is_linux_local_fs(fs_magic, _linux_mount_fstype(path))

    if sys.platform == "darwin":
        info = _macos_statfs(path)
        return False if info is None else _protocol._is_macos_local_fs(info[0], info[1])

    return False


#
# ---- Directory, Metadata, Retry, and Durability Primitives ----


def _is_symlink_or_reparse_point(st: os.stat_result) -> bool:
    """Return `True` for POSIX symlinks and Windows symlinks / NTFS junctions / reparse points."""
    return (
        stat.S_ISLNK(st.st_mode)
        or bool(getattr(st, "st_reparse_tag", 0))
        or bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    )


# The errors that `pathlib` before Python 3.14 takes as "no such path". It raises any other one,
# while later versions hide all of them. On Windows: not ready, invalid name, unresolvable name.
_PATH_ABSENT_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP})
_PATH_ABSENT_WIN_ERRORS = frozenset({21, 123, 1921})


def _is_dir(path: Path) -> bool:
    """Whether `path` is a directory. Raises an error that does not answer the question."""
    try:
        return stat.S_ISDIR(_retry_eintr(os.stat, path).st_mode)
    except OSError as exc:
        if (
            exc.errno in _PATH_ABSENT_ERRNOS
            or getattr(exc, "winerror", None) in _PATH_ABSENT_WIN_ERRORS
        ):
            return False
        raise
    except ValueError:  # An embedded null character.
        return False


def _mkdir_parents(parent: Path, mode: int) -> None:
    """
    Create missing directories up to `parent`, applying `mode` atomically to every newly
    created directory (never `chmod`ing pre-existing ancestors).

    Unlike `Path.mkdir(mode=..., parents=True)` and `os.makedirs(..., mode=...)` (Python 3.7+),
    which only pass `mode` to the leaf directory and create intermediate parents with `0o777`,
    this passes `mode` to every newly created component so `private=True` applies `0o700` to
    every missing parent it creates.
    """
    missing: list[Path] = []
    cur = parent
    while not _is_dir(cur):
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for directory in reversed(missing):
        try:
            _retry_eintr(os.mkdir, directory, mode)
        except FileExistsError:
            if not _is_dir(directory):
                raise NotADirectoryError(
                    errno.ENOTDIR,
                    "cannot create parent directory because a non-directory exists",
                    str(directory),
                ) from None


def _scan_dir_names(path: Path, limit: int | None) -> list[str]:
    """Return at most `limit` entry names of `path`. An interrupted scan starts over."""

    def scan() -> list[str]:
        with os.scandir(path) as entries:
            return [entry.name for entry in itertools.islice(entries, limit)]

    return _retry_eintr(scan)


def _retry_win_permission(op: Callable[[], _T], *, deadline: float | None = None) -> _T:
    """Run `op` until it does not fail with a transient Windows denial, each time past `EINTR`."""
    effective_deadline = deadline
    while True:
        try:
            return _retry_eintr(op)
        except PermissionError:
            if sys.platform != "win32":
                raise
            if effective_deadline is None:
                effective_deadline = time.monotonic() + _WIN_RETRY_S
            if (remaining := effective_deadline - time.monotonic()) <= 0:
                raise
            time.sleep(min(_WIN_RETRY_POLL_S, remaining))


def _revalidate_parent_dir(parent: Path, *, allow_utime: bool = True) -> None:
    """
    Make this client look at `parent` again on a network drive (best effort).

    Call this only after an operation contradicted what this client sees, for example when
    `mkdir` fails with `EEXIST` but `lstat` says it is absent. A client can keep
    such a stale entry in two ways:

    - Default NFS caching trusts a directory for `acdirmin` (30 s by default). Listing it
      forces a check.
    - With NFSv4 directory delegations (Linux 7.0), a client trusts its cache for as long as
      the delegation lasts, and the server does not recall it when another mount on the same
      host makes the change. Listing or `fsync`ing the directory does not help, but setting
      its timestamp does. Lock operations already change the mtime of `parent`.
      Read-only callers pass `allow_utime=False` so no metadata write occurs.
    """
    if _is_verified_local_filesystem(parent):
        return  # Always current, and listing a large directory is slow.
    if allow_utime and sys.platform.startswith("linux"):
        with contextlib.suppress(OSError):
            _retry_eintr(os.utime, parent)
    # Never list a directory on Linux SMB or when `statfs` cannot verify the mount (XF-INS-05).
    if not _may_look_into(parent):
        return
    with contextlib.suppress(OSError):
        _retry_eintr(os.listdir, parent)


def _drop_stale_dir_cache(parent: Path, *children: Path) -> None:
    """
    Like `_revalidate_parent_dir()`, but also refresh the directories `children` in `parent`.

    A stale entry can rest on a delegation for the directory itself instead of its parent:
    `lstat` then succeeds on the old directory, and using it fails with `ENOENT`.
    """
    if _is_verified_local_filesystem(parent):
        return
    if sys.platform.startswith("linux"):
        for path in children:
            _touch_dir_nofollow(path)
    _revalidate_parent_dir(parent)


def _lstat_dir_or_recheck_smb(
    path: Path, *, deadline: float = math.inf, read_only: bool = False
) -> os.stat_result:
    """
    `os.lstat(path)` of a directory or link. Raises `NotADirectoryError` for anything else.

    If Samba gives a new directory the inode number of a deleted file, `cifs.ko` can show the
    attributes of that file, or `ENOTDIR`, until they expire (`actimeo`, 1 s by default). So a
    Linux SMB mount must say so for `_SMB_NOT_A_DIR_RECHECK_S`. If `deadline` comes first, the
    answer may still be wrong, and this raises `EIO` instead.
    """
    give_up = time.monotonic() + _SMB_NOT_A_DIR_RECHECK_S
    while True:
        try:
            st = _retry_eintr(os.lstat, path)
            if _is_symlink_or_reparse_point(st) or stat.S_ISDIR(st.st_mode):
                return st
            error = NotADirectoryError(errno.ENOTDIR, "not a directory", str(path))
        except NotADirectoryError as exc:
            error = exc
        if not _is_linux_smb_filesystem(path):
            raise error
        remaining = min(give_up, deadline) - time.monotonic()
        if remaining <= 0:
            if give_up <= deadline:
                raise error
            detail = (
                f"not a directory, but an SMB mount can say so wrongly for up to "
                f"{_SMB_NOT_A_DIR_RECHECK_S:g} s, and the timeout ended before that"
            )
            raise OSError(errno.EIO, detail, str(path)) from error
        time.sleep(min(5 * _WIN_RETRY_POLL_S, remaining))
        _revalidate_parent_dir(path.parent, allow_utime=not read_only)


def _lstat_regular_or_recheck_smb(
    path: Path, *, deadline: float = math.inf, read_only: bool = False
) -> os.stat_result:
    """
    `os.lstat(path)` of a regular file (or symlink/non-regular returned to caller for refusal),
    rechecking transient Linux SMB `ENOTDIR` on the parent path up to `_SMB_NOT_A_DIR_RECHECK_S`.
    """
    give_up = time.monotonic() + _SMB_NOT_A_DIR_RECHECK_S
    while True:
        try:
            return _retry_eintr(os.lstat, path)
        except NotADirectoryError as exc:
            if not _is_linux_smb_filesystem(path.parent):
                raise
            remaining = min(give_up, deadline) - time.monotonic()
            if remaining <= 0:
                if give_up <= deadline:
                    raise
                detail = (
                    f"not a directory while checking {path.name}, but an SMB mount can say so "
                    f"wrongly for up to {_SMB_NOT_A_DIR_RECHECK_S:g} s, and the timeout ended first"
                )
                raise OSError(errno.EIO, detail, str(path)) from exc
            time.sleep(min(5 * _WIN_RETRY_POLL_S, remaining))
            _revalidate_parent_dir(path.parent, allow_utime=not read_only)


def _touch_dir_nofollow(path: Path) -> bool:
    """
    Set the timestamp of the directory `path`, and return whether that worked.

    After an error, whatever it is, `lstat` could still show the directory from the cache of a
    network client, so it is not asked.
    """
    try:
        st = _retry_eintr(os.lstat, path)
        if _is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
            return False
        if os.utime in os.supports_follow_symlinks:
            _retry_eintr(os.utime, path, None, follow_symlinks=False)
        else:
            _retry_eintr(os.utime, path, None)
        return True
    except OSError:
        return False


def _touch_owner_file_best_effort(path: Path, owner_name: str) -> bool:
    """
    Set the timestamp of `owner-<token>.json`. Return `False` if the error says that no record can
    be reached at its path, and `True` after any other error, such as a refusal.
    """
    owner_path = path / owner_name
    try:
        if os.utime in os.supports_follow_symlinks:
            _retry_eintr(os.utime, owner_path, None, follow_symlinks=False)
        else:
            st = _retry_eintr(os.lstat, owner_path)
            if _is_symlink_or_reparse_point(st) or not stat.S_ISREG(st.st_mode):
                return False
            _retry_eintr(os.utime, owner_path, None)
    except OSError as exc:
        return exc.errno not in _RECORD_UNREACHABLE_ERRNOS
    return True


def _win_assert_owner_file_live(lock_path: Path, owner_name: str) -> str | None:
    held = _protocol._held_dir(lock_path)
    owner_path = held / owner_name
    deadline = time.monotonic() + 0.05
    for dir_path, label in ((lock_path, "lock container"), (held, "lock held directory")):
        try:
            st = _retry_win_permission(functools.partial(os.lstat, dir_path), deadline=deadline)
        except (FileNotFoundError, NotADirectoryError):
            return f"{label} is absent or not a directory"
        if _is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
            return f"{label} is not a real directory"

    ct = _import_ctypes()
    k32 = _win_kernel32()
    set_last_error = getattr(ct, "set_last_error", None) if ct is not None else None
    get_last_error = getattr(ct, "get_last_error", None) if ct is not None else None
    if (
        ct is not None
        and k32 is not None
        and hasattr(k32, "SetFileTime")
        and set_last_error is not None
        and get_last_error is not None
    ):
        invalid_handle = ct.c_void_p(-1).value

        def _open_and_touch() -> str | None:
            set_last_error(0)
            handle = k32.CreateFileW(
                os.path.abspath(os.fspath(owner_path)),
                _WIN_FILE_WRITE_ATTRIBUTES,
                _WIN_FILE_SHARE_ALL,
                None,
                _WIN_OPEN_EXISTING,
                _WIN_FILE_FLAG_OPEN_REPARSE_POINT | _WIN_FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
            if not handle or handle == invalid_handle:
                err = int(get_last_error())
                if err in {
                    _WIN_ERROR_FILE_NOT_FOUND,
                    _WIN_ERROR_PATH_NOT_FOUND,
                    _WIN_ERROR_DIRECTORY,
                }:
                    return "owner record is absent"
                raise _win_error_to_oserror(err, owner_path)
            try:
                info = _win_by_handle_file_info_cls()()
                set_last_error(0)
                if not k32.GetFileInformationByHandle(handle, ct.byref(info)):
                    err = int(get_last_error())
                    if err in {_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND}:
                        return "owner record vanished"
                    raise _win_error_to_oserror(err, owner_path)
                attrs = int(info.dwFileAttributes)
                if attrs & (_FILE_ATTRIBUTE_REPARSE_POINT | _WIN_FILE_ATTRIBUTE_DIRECTORY):
                    return "owner record is not a regular file"
                ticks = time.time_ns() // 100 + 116_444_736_000_000_000
                ft = (ct.c_uint32 * 2)(ticks & 0xFFFF_FFFF, (ticks >> 32) & 0xFFFF_FFFF)
                set_last_error(0)
                if not k32.SetFileTime(handle, None, ct.byref(ft), ct.byref(ft)):
                    err = int(get_last_error())
                    if err in {_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND}:
                        return "owner record vanished"
                    # Windows does not classify local vs SMB paths via
                    # `_is_verified_local_filesystem`, so fail closed on SetFileTime errors
                    # rather than confirming ownership without server validation.
                    raise _win_error_to_oserror(err, owner_path)
                return None
            finally:
                k32.CloseHandle(handle)

        return _retry_win_permission(_open_and_touch, deadline=deadline)

    try:
        ost = _retry_win_permission(functools.partial(os.lstat, owner_path), deadline=deadline)
    except (FileNotFoundError, NotADirectoryError):
        return "owner record is absent"
    if _is_symlink_or_reparse_point(ost) or not stat.S_ISREG(ost.st_mode):
        return "owner record is not a regular file"
    try:
        _retry_win_permission(functools.partial(os.utime, owner_path, None), deadline=deadline)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return "owner record vanished"
    return None


def _assert_owner_file_live(lock_path: Path, owner_name: str) -> str | None:
    """
    Server-authoritatively verify that `<lock>/held/<owner_name>` is still a real regular file
    linked in `<lock>/held/` without blocking on FIFOs or following symlinks.

    Returns `None` when ownership is confirmed, or a short diagnostic reason string when the
    lock container, `<lock>/held/`, or owner record is missing, replaced, retired, or non-regular.
    Propagates real operational `OSError`s (such as `EIO`, `EMFILE`, or `EACCES`).
    """
    if sys.platform == "win32":
        return _win_assert_owner_file_live(lock_path, owner_name)

    held = _protocol._held_dir(lock_path)
    owner_path = held / owner_name

    # Obey XF-INS-05 on Linux SMB: never open `owner-<token>.json` inside `<lock>/held/`.
    # Use the SMB ENOTDIR recheck helpers so transient `cifs.ko` `actimeo` inode-reuse windows
    # do not cause false `LockLostError` right after acquire.
    if not _may_look_into(lock_path):
        try:
            cst = _lstat_dir_or_recheck_smb(lock_path)
            if _is_symlink_or_reparse_point(cst) or not stat.S_ISDIR(cst.st_mode):
                return "lock container is not a real directory"
            hst = _lstat_dir_or_recheck_smb(held)
            if _is_symlink_or_reparse_point(hst) or not stat.S_ISDIR(hst.st_mode):
                return "lock held directory is not a real directory"
            ost = _lstat_regular_or_recheck_smb(owner_path)
            if _is_symlink_or_reparse_point(ost) or not stat.S_ISREG(ost.st_mode):
                return "owner record is not a regular file"
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"owner record unreachable ({exc.strerror or exc})"
            raise
        try:
            if os.utime in os.supports_follow_symlinks:
                _retry_eintr(os.utime, owner_path, None, follow_symlinks=False)
            else:
                _retry_eintr(os.utime, owner_path, None)
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"owner record vanished ({exc.strerror or exc})"
            if exc.errno in _FSYNC_UNSUPPORTED_ERRNOS and _is_verified_local_filesystem(lock_path):
                return None
            raise
        return None

    verified_local_cache: bool | None = None

    def _is_local() -> bool:
        nonlocal verified_local_cache
        if verified_local_cache is None:
            verified_local_cache = _is_verified_local_filesystem(lock_path)
        return verified_local_cache

    container_fd = -1
    held_fd = -1
    owner_fd = -1
    try:
        try:
            container_fd = _retry_eintr(
                os.open, lock_path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
            )
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"lock container unreachable ({exc.strerror or exc})"
            raise
        try:
            held_fd = _retry_eintr(
                os.open,
                _protocol._HELD_DIR_NAME,
                os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                dir_fd=container_fd,
            )
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"lock held directory unreachable ({exc.strerror or exc})"
            if exc.errno == errno.EACCES and hasattr(os, "geteuid"):
                try:
                    hst = _retry_eintr(os.lstat, _protocol._HELD_DIR_NAME, dir_fd=container_fd)
                except OSError as stat_exc:
                    if stat_exc.errno in _OWNER_LOST_ERRNOS:
                        return f"lock held directory unreachable ({stat_exc.strerror or stat_exc})"
                else:
                    if (
                        not _is_symlink_or_reparse_point(hst)
                        and stat.S_ISDIR(hst.st_mode)
                        and hst.st_uid != os.geteuid()
                        and (hst.st_mode & 0o700) != 0
                    ):
                        return "lock held directory is owned by another user"
            raise

        # Server-authoritative SETATTR on `<lock>/held`: catches a removed/stale `held` dir
        # (`ESTALE`) and forces NFSv3/v4 clients to fetch fresh post-op dir attributes so a
        # cross-host rename `owner-<token>.json` -> `retire-<id>.json` invalidates cached dentries.
        # Ignore EACCES/EPERM here (e.g. another user took over `<lock>/held` under 0o755, or
        # `<lock>/held` is read-only) so `openat(held_fd, owner_name)` still runs and classifies
        # a missing owner record as `LockLostError`.
        try:
            if os.utime in os.supports_fd:
                _retry_eintr(os.utime, held_fd, None)
            elif os.utime in os.supports_follow_symlinks:
                _retry_eintr(os.utime, held, None, follow_symlinks=False)
            else:
                _retry_eintr(os.utime, held, None)
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"lock held directory vanished ({exc.strerror or exc})"
            if exc.errno not in {errno.EACCES, errno.EPERM} and not (
                exc.errno in _FSYNC_UNSUPPORTED_ERRNOS and _is_local()
            ):
                raise

        try:
            owner_fd = _retry_eintr(
                os.open,
                owner_name,
                os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                dir_fd=held_fd,
            )
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"owner record unreachable ({exc.strerror or exc})"
            # macOS/BSD `open(2)` returns EOPNOTSUPP on a Unix domain socket (Linux returns ENXIO).
            if exc.errno == errno.EOPNOTSUPP:
                try:
                    ost = _retry_eintr(os.lstat, owner_name, dir_fd=held_fd)
                except OSError as stat_exc:
                    if stat_exc.errno in _OWNER_LOST_ERRNOS:
                        return f"owner record unreachable ({stat_exc.strerror or stat_exc})"
                else:
                    if _is_symlink_or_reparse_point(ost) or not stat.S_ISREG(ost.st_mode):
                        return "owner record is not a regular file"
            raise

        try:
            fst = _retry_eintr(os.fstat, owner_fd)
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"owner record vanished ({exc.strerror or exc})"
            raise
        if not stat.S_ISREG(fst.st_mode):
            return "owner record is not a regular file"

        # Server-authoritative futimens -> NFSv3/v4 SETATTR directly on the open owner fd
        # (returns ESTALE if unlinked on the server even when client caches still hold it).
        try:
            if os.utime in os.supports_fd:
                _retry_eintr(os.utime, owner_fd, None)
            elif os.utime in os.supports_follow_symlinks:
                _retry_eintr(os.utime, owner_name, None, dir_fd=held_fd, follow_symlinks=False)
            else:
                _retry_eintr(os.utime, owner_path, None)
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"owner record vanished on server ({exc.strerror or exc})"
            if not (exc.errno in _FSYNC_UNSUPPORTED_ERRNOS and _is_local()):
                raise

        # Re-verify `<lock>/held/<owner_name>` still links to the exact same inode (catches
        # rename-to-`retire-*` races where the open inode is still linked elsewhere).
        try:
            lst = _retry_eintr(os.lstat, owner_name, dir_fd=held_fd)
        except OSError as exc:
            if exc.errno in _OWNER_LOST_ERRNOS:
                return f"owner record was retired or removed ({exc.strerror or exc})"
            raise
        if (
            _is_symlink_or_reparse_point(lst)
            or not stat.S_ISREG(lst.st_mode)
            or (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino)
        ):
            return "owner record was replaced or retired"
        return None
    finally:
        if owner_fd >= 0:
            _close(owner_fd)
        if held_fd >= 0:
            _close(held_fd)
        if container_fd >= 0:
            _close(container_fd)


def _win_flush_file_buffers(fd: int) -> bool:
    """Flush `fd` via Win32 `FlushFileBuffers` so real Win32 errors are not masked as `EBADF`."""
    ct = _import_ctypes()
    k32 = _win_kernel32()
    set_last_error = getattr(ct, "set_last_error", None) if ct is not None else None
    get_last_error = getattr(ct, "get_last_error", None) if ct is not None else None
    if k32 is None or set_last_error is None or get_last_error is None:
        return False
    try:
        import msvcrt
    except ImportError:
        return False
    set_last_error(0)
    if not k32.FlushFileBuffers(msvcrt.get_osfhandle(fd)):
        err = int(get_last_error())
        if err not in _WIN_FLUSH_UNSUPPORTED_ERRORS:
            raise OSError(None, "FlushFileBuffers failed", None, err)
    return True


def _fsync_if_supported(fd: int) -> None:
    """Flush a descriptor to storage, suppressing only unsupported-op errnos."""
    if sys.platform == "win32" and _win_flush_file_buffers(fd):
        return
    try:
        _retry_eintr(os.fsync, fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_UNSUPPORTED_ERRNOS:
            raise


def _fsync_dir_if_supported(path: Path) -> bool:
    """
    Make a directory's entries durable where supported (not Windows).

    Returns `False` when `os.open` raises `FileNotFoundError` (so callers can distinguish a
    vanished stage directory from an `os.fsync` failure), and `True` otherwise. Suppresses
    only `_DIR_OPEN_UNSUPPORTED_ERRNOS` on `os.open` (and `_FSYNC_UNSUPPORTED_ERRNOS` on
    `os.fsync`), propagating real errors such as `EIO`, `ESTALE`, `EACCES`, `ELOOP`, and
    `EMFILE`, as well as any `FileNotFoundError` raised by `os.fsync`.
    """
    if not _O_DIRECTORY:
        return True
    try:
        dir_fd = _retry_eintr(os.open, path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in _DIR_OPEN_UNSUPPORTED_ERRNOS:
            return True
        raise
    try:
        _fsync_if_supported(dir_fd)
    finally:
        _close(dir_fd)
    return True
