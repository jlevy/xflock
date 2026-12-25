"""
What NTFS makes of a colon in a file name, the reason that `XF-NAM-02` refuses one in a lock name.

These tests call the system directly and do not import `xflock`.
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows file names")


def _filesystem(path: Path) -> str:
    kernel32 = getattr(ctypes, "WinDLL")("kernel32", use_last_error=True)  # noqa: B009
    name = ctypes.create_unicode_buffer(64)
    if not kernel32.GetVolumeInformationW(path.anchor, None, 0, None, None, None, name, 64):
        raise getattr(ctypes, "WinError")(getattr(ctypes, "get_last_error")())  # noqa: B009
    return name.value


@pytest.fixture(params=["drive", "verbatim", "share"])
def base(request: pytest.FixtureRequest, tmp_path: Path) -> str:
    """An empty directory on NTFS, named in each way that reaches it."""
    if (filesystem := _filesystem(tmp_path)) != "NTFS":
        pytest.skip(f"the temporary directory is on {filesystem}, not on NTFS")
    path = str(tmp_path)
    if request.param == "verbatim":  # Win32 does not normalize it. Node.js names every path so.
        return f"\\\\?\\{path}"
    if request.param == "share":  # Through the SMB client of this host.
        path = f"\\\\localhost\\{path[0]}${path[2:]}"
        if not os.path.isdir(path):
            pytest.skip("this host has no administrative share")
    return path


def test_a_directory_has_other_names_with_a_colon(base: str) -> None:
    lock = f"{base}\\x.lock"
    os.mkdir(lock)
    Path(lock, "owner.json").write_bytes(b"{}")
    for alias in (f"{lock}::$INDEX_ALLOCATION", f"{lock}:$I30:$INDEX_ALLOCATION"):
        assert stat.S_ISDIR(os.lstat(alias).st_mode), alias
        assert os.path.samefile(alias, lock), alias
        with pytest.raises(OSError):
            os.rmdir(alias)
        assert os.listdir(lock) == ["owner.json"], alias


def test_no_directory_is_made_under_a_name_with_a_colon(base: str) -> None:
    """The `.<name>.locktmp` of such a lock name cannot exist, and trying leaves nothing behind."""
    for name in (
        "x.lock::$INDEX_ALLOCATION",
        ".x.lock.locktmp::$INDEX_ALLOCATION",
        "x.lock:s",
        "host:port.lock",
        "NUL:",
    ):
        with pytest.raises(OSError):
            os.mkdir(f"{base}\\.{name}.locktmp")
        assert os.listdir(base) == [], name
