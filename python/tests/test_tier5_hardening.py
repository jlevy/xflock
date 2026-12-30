r"""
Standalone public-API Tier 5 outer-tier hardening tests for `xflock`.

Designed to pass both inside the repository and inside an isolated unpacked sdist tarball
with zero private `xflock._*` imports and zero dependency on `conformance/`.

Covers:
1. Foreign-sibling matrix (`._owner.json`, `.DS_Store`, `Thumbs.db`, `.nfs00000001`)
   across live acquire/contend/release, dead-owner reclaim, and `<lock>/` container siblings.
2. POSIX non-UTF-8 parent directory bytes (with valid UTF-8 lock basename) on Linux/POSIX
   (skipping cleanly only on macOS APFS where the kernel rejects non-UTF-8 filenames).
3. Windows native NTFS directory junctions (`cmd /c mklink /J`), and lock paths longer
   than `MAX_PATH` (260 chars) with and without the `\\?\` prefix.
"""

from __future__ import annotations

import contextlib
import errno
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path

import pytest

from xflock import (
    ForeignEntriesLeftoverError,
    InvalidLockContainerError,
    LockTimeoutError,
    XfLock,
    acquire_xflock,
    clean_xflock,
    release_xflock,
    xflock,
)

FOREIGN_SIBLINGS: tuple[str, ...] = (
    "._owner.json",
    ".DS_Store",
    "Thumbs.db",
    ".nfs00000001",
)
_SAMPLE_TOKEN = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n"


def _spawn_abandoned_lock_holder(lock_path: Path) -> str:
    """Acquire `lock_path` in a short-lived child process that exits without releasing."""
    script = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "from xflock import acquire_xflock\n"
        "lk = acquire_xflock(Path(sys.argv[1]), timeout=2.0, fsync=False)\n"
        "sys.stdout.write(lk.token + '\\n')\n"
        "sys.stdout.flush()\n"
        "os._exit(0)\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", script, str(lock_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    token = res.stdout.strip()
    assert token, f"child did not emit lock token; stderr={res.stderr!r}"
    assert (lock_path / "held" / f"owner-{token}.json").is_file()
    return token


# ---- 1. Foreign-Sibling Matrix ----


@pytest.mark.parametrize("foreign_name", FOREIGN_SIBLINGS)
def test_foreign_sibling_in_lock_dir_contend_and_release(tmp_path: Path, foreign_name: str) -> None:
    """
    A foreign sibling inside `<lock>/held/` must never be deleted during inspection/contention,
    must never block retiring `owner-<token>.json`, and must leave `<lock>/held/` recoverable once
    the foreign entry disappears.
    """
    sentinel = b"foreign-sibling-sentinel"
    lock_path = tmp_path / f"live_{foreign_name.lstrip('.')}.lock"
    lease = acquire_xflock(lock_path, timeout=1.0, fsync=False)
    held_dir = lock_path / "held"
    owner_file = held_dir / f"owner-{lease.token}.json"
    foreign_path = held_dir / foreign_name
    foreign_path.write_bytes(sentinel)

    # Contention fails closed without deleting either the live owner record or foreign sibling.
    with pytest.raises(LockTimeoutError) as contend_exc:
        acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert contend_exc.value.holder_state == "invalid"
    assert contend_exc.value.holder_token is None
    assert owner_file.is_file()
    assert foreign_path.read_bytes() == sentinel

    # Release retires `owner-<token>.json` cleanly. On macOS APFS, kernel `rmdir()` auto-cleans
    # AppleDouble `._*` entries; on all other combinations, release raises
    # ForeignEntriesLeftoverError naming the foreign sibling and leaves the foreign sibling intact.
    if sys.platform == "darwin" and foreign_name.startswith("._"):
        try:
            released = lease.release()
        except ForeignEntriesLeftoverError as exc:
            assert foreign_name in str(exc)
            assert exc.token == lease.token
            assert foreign_name in exc.entries
            assert lease.released is True
            assert not owner_file.exists()
            assert foreign_path.read_bytes() == sentinel
            foreign_path.unlink()
        else:
            assert released is True
            assert lease.released is True
            assert not held_dir.exists()
    else:
        with pytest.raises(ForeignEntriesLeftoverError) as rel_exc:
            lease.release()
        assert foreign_name in str(rel_exc.value)
        assert rel_exc.value.token == lease.token
        assert rel_exc.value.entries == (foreign_name,)
        assert lease.released is True
        assert not owner_file.exists()
        assert foreign_path.read_bytes() == sentinel
        assert lease.release() is False
        foreign_path.unlink()

    # Empty `<lock>/held/` self-heals on next acquire once transient foreign sibling vanishes.
    with xflock(lock_path, timeout=1.0, fsync=False) as reacquired:
        assert isinstance(reacquired, XfLock)
        assert (held_dir / f"owner-{reacquired.token}.json").is_file()
    assert not held_dir.exists()
    assert [p.name for p in lock_path.iterdir()] == [".xflock-f02"]
    assert [p.name for p in tmp_path.iterdir()] == [lock_path.name]
    assert clean_xflock(lock_path) is True
    assert not lock_path.exists()


@pytest.mark.parametrize("foreign_name", FOREIGN_SIBLINGS)
def test_foreign_sibling_with_dead_holder_and_container_sibling(
    tmp_path: Path, foreign_name: str
) -> None:
    """
    Dead-owner reclaim respects foreign siblings:
    - A foreign sibling inside `<lock>/held/` blocks silent auto-reclaim (fail-closed) without
      deleting the foreign sibling; operator `release_xflock(token=...)` still retires the
      dead owner record cleanly while preserving the foreign sibling.
    - A foreign sibling inside `<lock>/` (alongside `.xflock-f02`) is preserved untouched across
      acquire, contention, dead-owner reclaim, and release, and blocks `clean_xflock` without
      removing `.xflock-f02`.
    """
    sentinel = b"preserve-foreign-data"

    # Part A: dead holder + foreign sibling inside `<lock>/held/`.
    lock_a = tmp_path / f"dead_{foreign_name.lstrip('.')}.lock"
    dead_tok = _spawn_abandoned_lock_holder(lock_a)
    held_a = lock_a / "held"
    dead_owner_file = held_a / f"owner-{dead_tok}.json"
    foreign_a = held_a / foreign_name
    foreign_a.write_bytes(sentinel)

    with pytest.raises(LockTimeoutError) as reclaim_exc:
        acquire_xflock(lock_a, timeout=0.0, reclaim_dead=True, fsync=False)
    assert reclaim_exc.value.holder_state == "invalid"
    assert dead_owner_file.is_file()
    assert foreign_a.read_bytes() == sentinel

    if sys.platform == "darwin" and foreign_name.startswith("._"):
        try:
            op_released = release_xflock(lock_a, token=dead_tok)
        except ForeignEntriesLeftoverError as exc:
            assert foreign_name in str(exc)
            assert exc.token == dead_tok
            assert foreign_name in exc.entries
            assert not dead_owner_file.exists()
            assert foreign_a.read_bytes() == sentinel
            foreign_a.unlink()
        else:
            assert op_released is True
            assert not held_a.exists()
    else:
        with pytest.raises(ForeignEntriesLeftoverError) as op_exc:
            release_xflock(lock_a, token=dead_tok)
        assert foreign_name in str(op_exc.value)
        assert op_exc.value.token == dead_tok
        assert op_exc.value.entries == (foreign_name,)
        assert not dead_owner_file.exists()
        assert foreign_a.read_bytes() == sentinel
        foreign_a.unlink()

    recovered = acquire_xflock(lock_a, timeout=1.0, fsync=False)
    assert recovered.release() is True
    assert not held_a.exists()
    assert clean_xflock(lock_a) is True

    # Part B: foreign sibling inside `<lock>/` container alongside `.xflock-f02`.
    lock_b = tmp_path / f"container_{foreign_name.lstrip('.')}.lock"
    with xflock(lock_b, timeout=1.0, fsync=False):
        pass
    container_foreign = lock_b / foreign_name
    container_foreign.write_bytes(sentinel)

    # Live acquire -> contend -> release respects container foreign sibling without failing release.
    live = acquire_xflock(lock_b, timeout=1.0, fsync=False)
    with pytest.raises(LockTimeoutError) as live_exc:
        acquire_xflock(lock_b, timeout=0.0, fsync=False)
    assert live_exc.value.holder_state == "running"
    assert live_exc.value.holder_token == live.token
    assert container_foreign.read_bytes() == sentinel
    assert live.release() is True
    assert container_foreign.read_bytes() == sentinel

    # Dead-owner reclaim -> release respects container foreign sibling.
    _spawn_abandoned_lock_holder(lock_b)
    reclaimed = acquire_xflock(lock_b, timeout=2.0, reclaim_dead=True, fsync=False)
    assert container_foreign.read_bytes() == sentinel
    assert reclaimed.release() is True
    assert container_foreign.read_bytes() == sentinel
    assert not (lock_b / "held").exists()

    # `clean_xflock` refuses with InvalidLockContainerError(not_empty) and preserves `.xflock-f02`.
    with pytest.raises(InvalidLockContainerError) as clean_exc:
        clean_xflock(lock_b)
    assert clean_exc.value.reason == "not_empty"
    assert foreign_name in clean_exc.value.entries
    assert (lock_b / ".xflock-f02").is_file()
    assert container_foreign.read_bytes() == sentinel
    container_foreign.unlink()
    assert clean_xflock(lock_b) is True
    assert not lock_b.exists()


# ---- 2. Non-UTF-8 POSIX Parent Directory Path ----


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX non-UTF-8 parent path test")
def test_non_utf8_posix_parent_directory_and_basename_rejection(tmp_path: Path) -> None:
    """
    Valid UTF-8 lock basenames inside a POSIX non-UTF-8 parent directory acquire, contend,
    and release cleanly on filesystems accepting raw byte names (Linux); invalid non-UTF-8
    lock basenames are always rejected up front with `ValueError` per `XF-NAM-02`.
    """
    # Non-UTF-8 lock basename is rejected before any filesystem syscall on all POSIX platforms.
    bad_lock_path = tmp_path / os.fsdecode(b"bad_\xff_name.lock")
    with pytest.raises(ValueError, match="invalid lock path name"):
        acquire_xflock(bad_lock_path, timeout=0.0, fsync=False)

    non_utf8_parent = tmp_path / os.fsdecode(b"parent_\xff_dir")
    try:
        os.mkdir(non_utf8_parent)
    except OSError as exc:
        if sys.platform == "darwin" and exc.errno in {errno.EILSEQ, errno.EINVAL}:
            pytest.skip("macOS APFS rejects non-UTF-8 POSIX filenames at the kernel level")
        raise

    lock_path = non_utf8_parent / "valid.lock"
    lease = acquire_xflock(lock_path, timeout=1.0, fsync=False)
    assert (lock_path / "held" / f"owner-{lease.token}.json").is_file()

    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert exc_info.value.holder_state == "running"
    assert exc_info.value.holder_token == lease.token

    assert lease.release() is True
    assert not (lock_path / "held").exists()

    with xflock(lock_path, timeout=1.0, fsync=False) as ctx_lease:
        assert (lock_path / "held" / f"owner-{ctx_lease.token}.json").is_file()
    assert os.listdir(non_utf8_parent) == ["valid.lock"]
    assert os.listdir(lock_path) == [".xflock-f02"]
    assert clean_xflock(lock_path) is True
    assert os.listdir(non_utf8_parent) == []


# ---- 3. Windows Native NTFS Junction & >260-Char Paths ----


def _windows_long_paths_enabled() -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    key_path = "SYSTEM\\CurrentControlSet\\Control\\FileSystem"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
        try:
            return winreg.QueryValueEx(key, "LongPathsEnabled")[0] == 1
        except FileNotFoundError:
            return False


@contextlib.contextmanager
def _windows_long_directory(tmp_path: Path) -> Generator[Path, None, None]:
    """Make a directory whose name has more than 260 characters, given with a `\\\\?\\` prefix."""
    base = str(tmp_path.resolve())
    long_root = Path(base if base.startswith("\\\\?\\") else f"\\\\?\\{base}") / "longpath_root"
    directory = long_root
    idx = 0
    while len(str(directory)) < 275:
        directory = directory / f"seg_{idx:02d}_0123456789abcdef0123456789"
        idx += 1
    try:
        os.makedirs(directory)
        yield directory
    finally:
        if long_root.exists():
            shutil.rmtree(long_root)


def _exercise_long_path(lock_path: Path) -> None:
    length = len(str(lock_path).removeprefix("\\\\?\\"))
    assert length > 260, f"expected >260 char lock path, got {length}"

    lease = acquire_xflock(lock_path, timeout=2.0, fsync=False)
    assert (lock_path / "held" / f"owner-{lease.token}.json").is_file()

    with pytest.raises(LockTimeoutError) as contend_exc:
        acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert contend_exc.value.holder_state == "running"
    assert contend_exc.value.holder_token == lease.token

    assert lease.release() is True
    assert not (lock_path / "held").exists()

    with xflock(lock_path, timeout=2.0, fsync=False) as ctx_lease:
        assert (lock_path / "held" / f"owner-{ctx_lease.token}.json").is_file()
    assert not (lock_path / "held").exists()
    assert list(lock_path.parent.iterdir()) == [lock_path]
    assert [p.name for p in lock_path.iterdir()] == [".xflock-f02"]
    assert clean_xflock(lock_path) is True
    assert not lock_path.exists()


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows native NTFS junction and verbatim >260-char path test",
)
def test_windows_native_ntfs_junction_and_verbatim_long_path(tmp_path: Path) -> None:
    """
    On native Windows NTFS:
    - Real directory junctions (`cmd /c mklink /J`) at `<lock>` or `<lock>/held` are
      refused with `NotADirectoryError` without clobbering the junction or its target.
    - `\\\\?\\` verbatim lock paths strictly exceeding `MAX_PATH` (260 chars) acquire,
      contend, release, and clean cleanly.
    """
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

    # 1. Native NTFS directory junction (`cmd /c mklink /J`).
    target_dir = tmp_path / "junction_target"
    target_dir.mkdir()
    sentinel = target_dir / "keep.txt"
    sentinel.write_text("untouched", encoding="utf-8")

    junction_lock = tmp_path / "junction.lock"
    lock_with_jheld = tmp_path / "jheld.lock"
    lock_with_jheld.mkdir()
    (lock_with_jheld / ".xflock-f02").write_bytes(b"")
    junction_held = lock_with_jheld / "held"
    try:
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_lock), str(target_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        with pytest.raises(NotADirectoryError):
            acquire_xflock(junction_lock, timeout=0.0, fsync=False)
        with pytest.raises(NotADirectoryError):
            release_xflock(junction_lock, token=_SAMPLE_TOKEN)
        jstat = os.lstat(junction_lock)
        assert (getattr(jstat, "st_file_attributes", 0) & reparse_attr) != 0
        assert sentinel.read_text(encoding="utf-8") == "untouched"

        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_held), str(target_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        with pytest.raises(NotADirectoryError):
            acquire_xflock(lock_with_jheld, timeout=0.0, fsync=False)
        assert sentinel.read_text(encoding="utf-8") == "untouched"
    finally:
        for jp in (junction_lock, junction_held):
            if jp.exists() or jp.is_symlink():
                os.rmdir(jp)

    # 2. `\\?\` verbatim path strictly > 260 chars.
    with _windows_long_directory(tmp_path) as deep_parent:
        _exercise_long_path(deep_parent / "verbatim_long.lock")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows long path test")
def test_windows_long_path_without_a_prefix(tmp_path: Path) -> None:
    """
    Python passes a path to Windows as it is, so a long one without the `\\\\?\\` prefix works
    exactly where the system setting `LongPathsEnabled` allows it.
    """
    if not _windows_long_paths_enabled():
        pytest.skip("LongPathsEnabled is 0, so Windows refuses long paths without a prefix")
    with _windows_long_directory(tmp_path) as deep_parent:
        _exercise_long_path(Path(str(deep_parent).removeprefix("\\\\?\\")) / "plain_long.lock")
