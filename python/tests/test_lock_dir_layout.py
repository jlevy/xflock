"""
The layout of a lock: `<lock>/` stays, `<lock>/held/` holds the record while the lock is held, and
`<lock>/` keeps the `stage-`, `retire-` and `clean-` entries.

Also the two refusals that come with it: a lock of xflock 0.2 or earlier, and a `<lock>` that
another user made in a sticky directory.
"""

from __future__ import annotations

import errno
import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import xflock
import xflock._cli as cli
import xflock._protocol as _protocol
import xflock.locking as ml

_OLD_TOKEN = "20261201T000000Z-004242-0oldversion0record0"


def _held(lock_path: Path) -> Path:
    return lock_path / "held"


def _snapshot(directory: Path) -> dict[str, bytes | None]:
    """The names in `directory`, with the bytes of each file."""
    return {p.name: (p.read_bytes() if p.is_file() else None) for p in sorted(directory.iterdir())}


def _write_old_record(lock_path: Path) -> str:
    """A record as xflock 0.2 or earlier publishes it: in `<lock>` itself."""
    lock_path.mkdir()
    name = f"owner-{_OLD_TOKEN}.json"
    record = {
        "xflock": "f01",
        "token": _OLD_TOKEN,
        "host": "old-host",
        "pid": 4242,
        "machine_id": None,
        "boot_id": None,
        "pidns": None,
        "timens": None,
        "start": None,
    }
    (lock_path / name).write_text(json.dumps(record), encoding="utf-8")
    return name


def _old_lock_text(lock_path: Path, sibling: Path) -> str:
    """The text of the contract, written out."""
    return (
        f"lock {lock_path} is held by xflock 0.2 or earlier "
        f"({lock_path / f'owner-{_OLD_TOKEN}.json'} names its process), and this version cannot "
        f"share a lock with it: stop every program that uses xflock 0.2 or earlier on this lock, "
        f"delete {lock_path} and, if present, {sibling}, upgrade those programs to xflock 0.3 or "
        f"later, and run this again"
    )


#
# ---- Locks of xflock 0.2 and earlier (rule 9) ----


@pytest.mark.parametrize(
    ("name", "sibling_name"),
    [("app.lock", ".app.lock.locktmp"), (".app.lock", ".app.lock.locktmp")],
)
def test_acquire_over_an_old_record_fails_at_once_and_changes_nothing(
    tmp_path: Path, name: str, sibling_name: str
) -> None:
    lock_path = tmp_path / name
    _write_old_record(lock_path)
    before = _snapshot(lock_path)
    began = time.monotonic()
    with pytest.raises(xflock.XfLockError) as exc_info:
        xflock.acquire_xflock(lock_path, timeout=30.0)
    assert time.monotonic() - began < 5.0
    assert type(exc_info.value) is xflock.XfLockError
    assert str(exc_info.value) == _old_lock_text(lock_path, tmp_path / sibling_name)
    assert exc_info.value.lock_path == lock_path
    assert _snapshot(lock_path) == before
    assert os.listdir(tmp_path) == [name]

    # The command line prints the same text in full, and exits as for other lock errors.
    assert cli.main(["run", str(lock_path), "--", sys.executable, "-c", "pass"]) == cli.EXIT_IO
    assert _snapshot(lock_path) == before


def test_inspection_reports_an_old_record_with_the_same_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lock_path = tmp_path / "app.lock"
    _write_old_record(lock_path)
    before = _snapshot(lock_path)
    info = xflock.inspect_xflock(lock_path)
    assert (info.status, info.invalid_reason) == ("invalid", "unsupported_format")
    assert info.detail == _old_lock_text(lock_path, tmp_path / ".app.lock.locktmp")
    assert (info.token, info.record_token, info.owner) == (None, None, None)
    assert _snapshot(lock_path) == before

    # The command line shows the text, without the hint for a newer format.
    assert cli.main(["inspect", str(lock_path)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"detail: {info.detail}\n" in out
    assert "hint" not in out and "newer" not in out

    assert cli.main(["run", str(lock_path), "--", sys.executable, "-c", "pass"]) == cli.EXIT_IO
    err = capsys.readouterr().err
    assert err == f"xflock: {_old_lock_text(lock_path, tmp_path / '.app.lock.locktmp')}\n"


#
# ---- `<lock>` itself (rules 4, 5 and 7) ----


def test_nothing_removes_the_lock_directory(tmp_path: Path) -> None:
    """Not release, timeout, a failed acquire, pruning or a dead holder's reclaim."""
    lock_path = tmp_path / "kept.lock"
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    assert sorted(os.listdir(lock_path)) == ["held"]
    with pytest.raises(xflock.LockTimeoutError):
        xflock.acquire_xflock(lock_path, timeout=0.0)
    assert ml._prune_expired_entries(_held(lock_path), now_s=time.time() + 10_000) is False  # pyright: ignore[reportPrivateUsage]
    assert sorted(os.listdir(lock_path)) == ["held"]
    assert xflock.release_xflock(lock_path, token=lease.token) is True
    assert os.listdir(lock_path) == []
    assert xflock.release_xflock(lock_path, token=lease.token) is False
    assert os.listdir(tmp_path) == ["kept.lock"]

    def interrupted(*_args: Any, **_kwargs: Any) -> None:
        raise KeyboardInterrupt

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(ml, "_finish_acquisition", interrupted)
        with pytest.raises(KeyboardInterrupt):
            xflock.acquire_xflock(lock_path, timeout=0.0)
    assert os.listdir(lock_path) == []
    assert os.listdir(tmp_path) == ["kept.lock"]


def test_foreign_entries_in_the_lock_directory_block_nothing(tmp_path: Path) -> None:
    """
    `<lock>` belongs to xflock, but names that it does not make there, such as `.DS_Store`,
    stay and are ignored, also when they are old. Foreign entries in `held` count as before.
    """
    lock_path = tmp_path / "shared.lock"
    lock_path.mkdir()
    foreign = {
        ".DS_Store": b"finder",
        "notes.txt": b"keep",
        "held.bak": b"x",
        f"owner-{_protocol._new_lock_token()}.json.tmp": b"{}",
        f"retire-{_protocol._new_lock_token()}.bak": b"",
    }
    for name, data in foreign.items():
        (lock_path / name).write_bytes(data)
    (lock_path / "stage-report").mkdir()
    old = time.time() - 10 * _protocol._ENTRY_RETENTION_S
    for entry in lock_path.iterdir():
        os.utime(entry, (old, old))
    before = _snapshot(lock_path)

    assert xflock.inspect_xflock(lock_path).status == "unlocked"
    with xflock.xflock(lock_path, timeout=0.0, fsync=False) as lease:
        info = xflock.inspect_xflock(lock_path)
        assert (info.status, info.token, info.foreign_entries) == ("locked", lease.token, ())
        with pytest.raises(xflock.LockTimeoutError) as exc_info:
            xflock.acquire_xflock(lock_path, timeout=0.0)
        assert exc_info.value.holder_token == lease.token
        ml._LAST_PRUNE_MONO.clear()  # pyright: ignore[reportPrivateUsage]
        ml._prune_expired_entries(_held(lock_path), now_s=time.time())  # pyright: ignore[reportPrivateUsage]
    assert _snapshot(lock_path) == before

    lease = xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False)
    (_held(lock_path) / ".DS_Store").write_bytes(b"in held")
    with pytest.raises(xflock.ForeignEntriesLeftoverError) as left:
        lease.release()
    assert left.value.entries == (".DS_Store",)
    assert _snapshot(_held(lock_path)) == {".DS_Store": b"in held"}


def test_inspection_creates_nothing(tmp_path: Path) -> None:
    lock_path = tmp_path / "a" / "x.lock"
    assert xflock.inspect_xflock(lock_path).status == "unlocked"
    (tmp_path / "a").mkdir()
    assert xflock.inspect_xflock(lock_path).status == "unlocked"
    assert os.listdir(tmp_path / "a") == []
    lock_path.mkdir()
    assert xflock.inspect_xflock(lock_path).status == "unlocked"
    assert os.listdir(lock_path) == []
    _held(lock_path).mkdir()
    assert xflock.inspect_xflock(lock_path).status == "empty"
    assert os.listdir(lock_path) == ["held"]
    assert os.listdir(_held(lock_path)) == []


#
# ---- Sticky parent directory (rule 10) ----


def _sticky_text(lock_path: Path) -> str:
    parent = lock_path.parent
    return (
        f"refusing to use lock directory {lock_path}: it belongs to another user, and {parent} "
        f"has the sticky bit: use a directory that only the programs that share this lock can "
        f"write, or let the owner of {parent} create {lock_path}"
    )


def _owned_by(
    monkeypatch: pytest.MonkeyPatch, *, lock_uid: int | None = None, record_uid: int | None = None
) -> list[str]:
    """
    Report `lock_uid` as the owner of every lock directory in `lstat`, and `record_uid` as the
    owner of every record in `fstat`. Returns the names that `lstat` was asked about.
    """
    real_lstat, real_fstat = os.lstat, os.fstat
    asked: list[str] = []

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(path, *args, **kwargs)
        if not isinstance(path, int) and Path(path).name.endswith(".lock"):
            asked.append(Path(path).name)
            if lock_uid is not None:
                return os.stat_result((*st[:4], lock_uid, *st[5:]))
        return st

    def fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if record_uid is not None and stat.S_ISREG(st.st_mode):
            return os.stat_result((*st[:4], record_uid, *st[5:]))
        return st

    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(os, "fstat", fstat)
    return asked


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sticky directories")
def test_lock_directory_of_another_user_in_a_sticky_directory_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "shared"
    parent.mkdir()
    lock_path = parent / "x.lock"
    lock_path.mkdir()
    (lock_path / "notes.txt").write_text("keep", encoding="utf-8")
    parent.chmod(0o1777)
    me = os.stat(parent).st_uid
    before = _snapshot(lock_path)

    _owned_by(monkeypatch, lock_uid=me + 1)
    began = time.monotonic()
    with pytest.raises(PermissionError) as exc_info:
        xflock.acquire_xflock(lock_path, timeout=30.0)
    assert time.monotonic() - began < 5.0
    assert exc_info.value.errno == errno.EPERM
    assert exc_info.value.strerror == _sticky_text(lock_path)
    assert _snapshot(lock_path) == before

    # Release and inspection do not apply the rule.
    monkeypatch.undo()
    lease = xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False)
    _owned_by(monkeypatch, lock_uid=me + 1)
    assert xflock.inspect_xflock(lock_path).token == lease.token
    assert lease.release() is True
    monkeypatch.undo()
    assert _snapshot(lock_path) == before
    parent.chmod(0o755)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sticky directories")
@pytest.mark.parametrize("case", ["owner_of_parent", "squashed_nfs_user", "not_sticky"])
def test_sticky_rule_accepts_the_lock_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """
    The owner of the sticky directory made `<lock>`, or this process did, as the file system
    reports it for the record just written: an NFS server can map `root` to another user. And a
    directory that is not sticky is not checked at all.
    """
    parent = tmp_path / "shared"
    parent.mkdir()
    lock_path = parent / "x.lock"
    lock_path.mkdir()
    parent.chmod(0o755 if case == "not_sticky" else 0o1777)
    me = os.stat(parent).st_uid
    if case == "owner_of_parent":
        _owned_by(monkeypatch, record_uid=me + 1)
    elif case == "squashed_nfs_user":
        _owned_by(monkeypatch, lock_uid=me + 7, record_uid=me + 7)
    else:
        asked = _owned_by(monkeypatch, lock_uid=me + 1)
        real_vet = ml._refuse_foreign_dir_in_sticky_parent  # pyright: ignore[reportPrivateUsage]

        def vet(lock_dir: Path, record_uid: int) -> None:
            asked.clear()
            real_vet(lock_dir, record_uid)
            assert asked == [], "looked at <lock> below a directory that is not sticky"

        monkeypatch.setattr(ml, "_refuse_foreign_dir_in_sticky_parent", vet)
    lease = xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert lease.release() is True
    monkeypatch.undo()
    assert os.listdir(lock_path) == []
    parent.chmod(0o755)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sticky directories")
@pytest.mark.parametrize(
    ("target", "code", "outcome"),
    [
        ("parent", errno.EIO, "raised"),
        ("lock_dir", errno.EIO, "raised"),
        ("lock_dir", errno.ENOENT, "staged_again"),
        ("lock_dir", errno.ESTALE, "staged_again"),
    ],
)
def test_sticky_rule_never_goes_on_without_an_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str, code: int, outcome: str
) -> None:
    """A failed lookup is raised, or, if `<lock>` is missing or stale, it stages again."""
    parent = tmp_path / "shared"
    parent.mkdir()
    lock_path = parent / "x.lock"
    parent.chmod(0o1777)
    real_vet = ml._refuse_foreign_dir_in_sticky_parent  # pyright: ignore[reportPrivateUsage]
    failures = [0]

    def failing_lookup(lock_dir: Path, record_uid: int) -> None:
        name, wanted = ("stat", lock_dir.parent) if target == "parent" else ("lstat", lock_dir)
        real_call = getattr(os, name)

        def fail(path: Path) -> os.stat_result:
            if path == wanted:
                failures[0] += 1
                raise OSError(code, os.strerror(code), str(path))
            return real_call(path)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(os, name, fail)
            real_vet(lock_dir, record_uid)

    monkeypatch.setattr(ml, "_refuse_foreign_dir_in_sticky_parent", failing_lookup)
    if outcome == "raised":
        with pytest.raises(OSError) as exc_info:
            xflock.acquire_xflock(lock_path, timeout=30.0)
        assert exc_info.value.errno == code
        assert failures == [1]
    else:
        with pytest.raises(xflock.LockTimeoutError):
            xflock.acquire_xflock(lock_path, timeout=0.2, poll_interval=0.02)
        assert failures[0] > 1
    monkeypatch.undo()
    assert os.listdir(lock_path) == []
    parent.chmod(0o755)
