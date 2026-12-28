"""
The layout of a lock: `<lock>/` stays, `<lock>/held/` holds the record while the lock is held, and
`<lock>/` keeps the `stage-`, `retire-` and `clean-` entries.

Also the two refusals that come with it, a lock of xflock 0.2 or earlier and a `<lock>` that
another user made in a sticky directory, and the marker `<lock>/.xflock` on Linux SMB.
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
import xflock._fs as _fs
import xflock._protocol as _protocol
import xflock.locking as ml

_OLD_TOKEN = "20261201T000000Z-004242-0oldversion0record0"
_LATER_OLD_TOKEN = "20261201T000000Z-004243-1oldversion0record1"


def _held(lock_path: Path) -> Path:
    return lock_path / "held"


def _snapshot(directory: Path) -> dict[str, bytes | None]:
    """The names in `directory`, with the bytes of each file."""
    return {p.name: (p.read_bytes() if p.is_file() else None) for p in sorted(directory.iterdir())}


def _write_old_record(lock_path: Path, token: str = _OLD_TOKEN) -> str:
    """A record as xflock 0.2 or earlier publishes it: in `<lock>` itself."""
    lock_path.mkdir(exist_ok=True)
    name = f"owner-{token}.json"
    record = {
        "xflock": "f01",
        "token": token,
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


def _old_lock_text(lock_path: Path) -> str:
    """The text of the contract, written out."""
    record = lock_path / f"owner-{_OLD_TOKEN}.json"
    return (
        f"lock {lock_path} is held by xflock 0.2 or earlier ({record} names its process), and "
        f"this version cannot share a lock with it: stop every program that uses xflock 0.2 or "
        f"earlier on this lock, delete {record} if it is still there, upgrade those programs to "
        f"xflock 0.3 or later, and run this again"
    )


#
# ---- Locks of xflock 0.2 and earlier (rule 9) ----


@pytest.mark.parametrize("records", [1, 2])
def test_acquire_over_an_old_record_fails_at_once_and_changes_nothing(
    tmp_path: Path, records: int
) -> None:
    """With several records, the text names the first in sorted order."""
    lock_path = tmp_path / "app.lock"
    if records > 1:
        _write_old_record(lock_path, _LATER_OLD_TOKEN)
    _write_old_record(lock_path)
    before = _snapshot(lock_path)
    began = time.monotonic()
    with pytest.raises(xflock.XfLockError) as exc_info:
        xflock.acquire_xflock(lock_path, timeout=30.0)
    assert time.monotonic() - began < 5.0
    assert type(exc_info.value) is xflock.XfLockError
    assert str(exc_info.value) == _old_lock_text(lock_path)
    assert exc_info.value.lock_path == lock_path
    assert _snapshot(lock_path) == before
    assert os.listdir(tmp_path) == ["app.lock"]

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
    assert info.detail == _old_lock_text(lock_path)
    assert (info.token, info.record_token, info.owner) == (None, None, None)
    assert _snapshot(lock_path) == before

    # The command line shows the text, without the hint for a newer format.
    assert cli.main(["inspect", str(lock_path)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"detail: {info.detail}\n" in out
    assert "hint" not in out and "newer" not in out

    assert cli.main(["run", str(lock_path), "--", sys.executable, "-c", "pass"]) == cli.EXIT_IO
    err = capsys.readouterr().err
    assert err == f"xflock: {_old_lock_text(lock_path)}\n"


def test_deleting_only_the_old_record_lets_this_version_acquire(tmp_path: Path) -> None:
    """What the text says to do: the old holder has stopped, and only its record is deleted."""
    lock_path = tmp_path / "app.lock"
    _write_old_record(lock_path)
    sibling = tmp_path / ".app.lock.locktmp"
    sibling.mkdir()
    with pytest.raises(xflock.XfLockError):
        xflock.acquire_xflock(lock_path, timeout=0.0)
    (lock_path / f"owner-{_OLD_TOKEN}.json").unlink()
    with xflock.xflock(lock_path, timeout=0.0, fsync=False) as lease:
        assert xflock.inspect_xflock(lock_path).token == lease.token
    assert os.listdir(lock_path) == []
    assert sibling.is_dir()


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


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
def test_release_through_a_linked_lock_directory_changes_nothing_in_the_target(
    tmp_path: Path,
) -> None:
    """Release looks at `<lock>` before it changes anything, also the time of the record."""
    target = tmp_path / "target.lock"
    lease = xflock.acquire_xflock(target, fsync=False)
    record = _held(target) / f"owner-{lease.token}.json"
    old = time.time() - 1000
    os.utime(record, (old, old))
    mtime_before = os.lstat(record).st_mtime_ns
    before = _snapshot(_held(target))
    link = tmp_path / "link.lock"
    link.symlink_to(target, target_is_directory=True)

    with pytest.raises(NotADirectoryError, match="lock path is a symlink"):
        xflock.release_xflock(link, token=lease.token)
    assert os.lstat(record).st_mtime_ns == mtime_before
    assert _snapshot(_held(target)) == before
    assert sorted(os.listdir(target)) == ["held"]
    assert lease.release() is True


@pytest.mark.parametrize("code", [errno.EACCES, errno.EPERM], ids=["EACCES", "EPERM"])
def test_a_lock_directory_that_exists_is_used_when_mkdir_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """
    An administrator made `<lock>` in a directory that this process cannot write, and `mkdir`
    answers a permission error before `EEXIST`. A missing `<lock>` raises that error, and a
    link or a file there is refused as for `EEXIST`.
    """
    lock_path = tmp_path / "x.lock"
    real_mkdir = os.mkdir

    def mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) == lock_path:
            raise OSError(code, os.strerror(code), str(path))
        real_mkdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "mkdir", mkdir)
    monkeypatch.setattr(_fs, "_WIN_RETRY_S", 0.05)
    with pytest.raises(OSError) as exc_info:
        xflock.acquire_xflock(lock_path, timeout=0.0)
    assert exc_info.value.errno == code
    assert not lock_path.exists()

    lock_path.write_bytes(b"")
    with pytest.raises(NotADirectoryError, match="lock path is not a directory"):
        xflock.acquire_xflock(lock_path, timeout=0.0)
    lock_path.unlink()

    real_mkdir(lock_path)
    with xflock.xflock(lock_path, timeout=0.0, fsync=False) as lease:
        assert xflock.inspect_xflock(lock_path).token == lease.token
    assert os.listdir(lock_path) == []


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
@pytest.mark.parametrize("mode", [0o1777, 0o1733], ids=["1777", "1733"])
def test_lock_directory_of_another_user_in_a_sticky_directory_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int
) -> None:
    """In a sticky directory that anyone can write, such as `/tmp`."""
    parent = tmp_path / "shared"
    parent.mkdir()
    lock_path = parent / "x.lock"
    lock_path.mkdir()
    (lock_path / "notes.txt").write_text("keep", encoding="utf-8")
    parent.chmod(mode)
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
@pytest.mark.parametrize(
    "case", ["owner_of_parent", "squashed_nfs_user", "not_sticky", "team_directory"]
)
def test_sticky_rule_accepts_the_lock_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """
    The owner of the sticky directory made `<lock>`, or this process did, as the file system
    reports it for the record just written: an NFS server can map `root` to another user. And a
    directory that is not sticky, or that others cannot write, such as a team's `1770`
    directory, is not checked at all.
    """
    parent = tmp_path / "shared"
    parent.mkdir()
    lock_path = parent / "x.lock"
    lock_path.mkdir()
    parent.chmod({"not_sticky": 0o777, "team_directory": 0o1770}.get(case, 0o1777))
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
            assert asked == [], "looked at <lock> below a directory that strangers cannot write"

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
    stages: list[Path] = []

    def failing_lookup(lock_dir: Path, record_uid: int) -> None:
        stages.extend(lock_dir.glob("stage-*"))
        name, wanted = ("stat", lock_dir.parent) if target == "parent" else ("lstat", lock_dir)
        real_call = getattr(os, name)

        def fail(path: Path) -> os.stat_result:
            if path == wanted and failures[0] == 0:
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
    else:
        assert xflock.acquire_xflock(lock_path, timeout=30.0).release() is True
        assert len(stages) == 2
    assert failures == [1]
    monkeypatch.undo()
    assert os.listdir(lock_path) == []
    parent.chmod(0o755)


#
# ---- The marker `<lock>/.xflock` on Linux SMB (XF-LAY-07) ----

_Events = list[tuple[str, tuple[str, ...]]]


@pytest.fixture
def smb(monkeypatch: pytest.MonkeyPatch) -> _Events:
    """
    Treat every lock as on a Linux SMB mount, where `held` is not listed (XF-INS-05). Returns,
    in order, each listing of a lock directory and each marker made, with the names that the
    lock directory had at that moment.
    """
    events: _Events = []
    real_listdir, real_create = os.listdir, ml._create_empty_exclusive_file  # pyright: ignore[reportPrivateUsage]

    def listdir(path: str | os.PathLike[str]) -> list[str]:
        names: list[str] = real_listdir(path)
        if Path(path).name.endswith(".lock"):
            events.append(("list", tuple(sorted(names))))
        return names

    def create(path: Path) -> None:
        if path.name == ".xflock":
            events.append(("mark", tuple(sorted(real_listdir(path.parent)))))
        real_create(path)

    def no_look_into(_path: Path) -> bool:
        return False

    monkeypatch.setattr(_fs, "_may_look_into", no_look_into)
    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(ml, "_create_empty_exclusive_file", create)
    return events


def _kinds(events: _Events) -> list[str]:
    return [kind for kind, _ in events]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_smb_marker_is_made_after_a_clean_listing_while_the_stage_is_there(
    tmp_path: Path, smb: _Events
) -> None:
    lock_path = tmp_path / "x.lock"
    old_umask = os.umask(0o027)
    try:
        with xflock.xflock(lock_path, timeout=0.0, fsync=False):
            pass
    finally:
        os.umask(old_umask)
    assert _kinds(smb) == ["list", "mark"]
    for _, names in smb:
        assert len(names) == 1 and names[0].startswith("stage-"), names
    st = os.lstat(lock_path / ".xflock")
    assert (stat.S_ISREG(st.st_mode), st.st_size, stat.S_IMODE(st.st_mode)) == (True, 0, 0o640)
    assert os.listdir(lock_path) == [".xflock"]


def test_smb_marker_is_not_made_when_an_old_record_is_found(tmp_path: Path, smb: _Events) -> None:
    lock_path = tmp_path / "app.lock"
    _write_old_record(lock_path)
    with pytest.raises(xflock.XfLockError, match="xflock 0.2 or earlier"):
        xflock.acquire_xflock(lock_path, timeout=0.0)
    assert _kinds(smb) == ["list"]
    assert os.listdir(lock_path) == [f"owner-{_OLD_TOKEN}.json"]


def test_smb_marker_spares_every_later_listing_until_someone_deletes_it(
    tmp_path: Path, smb: _Events
) -> None:
    lock_path = tmp_path / "x.lock"
    for _ in range(3):
        with xflock.xflock(lock_path, timeout=0.0, fsync=False):
            pass
    with xflock.xflock(lock_path, timeout=0.0, fsync=False):
        with pytest.raises(xflock.LockTimeoutError):
            xflock.acquire_xflock(lock_path, timeout=0.0)
    assert _kinds(smb) == ["list", "mark"]

    (lock_path / ".xflock").unlink()
    with xflock.xflock(lock_path, timeout=0.0, fsync=False):
        pass
    with xflock.xflock(lock_path, timeout=0.0, fsync=False):
        pass
    assert _kinds(smb) == ["list", "mark", "list", "mark"]
    assert os.listdir(lock_path) == [".xflock"]


@pytest.mark.parametrize(
    "code", [errno.EACCES, errno.EEXIST, errno.EIO], ids=["EACCES", "EEXIST", "EIO"]
)
def test_smb_marker_that_cannot_be_made_is_made_by_a_later_stage(
    tmp_path: Path, smb: _Events, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    lock_path = tmp_path / "x.lock"
    real_create = ml._create_empty_exclusive_file  # pyright: ignore[reportPrivateUsage]
    failures = [2]

    def failing_create(path: Path) -> None:
        if path.name == ".xflock" and failures[0] > 0:
            failures[0] -= 1
            raise OSError(code, os.strerror(code), str(path))
        real_create(path)

    monkeypatch.setattr(ml, "_create_empty_exclusive_file", failing_create)
    for _ in range(4):
        with xflock.xflock(lock_path, timeout=0.0, fsync=False):
            pass
    assert _kinds(smb) == ["list", "list", "list", "mark"]
    assert os.listdir(lock_path) == [".xflock"]


@pytest.mark.parametrize(
    ("code", "outcome"),
    [(errno.ESTALE, "staged_again"), (errno.EIO, "raised"), (errno.EACCES, "raised")],
    ids=["ESTALE", "EIO", "EACCES"],
)
def test_smb_marker_lookup_that_fails_is_a_failed_listing(
    tmp_path: Path, smb: _Events, monkeypatch: pytest.MonkeyPatch, code: int, outcome: str
) -> None:
    """Only `ENOENT` leads to the listing. Stale stages again, and anything else is raised."""
    lock_path = tmp_path / "x.lock"
    real_lstat = os.lstat
    failures = [0]

    def lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path).name == ".xflock" and failures[0] == 0:
            failures[0] += 1
            raise OSError(code, os.strerror(code), str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    if outcome == "raised":
        with pytest.raises(OSError) as exc_info:
            xflock.acquire_xflock(lock_path, timeout=30.0)
        assert exc_info.value.errno == code
        assert smb == []
        assert os.listdir(lock_path) == []
    else:
        assert xflock.acquire_xflock(lock_path, timeout=30.0).release() is True
        assert _kinds(smb) == ["list", "mark"]  # Of the second stage.
        assert os.listdir(lock_path) == [".xflock"]
    assert failures == [1]


def test_smb_marker_spares_the_listing_of_an_inspection(
    tmp_path: Path, smb: _Events, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "x.lock"
    lock_path.mkdir()
    assert xflock.inspect_xflock(lock_path).status == "unlocked"
    assert smb == [("list", ())]  # Without the marker, it lists, and it never makes the marker.
    xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False).release()
    smb.clear()
    assert xflock.inspect_xflock(lock_path).status == "unlocked"
    assert smb == []

    real_lstat = os.lstat

    def lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path).name == ".xflock":
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
        return real_lstat(path, *args, **kwargs)

    # If the look at the marker fails, the listing gives the answer.
    monkeypatch.setattr(os, "lstat", lstat)
    assert xflock.inspect_xflock(lock_path).status == "unlocked"
    assert _kinds(smb) == ["list"]


@pytest.mark.usefixtures("smb")
def test_smb_marker_stays_through_release_rollback_pruning_and_inspection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "x.lock"
    lease = xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False)
    marker = lock_path / ".xflock"
    old = time.time() - 10 * _protocol._ENTRY_RETENTION_S
    os.utime(marker, (old, old))
    assert xflock.inspect_xflock(lock_path).foreign_entries == ()
    ml._LAST_PRUNE_MONO.clear()  # pyright: ignore[reportPrivateUsage]
    ml._prune_expired_entries(_held(lock_path), now_s=time.time())  # pyright: ignore[reportPrivateUsage]
    assert lease.release() is True
    assert xflock.inspect_xflock(lock_path).status == "unlocked"

    def interrupted(*_args: Any, **_kwargs: Any) -> None:
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(ml, "_finish_acquisition", interrupted)
        with pytest.raises(KeyboardInterrupt):
            xflock.acquire_xflock(lock_path, timeout=0.0)
    with xflock.xflock(lock_path, timeout=5.0, fsync=False):
        pass
    assert os.listdir(lock_path) == [".xflock"]
    assert os.lstat(marker).st_mtime == pytest.approx(old)


def test_no_marker_off_smb(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing makes the marker, looks for it, or removes it, unless `held` is not listed."""
    asked: list[str] = []
    real_lstat = os.lstat

    def lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path).name == ".xflock":
            asked.append(str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    lock_path = tmp_path / "x.lock"
    with xflock.xflock(lock_path, timeout=5.0, fsync=False) as lease:
        with pytest.raises(xflock.LockTimeoutError):
            xflock.acquire_xflock(lock_path, timeout=0.0)
        assert xflock.inspect_xflock(lock_path).token == lease.token
    assert asked == []
    assert os.listdir(lock_path) == []

    # Someone else's file of that name is a foreign entry like any other.
    (lock_path / ".xflock").write_bytes(b"theirs")
    with xflock.xflock(lock_path, timeout=5.0, fsync=False):
        pass
    assert asked == []
    assert _snapshot(lock_path) == {".xflock": b"theirs"}
