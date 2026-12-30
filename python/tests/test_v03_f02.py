"""Dedicated tests for v0.3.0 `f02` container format, Option 3B SMB, Issue #36 ergonomics, and bugfixes."""

from __future__ import annotations

import errno
import importlib
import logging
import os
import pickle
import shlex
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal, cast

import pytest

from xflock import (
    InvalidLockContainerError,
    LockCancelledError,
    LockInfo,
    LockInvalidReason,
    LockOwner,
    LockStatus,
    XfLock,
    XfLockError,
    acquire_xflock,
    clean_xflock,
    format_release_command,
    inspect_xflock,
    is_valid_lock_name,
    release_xflock,
    xflock,
)

_protocol: Any = importlib.import_module("xflock._protocol")
_fs: Any = importlib.import_module("xflock._fs")
_locking: Any = importlib.import_module("xflock.locking")


#
# ---- Adversarial f02 container invariants ----


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
def test_symlink_to_valid_f02_container_refused_everywhere(tmp_path: Path) -> None:
    real_lock = tmp_path / "real.lock"
    lease = acquire_xflock(real_lock, fsync=False)
    try:
        sym = tmp_path / "link.lock"
        sym.symlink_to(real_lock, target_is_directory=True)
        for fn in (
            lambda: acquire_xflock(sym, timeout=0.0, fsync=False),
            lambda: inspect_xflock(sym),
            lambda: release_xflock(sym, token=lease.token),
            lambda: clean_xflock(sym),
        ):
            with pytest.raises(NotADirectoryError):
                fn()
        assert (real_lock / "held" / f"owner-{lease.token}.json").is_file()
    finally:
        assert lease.release() is True


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sticky-bit parent check (XF-PUB-08)")
def test_sticky_parent_ownership_check_follows_symlinked_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """XF-PUB-08 uses `stat(<parent>)` so symlinked `/tmp -> /private/tmp` enforces ownership."""
    real_sticky = tmp_path / "real_tmp"
    real_sticky.mkdir()
    sticky_link = tmp_path / "tmp_link"
    sticky_link.symlink_to(real_sticky, target_is_directory=True)

    lock_path = sticky_link / "victim.lock"
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")

    real_stat = os.stat
    real_lstat = os.lstat
    my_uid = os.geteuid()
    attacker_uid = my_uid + 1234
    parent_uid = my_uid + 5678

    def fake_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        st = real_stat(path, *args, **kwargs)
        if Path(path) == sticky_link:
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o1777,
                st_uid=parent_uid,
                st_gid=st.st_gid,
                st_dev=st.st_dev,
                st_ino=st.st_ino,
            )
        return st

    def fake_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        st = real_lstat(path, *args, **kwargs)
        if Path(path) == lock_path:
            return SimpleNamespace(
                st_mode=st.st_mode,
                st_uid=attacker_uid,
                st_gid=st.st_gid,
                st_dev=st.st_dev,
                st_ino=st.st_ino,
                st_mtime=st.st_mtime,
                st_ctime=st.st_ctime,
                st_size=st.st_size,
            )
        return st

    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    with pytest.raises(PermissionError, match="sticky world-writable") as exc_info:
        acquire_xflock(lock_path, timeout=0.0, fsync=False)
    # S12: never leak private `_StickyOwnershipError` class to callers.
    assert type(exc_info.value) is PermissionError


def test_preexisting_f02_container_on_linux_fuse_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """XF-NAM-05 checks `<lock>` itself even when `.xflock-f02` already exists."""
    lock_path = tmp_path / "fuse.lock"
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")

    def fake_magic(path: Path) -> int | None:
        return 0x65735546 if path == lock_path else None

    monkeypatch.setattr(_fs, "_linux_statfs_magic", fake_magic)
    with pytest.raises(OSError, match="FUSE mount") as exc_info:
        acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert exc_info.value.errno == errno.ENOTSUP
    assert not (lock_path / "held").exists()


def test_app_data_dir_with_held_subdir_untouched_and_zero_writes(tmp_path: Path) -> None:
    """An unmarked directory containing `held/` is refused without creating `.xflock-f02`."""
    app_data = tmp_path / "app_data"
    (app_data / "held").mkdir(parents=True)
    precious = app_data / "held" / "state.db"
    precious.write_text("important", encoding="utf-8")

    with pytest.raises(InvalidLockContainerError) as exc_info:
        acquire_xflock(app_data, timeout=0.0, fsync=False)
    assert exc_info.value.reason == "not_a_lock"
    assert exc_info.value.entries == ("held",)
    assert not (app_data / ".xflock-f02").exists()
    assert precious.read_text(encoding="utf-8") == "important"

    info = inspect_xflock(app_data)
    assert info.status == "invalid"
    assert info.invalid_reason == "not_a_lock"
    assert info.release_command() is None


def test_concurrent_init_races_vanishing_peer_and_completed_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Non-SMB 5-step init handles:
    1. A peer's `.init-<TOKEN>` vanishing between `listdir` and `lstat` (retries cleanly).
    2. A racing peer finishing Step 2.5 and creating `stage-*`/`held/` before Step 2.4
       (Step 2.4 sees `.xflock-f02` first and succeeds cleanly).
    3. Own `.init-<TOKEN>` pruned before cleanup `unlink` (`ENOENT` suppressed).
    """
    # Case 1: vanishing peer `.init-<TOKEN>` during Step 2.4.
    lock1 = tmp_path / "race_vanish.lock"
    lock1.mkdir()
    peer_tok = _protocol._new_lock_token()
    peer_init = lock1 / f".init-{peer_tok}"
    peer_init.write_bytes(b"")

    real_lstat = os.lstat
    vanished = [False]

    def vanish_peer_on_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == peer_init and not vanished[0]:
            vanished[0] = True
            peer_init.unlink()
            raise FileNotFoundError(errno.ENOENT, "vanished peer init", str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", vanish_peer_on_lstat)
    with xflock(lock1, timeout=0.5, fsync=False):
        assert vanished == [True]
        assert (lock1 / ".xflock-f02").is_file()
    monkeypatch.undo()

    # Case 2: racing peer commits `.xflock-f02` and creates `stage-*` before Step 2.4 listdir.
    lock2 = tmp_path / "race_winner.lock"
    lock2.mkdir()
    real_listdir = os.listdir
    listdir_count = [0]

    def peer_finishes_before_second_listdir(path: Any = ".") -> list[str]:
        if Path(path) == lock2:
            listdir_count[0] += 1
            if listdir_count[0] == 2:
                (lock2 / ".xflock-f02").write_bytes(b"")
                (lock2 / f"stage-{_protocol._new_lock_token()}").mkdir()
        return cast("list[str]", real_listdir(path))

    monkeypatch.setattr(os, "listdir", peer_finishes_before_second_listdir)
    with xflock(lock2, timeout=0.5, fsync=False):
        assert listdir_count[0] == 2
        assert (lock2 / ".xflock-f02").is_file()
    monkeypatch.undo()

    # Case 3: own `.init-*` disappears right before rename (peer beat us to `.xflock-f02`).
    lock3 = tmp_path / "race_pruned_own.lock"
    lock3.mkdir()
    real_rename = os.rename
    intercepted = [False]

    def vanish_own_init_on_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        if (
            Path(src).name.startswith(".init-")
            and Path(dst).name == ".xflock-f02"
            and not intercepted[0]
        ):
            intercepted[0] = True
            Path(src).unlink()
            (lock3 / ".xflock-f02").write_bytes(b"")
            raise FileNotFoundError(errno.ENOENT, "own init pruned", str(src))
        real_rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", vanish_own_init_on_rename)
    with xflock(lock3, timeout=0.5, fsync=False):
        assert intercepted == [True]
        assert (lock3 / ".xflock-f02").is_file()


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="POSIX non-root read-only parent check",
)
def test_precreated_container_works_under_readonly_parent(tmp_path: Path) -> None:
    """When `<lock>/` already exists, acquire and release work under a read-only `<parent>/`."""
    ro_parent = tmp_path / "ro_parent"
    ro_parent.mkdir()
    lock_path = ro_parent / "service.lock"
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")
    ro_parent.chmod(0o555)
    try:
        with xflock(lock_path, timeout=0.5, fsync=False) as lease:
            assert (lock_path / "held" / f"owner-{lease.token}.json").is_file()
        assert not (lock_path / "held").exists()
        assert (lock_path / ".xflock-f02").is_file()
    finally:
        ro_parent.chmod(0o755)


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB simulated on POSIX")
def test_linux_smb_option_3b_never_lists_container_or_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Option 3B (XF-INS-05): zero `listdir`/`scandir` on `<lock>/` or `<lock>/held/` on SMB."""
    lock_path = tmp_path / "smb3b.lock"
    held_dir = lock_path / "held"

    def _always_true(_p: Path) -> bool:
        return True

    def _always_false(_p: Path) -> bool:
        return False

    monkeypatch.setattr(_fs, "_is_linux_smb_filesystem", _always_true)
    monkeypatch.setattr(_fs, "_may_look_into", _always_false)
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _always_false)

    real_listdir, real_scandir = os.listdir, os.scandir

    def forbid_list(real: Any) -> Any:
        def wrapped(path: Any = ".", *args: Any, **kwargs: Any) -> Any:
            if not isinstance(path, int) and Path(path) in (lock_path, held_dir):
                pytest.fail(f"{real.__name__}({path}) violated Option 3B on Linux SMB")
            return real(path, *args, **kwargs)

        return wrapped

    monkeypatch.setattr(os, "listdir", forbid_list(real_listdir))
    monkeypatch.setattr(os, "scandir", forbid_list(real_scandir))

    # Pre-init unmarked dir inspects as `unlisted` without listing `<lock>/`.
    lock_path.mkdir()
    info_unmarked = inspect_xflock(lock_path)
    assert info_unmarked.status == "unlisted"

    # First-time init + acquire + inspect + release all perform zero listings!
    lease = acquire_xflock(lock_path, timeout=0.5, fsync=False)
    assert (lock_path / ".xflock-f02").is_file()
    info_held = inspect_xflock(lock_path)
    assert info_held.status == "unlisted"
    assert lease.release() is True


def test_clean_xflock_semantics_and_never_unlinks_marker_when_not_empty(tmp_path: Path) -> None:
    lock_path = tmp_path / "clean_test.lock"
    # Absent -> False
    assert clean_xflock(lock_path) is False

    # Held -> raises InvalidLockContainerError(reason="not_empty"), marker untouched
    lease = acquire_xflock(lock_path, fsync=False)
    with pytest.raises(InvalidLockContainerError) as exc_held:
        clean_xflock(lock_path)
    assert exc_held.value.reason == "not_empty"
    assert exc_held.value.entries == ("held",)
    assert (lock_path / ".xflock-f02").is_file()
    assert lease.release() is True

    # Leftover foreign file `.DS_Store` -> raises not_empty, marker untouched
    ds_store = lock_path / ".DS_Store"
    ds_store.write_bytes(b"finder")
    with pytest.raises(InvalidLockContainerError) as exc_ds:
        clean_xflock(lock_path)
    assert exc_ds.value.reason == "not_empty"
    assert exc_ds.value.entries == (".DS_Store",)
    assert (lock_path / ".xflock-f02").is_file()
    ds_store.unlink()

    # Leftover `stage-*` -> raises not_empty, marker untouched
    stage = lock_path / f"stage-{_protocol._new_lock_token()}"
    stage.mkdir()
    with pytest.raises(InvalidLockContainerError) as exc_stage:
        clean_xflock(lock_path)
    assert exc_stage.value.reason == "not_empty"
    assert exc_stage.value.entries == (stage.name,)
    assert (lock_path / ".xflock-f02").is_file()
    stage.rmdir()

    # Idle container -> True and directory removed
    assert clean_xflock(lock_path) is True
    assert not lock_path.exists()
    assert clean_xflock(lock_path) is False

    # Legacy f01 lock -> InvalidLockContainerError(reason="legacy_f01_lock")
    f01 = tmp_path / "old_f01.lock"
    f01.mkdir()
    tok = _protocol._new_lock_token()
    (f01 / f"owner-{tok}.json").write_text('{"xflock":"f01"}\n', encoding="utf-8")
    with pytest.raises(InvalidLockContainerError) as exc_f01:
        clean_xflock(f01)
    assert exc_f01.value.reason == "legacy_f01_lock"
    assert exc_f01.value.record_token == tok

    # Non-lock directory -> InvalidLockContainerError(reason="not_a_lock")
    other = tmp_path / "plain_dir"
    other.mkdir()
    with pytest.raises(InvalidLockContainerError) as exc_other:
        clean_xflock(other)
    assert exc_other.value.reason == "not_a_lock"


def test_release_succeeds_without_marker_and_locktmp_name_is_valid(tmp_path: Path) -> None:
    """XF-RET-03: missing `.xflock-f02` does not block release; `.locktmp` names are now valid."""
    assert is_valid_lock_name("app.locktmp") is True
    lock_path = tmp_path / "app.locktmp"
    lease = acquire_xflock(lock_path, fsync=False)
    (lock_path / ".xflock-f02").unlink()
    assert lease.release() is True
    assert not (lock_path / "held").exists()


def test_hot_path_acquire_verifies_container_only_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "hot.lock"
    with xflock(lock_path, fsync=False):
        pass

    calls = [0]
    real_ensure = _locking._ensure_container_dir

    def spy_ensure(*args: Any, **kwargs: Any) -> Path:
        calls[0] += 1
        return real_ensure(*args, **kwargs)

    monkeypatch.setattr(_locking, "_ensure_container_dir", spy_ensure)
    with xflock(lock_path, fsync=False):
        pass
    assert calls == [1]


def test_f01_legacy_lock_and_f01_record_inside_f02_are_refused(tmp_path: Path) -> None:
    # Legacy f01 directory at <lock>
    f01 = tmp_path / "legacy.lock"
    f01.mkdir()
    tok = _protocol._new_lock_token()
    (f01 / f"owner-{tok}.json").write_text('{"xflock":"f01"}\n', encoding="utf-8")

    with pytest.raises(InvalidLockContainerError) as exc_info:
        acquire_xflock(f01, timeout=0.0, fsync=False)
    assert exc_info.value.reason == "legacy_f01_lock"
    assert exc_info.value.record_token == tok

    info = inspect_xflock(f01)
    assert info.status == "invalid"
    assert info.invalid_reason == "legacy_f01_lock"
    assert info.record_token == tok
    assert info.release_command() is None

    # f01 record planted inside an f02 `<lock>/held/` is rejected as unsupported format.
    f02_bad = tmp_path / "f01_inside_f02.lock"
    f02_bad.mkdir()
    (f02_bad / ".xflock-f02").write_bytes(b"")
    (f02_bad / "held").mkdir()
    (f02_bad / "held" / f"owner-{tok}.json").write_text(
        f'{{"xflock":"f01","token":"{tok}","host":"h","pid":1}}\n', encoding="utf-8"
    )
    info2 = inspect_xflock(f02_bad)
    assert info2.status == "invalid"
    assert info2.invalid_reason == "unsupported_format"
    assert info2.detail is not None and "unsupported lock format: f01" in info2.detail
    assert info2.release_command() is None


#
# ---- xf-72ji: per-handle persisted retire_attempt_id ----


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX rename fault injection")
def test_xf_72ji_persisted_retire_attempt_id_reconciles_on_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    If `XfLock.release()`'s retire rename committed on disk, reported EIO (lost reply), and the
    receipt read temporarily failed (outage), a subsequent `lease.release()` reuses the same
    persisted `attempt_id`, verifies the existing receipt, cleans up, and returns `True`.
    """
    lock_path = tmp_path / "xf72ji.lock"
    lease = acquire_xflock(lock_path, fsync=False)
    real_rename = os.rename
    real_verify = _locking._verify_retire_receipt
    receipt_names: list[str] = []
    outage = [True]

    def lost_reply_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            receipt_names.append(Path(dst).name)
            real_rename(src, dst, **kwargs)
            raise OSError(errno.EIO, "lost reply after server commit", str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    def flaky_verify(container: Path, retire_name: str, *, token: str) -> bool:
        if outage[0]:
            return False
        return real_verify(container, retire_name, token=token)

    monkeypatch.setattr(os, "rename", lost_reply_rename)
    monkeypatch.setattr(_locking, "_verify_retire_receipt", flaky_verify)

    with pytest.raises(OSError) as first_exc:
        lease.release()
    assert first_exc.value.errno == errno.EIO
    assert lease.released is False
    assert len(receipt_names) == 1
    assert (lock_path / receipt_names[0]).is_file()

    # Outage ends: retry reuses the same attempt_id and finds the receipt!
    outage[0] = False
    monkeypatch.setattr(os, "rename", real_rename)
    assert lease.release() is True
    assert lease.released is True
    assert not (lock_path / "held").exists()
    assert not (lock_path / receipt_names[0]).exists()


#
# ---- xf-t0vl: Linux NFSv4 EREMOTEIO retire retry ----


def test_xf_t0vl_linux_nfsv4_eremoteio_retries_past_local_1s_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Linux NFSv4 `EREMOTEIO` can stall >15 s inside the kernel RPC before returning. Retire must
    still retry up to 3 times even after the 1.0 s local retry cap has elapsed, and stop boundedly
    after 3 retries on persistent failure.
    """
    eremoteio = getattr(errno, "EREMOTEIO", 121)
    monkeypatch.setattr(_locking, "_EREMOTEIO", eremoteio)
    real_rename = os.rename

    # 1. Two slow EREMOTEIOs (+15.2 s each) then success on attempt 3 -> succeeds!
    lock_ok = tmp_path / "nfsv4_ok.lock"
    lease_ok = acquire_xflock(lock_ok, fsync=False)
    now = [1000.0]
    attempts = [0]

    def slow_eremoteio_twice(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-") and attempts[0] < 2:
            attempts[0] += 1
            now[0] += 15.2
            raise OSError(eremoteio, "Remote I/O error", str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    def fake_sleep(dt: float) -> None:
        now[0] += dt

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_locking.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(_locking.time, "sleep", fake_sleep)
    monkeypatch.setattr(os, "rename", slow_eremoteio_twice)
    assert lease_ok.release() is True
    assert attempts == [2]
    assert not (lock_ok / "held").exists()

    # 2. Persistent EREMOTEIO stops after 3 retries (4 total attempts).
    monkeypatch.setattr(os, "rename", real_rename)
    lock_fail = tmp_path / "nfsv4_fail.lock"
    lease_fail = acquire_xflock(lock_fail, fsync=False)
    fail_attempts = [0]

    def persistent_eremoteio(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            fail_attempts[0] += 1
            now[0] += 15.2
            raise OSError(eremoteio, "Remote I/O error", str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", persistent_eremoteio)
    with pytest.raises(OSError) as exc_fail:
        lease_fail.release()
    assert exc_fail.value.errno == eremoteio
    assert fail_attempts == [4]  # 1 initial attempt + 3 retries
    monkeypatch.setattr(os, "rename", real_rename)
    assert lease_fail.release() is True


#
# ---- Issue #36 Ergonomics ----


def test_on_foreign_entries_policy_release_and_context_manager(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # 1. Invalid policy rejected up front before acquiring (zero writes) and even when released.
    untouched = tmp_path / "never_created.lock"
    bad_policy: Any = "ignore"
    with pytest.raises(ValueError, match="on_foreign_entries"):
        with xflock(untouched, on_foreign_entries=bad_policy):
            pass
    assert not untouched.exists()

    # 2. XfLock.release(on_foreign_entries="warn") warns, marks released, returns True; invalid
    #    policy still raises ValueError even after released.
    lock_a = tmp_path / "warn_handle.lock"
    lease = acquire_xflock(lock_a, fsync=False)
    (lock_a / "held" / ".DS_Store").write_bytes(b"finder")
    with caplog.at_level(logging.WARNING, logger="xflock.locking"):
        assert lease.release(on_foreign_entries="warn") is True
    assert lease.released is True
    assert any(".DS_Store" in r.getMessage() for r in caplog.records)
    assert lease.release(on_foreign_entries="warn") is False
    bad_policy2: Any = "bogus"
    with pytest.raises(ValueError, match="on_foreign_entries"):
        lease.release(on_foreign_entries=bad_policy2)

    # 3. xflock(..., on_foreign_entries="warn"): normal exit warns without raising.
    caplog.clear()
    lock_b = tmp_path / "warn_ctx_ok.lock"
    with caplog.at_level(logging.WARNING, logger="xflock.locking"):
        with xflock(lock_b, fsync=False, on_foreign_entries="warn") as ctx_lease:
            (lock_b / "held" / "junk.tmp").write_bytes(b"x")
    assert ctx_lease.released is True
    assert len(caplog.records) == 1
    assert "junk.tmp" in caplog.records[0].getMessage()

    # 4. xflock(..., on_foreign_entries="warn") + body exception: body propagates with note and
    #    EXACTLY ONE warning (no duplicate log!).
    caplog.clear()
    lock_c = tmp_path / "warn_ctx_body_exc.lock"
    seen_lease: list[XfLock] = []
    with caplog.at_level(logging.WARNING, logger="xflock.locking"):
        with pytest.raises(RuntimeError, match="body boom") as body_exc:
            with xflock(lock_c, fsync=False, on_foreign_entries="warn") as ctx_lease2:
                seen_lease.append(ctx_lease2)
                (lock_c / "held" / "junk2.tmp").write_bytes(b"x")
                raise RuntimeError("body boom")
    assert len(seen_lease) == 1 and seen_lease[0].released is True
    assert len(caplog.records) == 1
    notes = getattr(body_exc.value, "__notes__", [])
    assert len(notes) == 1 and "junk2.tmp" in notes[0]


def test_cancel_event_and_lock_cancelled_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Pre-set cancel_event performs zero filesystem writes (container not created).
    lock_pre = tmp_path / "pre_cancelled.lock"
    ev = threading.Event()
    ev.set()
    with pytest.raises(LockCancelledError) as exc_pre:
        acquire_xflock(lock_pre, timeout=10.0, cancel_event=ev, fsync=False)
    assert isinstance(exc_pre.value, XfLockError)
    assert exc_pre.value.lock_path == lock_pre
    assert not lock_pre.exists()
    # Pickling round-trip.
    round_tripped = pickle.loads(pickle.dumps(exc_pre.value))
    assert isinstance(round_tripped, LockCancelledError)
    assert round_tripped.lock_path == lock_pre

    # 2. Contended wait wakes immediately when cancel_event is set from another thread.
    lock_wait = tmp_path / "wait_cancelled.lock"
    holder = acquire_xflock(lock_wait, fsync=False)
    try:
        ev2 = threading.Event()
        timer = threading.Timer(0.08, ev2.set)
        timer.start()
        t0 = time.monotonic()
        try:
            with pytest.raises(LockCancelledError) as exc_wait:
                with xflock(lock_wait, timeout=30.0, poll_interval=5.0, cancel_event=ev2):
                    pass
        finally:
            timer.cancel()
        elapsed = time.monotonic() - t0
        assert elapsed < 1.5, f"cancel_event did not wake promptly ({elapsed:.2f}s)"
        assert exc_wait.value.lock_path == lock_wait
    finally:
        assert holder.release() is True

    # 3. Cancel set right as publish rename commits -> rolls back uninterruptibly!
    lock_commit = tmp_path / "commit_cancelled.lock"
    ev3 = threading.Event()
    real_rename = os.rename

    def cancel_on_publish(src: Any, dst: Any, **kwargs: Any) -> None:
        real_rename(src, dst, **kwargs)
        if Path(dst) == lock_commit / "held":
            ev3.set()

    monkeypatch.setattr(os, "rename", cancel_on_publish)
    with pytest.raises(LockCancelledError):
        acquire_xflock(lock_commit, timeout=1.0, cancel_event=ev3, fsync=False)
    monkeypatch.undo()
    # Lock MUST have been rolled back cleanly and immediately acquirable again.
    assert not (lock_commit / "held").exists()
    with xflock(lock_commit, timeout=0.0, fsync=False):
        pass


def test_format_release_command_and_handle_and_info_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tok = _protocol._new_lock_token()

    # Shell-safe POSIX formatting (spaces, quotes, `$`, parent starting with `-`).
    from pathlib import PurePosixPath, PureWindowsPath

    posix_lock = "/tmp/-dir with 'spaces' & $HOME/tricky.lock"
    monkeypatch.setattr(_protocol, "Path", PurePosixPath)
    monkeypatch.setattr(os, "name", "posix")
    cmd = format_release_command(posix_lock, token=tok)
    assert shlex.split(cmd) == ["xflock", "release", "--token", tok, "--", posix_lock]
    monkeypatch.undo()

    # Windows formatting via subprocess.list2cmdline.
    monkeypatch.setattr(_protocol, "Path", PureWindowsPath)
    monkeypatch.setattr(os, "name", "nt")
    win_lock = r"C:\My Work\dir with spaces\tricky.lock"
    win_cmd = format_release_command(win_lock, token=tok)
    assert win_cmd == subprocess.list2cmdline(["xflock", "release", "--token", tok, "--", win_lock])
    monkeypatch.undo()

    weird_dir = tmp_path / "-dir with 'spaces' & $HOME"
    weird_dir.mkdir()
    weird_lock = weird_dir / "tricky.lock"

    # Rejects invalid path or token.
    with pytest.raises(ValueError, match="token"):
        format_release_command(weird_lock, token="not-a-valid-token")
    with pytest.raises(ValueError):
        format_release_command(f"{tmp_path}/.", token=tok)
    with pytest.raises(ValueError):
        format_release_command(tmp_path / "-bad.lock", token=tok)

    # XfLock.release_command() and LockInfo.release_command().
    lease = acquire_xflock(weird_lock, fsync=False)
    try:
        assert lease.release_command() == format_release_command(lease.lock_path, token=lease.token)
        info_locked = inspect_xflock(weird_lock)
        assert info_locked.release_command() == lease.release_command()
    finally:
        assert lease.release() is True

    # LockInfo.release_command() returns None for non-releasable states.
    owner = LockOwner(
        format="f02",
        token=tok,
        host="h",
        pid=1,
        machine_id=None,
        boot_id=None,
        pidns=None,
        timens=None,
        start=None,
    )
    non_releasable_cases: tuple[
        tuple[LockStatus, LockInvalidReason | None, str | None, LockOwner | None], ...
    ] = (
        ("unlocked", None, None, None),
        ("empty", None, None, None),
        ("contended", None, None, None),
        ("unlisted", None, None, None),
        ("invalid", "unsupported_format", tok, None),
        ("invalid", "legacy_f01_lock", tok, None),
        ("invalid", "not_a_lock", None, None),
    )
    for status, invalid_reason, rec_tok, own in non_releasable_cases:
        info = LockInfo(
            lock_path=weird_lock,
            status=status,
            holder_state=None,
            invalid_reason=invalid_reason,
            owner=own,
            record_token=rec_tok,
            foreign_entries=(),
            detail=None,
        )
        assert info.release_command() is None, (status, invalid_reason)

    # Returns command for unreadable_record / foreign_entries when a token is known.
    releasable_reasons: tuple[Literal["unreadable_record", "foreign_entries"], ...] = (
        "unreadable_record",
        "foreign_entries",
    )
    for reason in releasable_reasons:
        info = LockInfo(
            lock_path=weird_lock,
            status="invalid",
            holder_state=None,
            invalid_reason=reason,
            owner=owner if reason == "foreign_entries" else None,
            record_token=tok,
            foreign_entries=("junk",) if reason == "foreign_entries" else (),
            detail=None,
        )
        assert info.release_command() == format_release_command(weird_lock, token=tok)

    # Windows CLI quoting wraps cmd.exe/PowerShell metacharacters even without spaces.
    assert _protocol._quote_windows_cli_arg(r"C:\plain\app.lock") == r"C:\plain\app.lock"
    assert _protocol._quote_windows_cli_arg(r"C:\dir&calc\app.lock") == r'"C:\dir&calc\app.lock"'
    assert _protocol._quote_windows_cli_arg(r"C:\dir;calc\app.lock") == r'"C:\dir;calc\app.lock"'
    assert _protocol._quote_windows_cli_arg(r'C:\a"b\app.lock') == r'"C:\a\"b\app.lock"'
    assert _protocol._quote_windows_cli_arg(r"C:\with space\\") == r'"C:\with space\\\\"'


#
# ---- Adversarial review fixes: H1 ESTALE/ENOENT, M1 Windows prune anchor, L1, L7 ----


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX ESTALE fault injection")
def test_h1_ensure_container_and_contention_recover_from_estale_and_vanished_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. ESTALE on initial lstat(<lock>) and lstat(<lock>/.xflock-f02) recovers via cache refresh.
    lock_path = tmp_path / "estale.lock"
    with xflock(lock_path, fsync=False):
        pass

    for inject_target in (lock_path, lock_path / ".xflock-f02"):
        real_lstat = os.lstat
        injected = [False]
        dropped: list[Path] = []
        real_drop = _fs._drop_stale_dir_cache

        def flaky_lstat(
            p: Any, *, _t: Path = inject_target, _r: Any = real_lstat, _inj: list[bool] = injected
        ) -> os.stat_result:
            if not _inj[0] and Path(p) == _t:
                _inj[0] = True
                raise OSError(errno.ESTALE, "Stale file handle", str(p))
            return _r(p)

        def spy_drop(
            parent: Path, *children: Path, _rd: Any = real_drop, _d: list[Path] = dropped
        ) -> None:
            _d.append(parent)
            _rd(parent, *children)

        monkeypatch.setattr(os, "lstat", flaky_lstat)
        monkeypatch.setattr(_fs, "_drop_stale_dir_cache", spy_drop)
        with xflock(lock_path, timeout=1.0, poll_interval=0.005, fsync=False):
            pass
        assert injected == [True]
        assert lock_path.parent in dropped
        monkeypatch.undo()

    # 2. ENOENT / ESTALE on create_empty_exclusive_file during 5-step init and SMB fast-init recovers.
    init_lock = tmp_path / "init_race.lock"
    real_create = _locking._create_empty_exclusive_file
    seen_init = [0]

    def flaky_init_create(p: Path, **kwargs: Any) -> None:
        if p.name.startswith(".init-") and seen_init[0] == 0:
            seen_init[0] += 1
            raise OSError(errno.ESTALE, "Stale file handle", str(p))
        real_create(p, **kwargs)

    monkeypatch.setattr(_locking, "_create_empty_exclusive_file", flaky_init_create)
    with xflock(init_lock, timeout=1.0, poll_interval=0.005, fsync=False):
        pass
    assert seen_init == [1]
    monkeypatch.undo()

    # Fast-init (POSIX SMB): ENOTDIR / ESTALE raises _StageVanishedError and acquire retries.
    smb_lock = tmp_path / "smb_fast_race.lock"
    seen_smb = [0]

    def flaky_smb_create(p: Path, **kwargs: Any) -> None:
        if p.name == ".xflock-f02" and seen_smb[0] == 0:
            seen_smb[0] += 1
            raise OSError(errno.ENOTDIR, "Not a directory", str(p))
        real_create(p, **kwargs)

    def _no_look(_p: Path) -> bool:
        return False

    def _is_smb(_p: Path) -> bool:
        return True

    monkeypatch.setattr(_fs, "_may_look_into", _no_look)
    monkeypatch.setattr(_fs, "_is_linux_smb_filesystem", _is_smb)
    monkeypatch.setattr(_locking, "_create_empty_exclusive_file", flaky_smb_create)
    with xflock(smb_lock, timeout=1.0, poll_interval=0.005, fsync=False):
        pass
    assert seen_smb == [1]
    monkeypatch.undo()

    # 3. _handle_contention second consecutive "absent" revalidates <lock>'s parent directory.
    abs_lock = tmp_path / "absent_parent.lock"
    with xflock(abs_lock, fsync=False):
        pass
    revalidated: list[Path] = []

    def _record_revalidate(d: Path) -> None:
        revalidated.append(d)

    def _absent_waiter(_s: Any) -> Any:
        return _protocol._LockInspection("absent")

    monkeypatch.setattr(_fs, "_revalidate_parent_dir", _record_revalidate)
    monkeypatch.setattr(_locking, "_inspect_as_waiter", _absent_waiter)
    state = _locking._AcquireState(
        path=abs_lock,
        timeout=5.0,
        poll_interval=0.01,
        reclaim_dead=True,
        make_parents=False,
        fsync=False,
        deadline=time.monotonic() + 5.0,
    )
    assert _locking._handle_contention(state)[0] == "retry_now"
    assert revalidated == []
    assert _locking._handle_contention(state)[0] == "sleep"
    assert revalidated == [abs_lock.parent]


def test_m1_windows_maybe_prune_passes_now_s_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "win_prune.lock"
    with xflock(lock_path, fsync=False):
        pass
    _locking._LAST_PRUNE_MONO.clear()

    observed_now_s: list[float | None] = []

    def spy_prune(_container: Path, *, now_s: float | None = None, **_kw: Any) -> bool:
        observed_now_s.append(now_s)
        return False

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(_locking, "_prune_expired_sidecars", spy_prune)
    state = _locking._AcquireState(
        path=lock_path,
        timeout=1.0,
        poll_interval=0.01,
        reclaim_dead=True,
        make_parents=False,
        fsync=False,
        deadline=time.monotonic() + 1.0,
    )
    _locking._maybe_prune_expired_sidecars(state)
    assert observed_now_s == [None]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
def test_l1_linux_smb_symlink_statfs_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # L1: symlink at path must not fall back to statfs(path) when statfs(parent) returns None.
    target_dir = tmp_path / "real_target"
    target_dir.mkdir()
    link = tmp_path / "sym.lock"
    link.symlink_to(target_dir)
    queried: list[Path] = []

    def _spy_linux_magic(p: Path) -> int | None:
        queried.append(Path(p))
        return None

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_fs, "_linux_statfs_magic", _spy_linux_magic)
    assert _fs._is_linux_smb_filesystem(link) is False
    assert link not in queried


def test_l7_windows_batch_hint_uses_windows_double_quoting(monkeypatch: pytest.MonkeyPatch) -> None:
    import xflock._cli as _cli

    monkeypatch.setattr(os, "name", "nt")
    exc = OSError(errno.ENOEXEC, "not executable")
    monkeypatch.setattr(exc, "winerror", 193, raising=False)
    code, msg = _cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
        ["run.cmd"], r"C:\my locks\app.lock", exc
    )
    assert code == _cli.EXIT_NOT_EXECUTABLE
    assert '"C:\\my locks\\app.lock"' in msg
    assert "'C:\\my locks\\app.lock'" not in msg


#
# ---- Review Round S & A fixes (A2, A3, S1, A10, S2, S6, S8, S11, A7) ----


def test_a2_linux_mount_kind_never_falls_back_to_parent_on_existing_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Existing path whose `statfs` fails must classify as unknown, never inherit parent's ext4."""
    existing = tmp_path / "mounted_smb.lock"
    existing.mkdir()
    absent = tmp_path / "absent.lock"

    def fake_magic(p: Path) -> int | None:
        if p == existing:
            return None  # Reconnecting mount point: statfs(existing) fails.
        if p == tmp_path:
            return 0xEF53  # Local ext4 parent.
        return None

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_fs, "_linux_statfs_magic", fake_magic)

    assert _fs._linux_mount_kind(existing) == "unknown"
    assert _fs._may_look_into(existing) is False
    assert _fs._is_linux_smb_filesystem(existing) is False

    # Absent child legitimately falls back to parent.
    assert _fs._linux_mount_kind(absent) == "other"
    assert _fs._may_look_into(absent) is True

    # Non-ENOENT lstat error on child returns unknown without falling back to parent.
    real_lstat = os.lstat

    def eio_lstat(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(p) == existing:
            raise OSError(errno.EIO, "reconnecting mount", str(p))
        return real_lstat(p, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", eio_lstat)
    assert _fs._linux_mount_kind(existing) == "unknown"
    assert _fs._may_look_into(existing) is False
    monkeypatch.setattr(os, "lstat", real_lstat)

    # Live Linux SMB cifs.ko stale-dcache race: `lstat(held)` hits stale cached attributes while
    # `statfs(held)` fails (ENOENT/ESTALE/EIO), and parent `<lock>` is confirmed SMB2 -> must
    # classify as `linux_smb` so `_lstat_dir_or_recheck_smb(held)` keeps retrying.
    smb_held = existing / "held"
    smb_held.write_bytes(b"stale")  # Non-dir cached file at held.

    def smb_parent_magic(p: Path) -> int | None:
        if p == existing:
            return 0xFE534D42  # SMB2_SUPER_MAGIC
        return None

    monkeypatch.setattr(_fs, "_linux_statfs_magic", smb_parent_magic)
    assert _fs._linux_mount_kind(smb_held) == "linux_smb"
    assert _fs._is_linux_smb_filesystem(smb_held) is True
    assert _fs._may_look_into(smb_held) is False


def test_a3_unknown_linux_mount_gates_init_on_container_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On an unknown Linux mount, refuse pre-existing unmarked dirs with EIO; allow newly created."""
    preexisting = tmp_path / "user_data"
    preexisting.mkdir()
    (preexisting / "precious.txt").write_text("keep", encoding="utf-8")
    fresh = tmp_path / "fresh.lock"

    def _always_false(_p: Path) -> bool:
        return False

    monkeypatch.setattr(_fs, "_may_look_into", _always_false)
    monkeypatch.setattr(_fs, "_is_linux_smb_filesystem", _always_false)

    real_listdir = os.listdir

    def forbid_list(p: Any = ".") -> list[str]:
        if not isinstance(p, int) and Path(p) in (preexisting, fresh):
            pytest.fail(f"listdir({p}) must not be called on unknown Linux mount")
        return real_listdir(p)

    monkeypatch.setattr(os, "listdir", forbid_list)

    # Pre-existing unmarked directory -> operational EIO, no marker created, data untouched.
    with pytest.raises(OSError, match="cannot verify filesystem type") as exc_info:
        acquire_xflock(preexisting, timeout=0.0, fsync=False)
    assert exc_info.value.errno == errno.EIO
    assert not (preexisting / ".xflock-f02").exists()
    assert (preexisting / "precious.txt").read_text(encoding="utf-8") == "keep"

    # Brand-new lock path created by this call -> allowed to initialize directly without listing.
    with xflock(fresh, timeout=0.5, fsync=False):
        assert (fresh / ".xflock-f02").is_file()


def test_s1_linux_smb_fast_init_checks_legacy_f01_sidecars_and_allows_f02_locktmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Confirmed Linux SMB fast-init refuses unmarked legacy `.locktmp` sidecars via `lstat` only."""

    def _always_false(_p: Path) -> bool:
        return False

    def _always_true(_p: Path) -> bool:
        return True

    monkeypatch.setattr(_fs, "_may_look_into", _always_false)
    monkeypatch.setattr(_fs, "_is_linux_smb_filesystem", _always_true)

    real_listdir = os.listdir

    def forbid_lock_list(p: Any = ".") -> list[str]:
        if not isinstance(p, int) and Path(p).parent == tmp_path:
            pytest.fail(f"listdir({p}) violated XF-INS-05 on Linux SMB")
        return real_listdir(p)

    monkeypatch.setattr(os, "listdir", forbid_lock_list)

    # 1. Ordinary lock with pre-existing unmarked `.app.lock.locktmp` sidecar (absent container
    #    gets cleaned up if newly created; existing container gets no `.xflock-f02`).
    (tmp_path / ".app.lock.locktmp").mkdir()
    app_lock = tmp_path / "app.lock"
    with pytest.raises(InvalidLockContainerError) as exc1:
        acquire_xflock(app_lock, timeout=0.0, fsync=False)
    assert exc1.value.reason == "legacy_f01_lock"
    assert exc1.value.entries == (".app.lock.locktmp",)
    assert not app_lock.exists()

    app_lock.mkdir()
    with pytest.raises(InvalidLockContainerError) as exc1b:
        acquire_xflock(app_lock, timeout=0.0, fsync=False)
    assert exc1b.value.reason == "legacy_f01_lock"
    assert not (app_lock / ".xflock-f02").exists()

    # 2. Dotfile lock with v0.2 single-dot `<name>.locktmp` AND v0.1 double-dot `.<name>.locktmp`.
    (tmp_path / ".cfg.lock.locktmp").mkdir()
    cfg_lock = tmp_path / ".cfg.lock"
    with pytest.raises(InvalidLockContainerError) as exc2:
        acquire_xflock(cfg_lock, timeout=0.0, fsync=False)
    assert exc2.value.reason == "legacy_f01_lock"
    assert exc2.value.entries == (".cfg.lock.locktmp",)

    (tmp_path / ".cfg.lock.locktmp").rmdir()
    (tmp_path / "..cfg.lock.locktmp").mkdir()
    with pytest.raises(InvalidLockContainerError) as exc2b:
        acquire_xflock(cfg_lock, timeout=0.0, fsync=False)
    assert exc2b.value.reason == "legacy_f01_lock"
    assert exc2b.value.entries == ("..cfg.lock.locktmp",)

    # 3. Legitimate f02 lock named `.job.locktmp` (has valid 0-byte `.xflock-f02`) must NOT block `job`!
    f02_sidecar_named = tmp_path / ".job.locktmp"
    f02_sidecar_named.mkdir()
    (f02_sidecar_named / ".xflock-f02").write_bytes(b"")
    job_lock = tmp_path / "job"
    with xflock(job_lock, timeout=0.5, fsync=False):
        assert (job_lock / ".xflock-f02").is_file()


def test_a10_nonempty_marker_file_refused_everywhere_and_preserved_by_clean(tmp_path: Path) -> None:
    lock_path = tmp_path / "nonempty_marker.lock"
    lock_path.mkdir()
    marker = lock_path / ".xflock-f02"
    marker.write_bytes(b"user data")

    with pytest.raises(InvalidLockContainerError) as exc_acq:
        acquire_xflock(lock_path, timeout=0.0, fsync=False)
    assert exc_acq.value.reason == "not_a_lock"

    info = inspect_xflock(lock_path)
    assert info.status == "invalid"
    assert info.invalid_reason == "not_a_lock"

    with pytest.raises(InvalidLockContainerError) as exc_cln:
        clean_xflock(lock_path)
    assert exc_cln.value.reason == "not_a_lock"
    assert marker.read_bytes() == b"user data"


def test_s2_clean_xflock_restores_marker_and_maps_enotempty_on_rmdir_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Concurrent entry appears after marker unlink, causing rmdir ENOTEMPTY.
    lock_path = tmp_path / "race_clean.lock"
    with xflock(lock_path, fsync=False):
        pass
    real_rmdir = os.rmdir

    def race_before_rmdir(p: Any, *args: Any, **kwargs: Any) -> None:
        if Path(p) == lock_path:
            (lock_path / "raced_file").write_bytes(b"x")
        real_rmdir(p, *args, **kwargs)

    monkeypatch.setattr(os, "rmdir", race_before_rmdir)
    with pytest.raises(InvalidLockContainerError) as exc_info:
        clean_xflock(lock_path)
    assert exc_info.value.reason == "not_empty"
    assert "raced_file" in exc_info.value.entries
    assert (lock_path / ".xflock-f02").is_file()
    assert (lock_path / ".xflock-f02").stat().st_size == 0
    monkeypatch.undo()

    # 2. Operational EIO on rmdir also restores `.xflock-f02` without masking EIO.
    (lock_path / "raced_file").unlink()

    def eio_rmdir(p: Any, *args: Any, **kwargs: Any) -> None:
        if Path(p) == lock_path:
            raise OSError(errno.EIO, "transient rmdir error", str(p))
        real_rmdir(p, *args, **kwargs)

    monkeypatch.setattr(os, "rmdir", eio_rmdir)
    with pytest.raises(OSError) as exc_eio:
        clean_xflock(lock_path)
    assert exc_eio.value.errno == errno.EIO
    assert (lock_path / ".xflock-f02").is_file()


def test_s6_release_xflock_detects_legacy_f01_lock_instead_of_returning_false(
    tmp_path: Path,
) -> None:
    f01 = tmp_path / "legacy_rel.lock"
    f01.mkdir()
    tok = _protocol._new_lock_token()
    (f01 / f"owner-{tok}.json").write_text('{"xflock":"f01"}\n', encoding="utf-8")

    with pytest.raises(InvalidLockContainerError) as exc_info:
        release_xflock(f01, token=tok)
    assert exc_info.value.reason == "legacy_f01_lock"
    assert exc_info.value.record_token == tok

    # Wrong token on legacy f01 dir or missing f02 lock still returns False.
    other_tok = _protocol._new_lock_token()
    assert release_xflock(f01, token=other_tok) is False
    assert release_xflock(tmp_path / "absent.lock", token=tok) is False


def test_s8_second_listdir_init_race_unlinks_init_file_and_fails_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Foreign or legacy f01 entry arriving between 1st and 2nd listdir cleans up `.init-*`."""
    for case_name, planted_name, expected_reason in (
        ("foreign", "notes.txt", "not_a_lock"),
        ("legacy", f"owner-{_protocol._new_lock_token()}.json", "legacy_f01_lock"),
    ):
        lock_path = tmp_path / f"second_list_{case_name}.lock"
        lock_path.mkdir()
        real_listdir = os.listdir
        calls = [0]

        def inject_on_second_list(
            p: Any = ".",
            *,
            _lp: Path = lock_path,
            _pn: str = planted_name,
            _c: list[int] = calls,
            _rl: Any = real_listdir,
        ) -> list[str]:
            if not isinstance(p, int) and Path(p) == _lp:
                _c[0] += 1
                if _c[0] == 2:
                    (_lp / _pn).write_bytes(b"data")
            return cast("list[str]", _rl(p))

        monkeypatch.setattr(os, "listdir", inject_on_second_list)
        with pytest.raises(InvalidLockContainerError) as exc_info:
            acquire_xflock(lock_path, timeout=0.0, fsync=False)
        monkeypatch.undo()
        assert exc_info.value.reason == expected_reason
        assert calls == [2]
        assert not (lock_path / ".xflock-f02").exists()
        assert list(lock_path.iterdir()) == [lock_path / planted_name]


def test_s11_interrupt_after_stage_mkdir_and_init_create_cleans_up_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. KeyboardInterrupt right after os.mkdir(stage-*) removes stage-*.
    lock1 = tmp_path / "int_stage.lock"
    with xflock(lock1, fsync=False):
        pass
    real_mkdir = os.mkdir

    def interrupt_after_stage_mkdir(p: Any, *args: Any, **kwargs: Any) -> None:
        real_mkdir(p, *args, **kwargs)
        if Path(p).parent == lock1 and Path(p).name.startswith("stage-"):
            raise KeyboardInterrupt("signal right after stage mkdir")

    monkeypatch.setattr(os, "mkdir", interrupt_after_stage_mkdir)
    with pytest.raises(KeyboardInterrupt):
        acquire_xflock(lock1, timeout=0.5, fsync=False)
    monkeypatch.undo()
    assert sorted(p.name for p in lock1.iterdir()) == [".xflock-f02"]

    # 2. KeyboardInterrupt right after creating `.init-*` unlinks `.init-*`.
    lock2 = tmp_path / "int_init.lock"
    lock2.mkdir()
    real_create = _locking._create_empty_exclusive_file

    def interrupt_after_init_create(p: Path, *args: Any, **kwargs: Any) -> None:
        real_create(p, *args, **kwargs)
        if p.name.startswith(".init-"):
            raise KeyboardInterrupt("signal right after init create")

    monkeypatch.setattr(_locking, "_create_empty_exclusive_file", interrupt_after_init_create)
    with pytest.raises(KeyboardInterrupt):
        acquire_xflock(lock2, timeout=0.5, fsync=False)
    monkeypatch.undo()
    assert list(lock2.iterdir()) == []


def test_a7_cancel_event_during_post_commit_pruning_rolls_back_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "cancel_prune.lock"
    with xflock(lock_path, fsync=False):
        pass
    _locking._LAST_PRUNE_MONO.clear()
    ev = threading.Event()
    prune_called = [False]

    def slow_prune(*_args: Any, **_kwargs: Any) -> bool:
        prune_called[0] = True
        ev.set()
        return False

    monkeypatch.setattr(_locking, "_prune_expired_sidecars", slow_prune)
    with pytest.raises(LockCancelledError):
        acquire_xflock(lock_path, timeout=1.0, cancel_event=ev, fsync=False)
    monkeypatch.undo()
    assert prune_called == [True]
    assert not (lock_path / "held").exists()
    with xflock(lock_path, timeout=0.0, fsync=False):
        pass
