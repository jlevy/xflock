"""Tests for v0.3.0 Issue #38 ergonomics: assert_owned, private modes, context-managed XfLock,
holder_owner + on_contention, LockNameError, and timeout=None."""

from __future__ import annotations

import errno
import json
import math
import os
import pickle
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, cast

import pytest

import xflock
import xflock._cli as _cli
import xflock._fs as _fs
import xflock._liveness as _liveness
import xflock._protocol as _protocol
import xflock.locking as ml

#
# ---- 1. Server-validated `XfLock.assert_owned()` & `is_acquiring_process()` ----


def test_assert_owned_live_released_external_and_retire_rename(tmp_path: Path) -> None:
    lock_path = tmp_path / "fence.lock"
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    assert lease.is_acquiring_process() is True
    lease.assert_owned()  # Passes while held

    # Retire-rename without unlink (inode still exists under a different name): must fail!
    owner_file = lock_path / "held" / f"owner-{lease.token}.json"
    retired = lock_path / f"retire-{_protocol._new_lock_token()}.json"
    os.rename(owner_file, retired)
    with pytest.raises(xflock.LockLostError) as exc_moved:
        lease.assert_owned()
    assert exc_moved.value.lock_path == lock_path
    assert exc_moved.value.token == lease.token

    # Put it back and verify ownership resumes before clean release.
    os.rename(retired, owner_file)
    lease.assert_owned()
    assert lease.release() is True

    # Released handle fails immediately without touching disk.
    with pytest.raises(xflock.LockLostError) as exc_rel:
        lease.assert_owned()
    assert exc_rel.value.token == lease.token

    # Externally released by token -> LockLostError.
    lease2 = xflock.acquire_xflock(lock_path, fsync=False)
    assert xflock.release_xflock(lock_path, token=lease2.token) is True
    with pytest.raises(xflock.LockLostError):
        lease2.assert_owned()

    # Replaced by another holder -> LockLostError.
    lease3 = xflock.acquire_xflock(lock_path, fsync=False)
    assert xflock.release_xflock(lock_path, token=lease3.token) is True
    with xflock.xflock(lock_path, fsync=False) as successor:
        assert successor.token != lease3.token
        successor.assert_owned()
        with pytest.raises(xflock.LockLostError):
            lease3.assert_owned()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO, symlinks, and ESTALE")
def test_assert_owned_fifo_symlink_non_dir_estale_and_eio(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. FIFO planted at owner-<token>.json must NOT block and must raise LockLostError.
    lp_fifo = tmp_path / "fifo.lock"
    lease_fifo = xflock.acquire_xflock(lp_fifo, fsync=False)
    owner_path = lp_fifo / "held" / f"owner-{lease_fifo.token}.json"
    owner_path.unlink()
    os.mkfifo(owner_path)
    with pytest.raises(xflock.LockLostError):
        lease_fifo.assert_owned()
    owner_path.unlink()
    (lp_fifo / "held").rmdir()

    # 2. Symlink at owner-<token>.json -> LockLostError.
    lp_sym = tmp_path / "sym_owner.lock"
    lease_sym = xflock.acquire_xflock(lp_sym, fsync=False)
    real_target = tmp_path / "real.json"
    real_target.write_text("{}", encoding="utf-8")
    owner_sym = lp_sym / "held" / f"owner-{lease_sym.token}.json"
    owner_sym.unlink()
    owner_sym.symlink_to(real_target)
    with pytest.raises(xflock.LockLostError):
        lease_sym.assert_owned()
    owner_sym.unlink()
    (lp_sym / "held").rmdir()

    # 3. Container replaced by regular file -> LockLostError (never NotADirectoryError).
    lp_file = tmp_path / "replaced_container.lock"
    lease_file = xflock.acquire_xflock(lp_file, fsync=False)
    (lp_file / "held" / f"owner-{lease_file.token}.json").unlink()
    (lp_file / "held").rmdir()
    (lp_file / ".xflock-f02").unlink()
    lp_file.rmdir()
    lp_file.write_text("not a dir", encoding="utf-8")
    with pytest.raises(xflock.LockLostError):
        lease_file.assert_owned()

    # 4. Simulated NFSv3/v4 ESTALE on futimens(owner_fd) -> LockLostError.
    lp_stale = tmp_path / "estale.lock"
    with xflock.xflock(lp_stale, fsync=False) as lease_stale:
        real_utime = os.utime
        calls = [0]

        def stale_on_second_utime(target: Any, *args: Any, **kwargs: Any) -> None:
            calls[0] += 1
            if calls[0] == 2:
                raise OSError(errno.ESTALE, "Stale file handle")
            real_utime(target, *args, **kwargs)

        monkeypatch.setattr(os, "utime", stale_on_second_utime)
        with pytest.raises(xflock.LockLostError):
            lease_stale.assert_owned()
        monkeypatch.undo()

        # 5. Operational EIO on futimens propagates as OSError (never masked as LockLostError).
        def eio_utime(_target: Any, *_args: Any, **_kwargs: Any) -> None:
            raise OSError(errno.EIO, "Input/output error")

        monkeypatch.setattr(os, "utime", eio_utime)
        with pytest.raises(OSError) as exc_eio:
            lease_stale.assert_owned()
        assert exc_eio.value.errno == errno.EIO
        monkeypatch.undo()

        # 6. Unsupported futimens (EOPNOTSUPP): allowed ONLY on verified local filesystems (A4);
        #    on remote/non-local mounts it must propagate as OSError instead of confirming ownership.
        def eopnotsupp_utime(_target: Any, *_args: Any, **_kwargs: Any) -> None:
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")

        def _is_local(_p: Path) -> bool:
            return True

        def _is_remote(_p: Path) -> bool:
            return False

        monkeypatch.setattr(os, "utime", eopnotsupp_utime)
        monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _is_local)
        lease_stale.assert_owned()
        monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _is_remote)
        with pytest.raises(OSError) as exc_eop:
            lease_stale.assert_owned()
        assert exc_eop.value.errno == errno.EOPNOTSUPP
        monkeypatch.undo()


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB simulated on POSIX")
def test_assert_owned_linux_smb_respects_xf_ins_05(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "smb_fence.lock"

    def _no_look(_p: Path) -> bool:
        return False

    monkeypatch.setattr(_fs, "_may_look_into", _no_look)
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    owner_path = lock_path / "held" / f"owner-{lease.token}.json"

    real_open = os.open

    def forbid_open_owner(path: Any, *args: Any, **kwargs: Any) -> int:
        if os.fsdecode(path) == str(owner_path):
            pytest.fail("assert_owned opened owner file on Linux SMB (violates XF-INS-05)")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", forbid_open_owner)
    lease.assert_owned()

    # A4: unsupported utime on a non-local (Linux SMB) mount fails closed with OSError.
    def eopnotsupp_utime(_target: Any, *_args: Any, **_kwargs: Any) -> None:
        raise OSError(errno.EOPNOTSUPP, "Operation not supported")

    def _is_remote(_p: Path) -> bool:
        return False

    monkeypatch.setattr(os, "utime", eopnotsupp_utime)
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _is_remote)
    with pytest.raises(OSError) as exc_smb_eop:
        lease.assert_owned()
    assert exc_smb_eop.value.errno == errno.EOPNOTSUPP
    monkeypatch.undo()
    monkeypatch.setattr(_fs, "_may_look_into", _no_look)

    owner_path.unlink()
    with pytest.raises(xflock.LockLostError):
        lease.assert_owned()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires POSIX os.fork")
def test_assert_owned_and_is_acquiring_process_in_forked_child_with_pid_collision(
    tmp_path: Path,
) -> None:
    script = """
import json, os, sys
from pathlib import Path
import xflock

lock_path = Path(sys.argv[1])
lease = xflock.acquire_xflock(lock_path, fsync=False)
assert lease.is_acquiring_process() is True
lease.assert_owned()
parent_pid = os.getpid()
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    # Simulate nested PID-namespace PID collision where child sees parent's PID.
    os.getpid = lambda p=parent_pid: p
    out = {"is_acquiring": lease.is_acquiring_process()}
    try:
        lease.assert_owned()
        out["assert_owned"] = "ok"
    except xflock.LockLostError:
        out["assert_owned"] = "LockLostError"
    try:
        with lease:
            out["enter"] = "ok"
    except xflock.LockWrongProcessError:
        out["enter"] = "LockWrongProcessError"
    os.write(w_fd, json.dumps(out).encode("ascii"))
    os.close(w_fd)
    os._exit(0)
os.close(w_fd)
raw = os.read(r_fd, 4096)
os.close(r_fd)
os.waitpid(pid, 0)
# Parent still owns and can release cleanly.
lease.assert_owned()
assert lease.release() is True
print(raw.decode("ascii"))
"""
    proc = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path / "fork_fence.lock")],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout.strip())
    assert data == {
        "is_acquiring": False,
        "assert_owned": "LockLostError",
        "enter": "LockWrongProcessError",
    }


#
# ---- 2. Owner-only permission modes (`private=True` and `xflock run --private`) ----


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_private_true_creates_0700_dirs_and_0600_files_without_chmodding_existing(
    tmp_path: Path,
) -> None:
    existing_root = tmp_path / "existing_root"
    existing_root.mkdir(mode=0o755)
    existing_root.chmod(0o755)

    lock_path = existing_root / "new_a" / "new_b" / "secret.lock"
    old_umask = os.umask(0o022)
    try:
        with xflock.xflock(lock_path, make_parents=True, private=True, fsync=False) as lease:
            # Pre-existing ancestor is never chmod'd.
            assert stat.S_IMODE(existing_root.lstat().st_mode) == 0o755
            # Every newly created ancestor, container, and held dir is 0o700.
            assert stat.S_IMODE((existing_root / "new_a").lstat().st_mode) == 0o700
            assert stat.S_IMODE((existing_root / "new_a" / "new_b").lstat().st_mode) == 0o700
            assert stat.S_IMODE(lock_path.lstat().st_mode) == 0o700
            assert stat.S_IMODE((lock_path / "held").lstat().st_mode) == 0o700
            # Marker and owner file are 0o600.
            assert stat.S_IMODE((lock_path / ".xflock-f02").lstat().st_mode) == 0o600
            owner_path = lock_path / "held" / f"owner-{lease.token}.json"
            assert stat.S_IMODE(owner_path.lstat().st_mode) == 0o600

        # Pre-existing container is NOT chmod'd, while new held/owner are still 0o700/0o600.
        pre_lock = tmp_path / "pre_existing.lock"
        pre_lock.mkdir(mode=0o755)
        pre_lock.chmod(0o755)
        (pre_lock / ".xflock-f02").write_bytes(b"")
        with xflock.xflock(pre_lock, private=True, fsync=False) as lease2:
            assert stat.S_IMODE(pre_lock.lstat().st_mode) == 0o755
            assert stat.S_IMODE((pre_lock / "held").lstat().st_mode) == 0o700
            owner2 = pre_lock / "held" / f"owner-{lease2.token}.json"
            assert stat.S_IMODE(owner2.lstat().st_mode) == 0o600

        # CLI `xflock run --private -p` applies 0o700/0o600 as well.
        cli_lock = tmp_path / "cli_priv_parent" / "cli.lock"
        rc = _cli.main(
            [
                "run",
                "--private",
                "-p",
                "--no-fsync",
                str(cli_lock),
                "--",
                sys.executable,
                "-c",
                (
                    "import os, stat, sys; from pathlib import Path; "
                    "lp = Path(sys.argv[1]); "
                    "assert stat.S_IMODE(lp.parent.lstat().st_mode) == 0o700; "
                    "assert stat.S_IMODE(lp.lstat().st_mode) == 0o700; "
                    "assert stat.S_IMODE((lp / 'held').lstat().st_mode) == 0o700; "
                    "owners = list((lp / 'held').glob('owner-*.json')); "
                    "assert len(owners) == 1 and stat.S_IMODE(owners[0].lstat().st_mode) == 0o600"
                ),
                str(cli_lock),
            ]
        )
        assert rc == 0
    finally:
        os.umask(old_umask)


#
# ---- 3. `XfLock` as a context manager (`with lease:`) ----


def test_xflock_handle_context_manager_normal_early_loss_and_body_exception(
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / "split_cm.lock"

    # Normal split acquire -> `with lease:` releases cleanly.
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    with lease as entered:
        assert entered is lease
        assert not lease.released
        lease.assert_owned()
    assert lease.released is True
    assert not (lock_path / "held").exists()

    # Re-entering an already-released handle raises LockLostError.
    with pytest.raises(xflock.LockLostError):
        with lease:
            pass  # pragma: no cover

    # Early release inside `with lease:` exits cleanly without spurious LockLostError.
    lease2 = xflock.acquire_xflock(lock_path, fsync=False)
    with lease2:
        assert lease2.release() is True
    assert lease2.released is True

    # External loss raises LockLostError on normal exit.
    lease3 = xflock.acquire_xflock(lock_path, fsync=False)
    with pytest.raises(xflock.LockLostError) as exc_lost:
        with lease3:
            assert xflock.release_xflock(lock_path, token=lease3.token) is True
    assert exc_lost.value.token == lease3.token

    # Body exception propagates untouched and attaches note if foreign entries remain.
    lease4 = xflock.acquire_xflock(lock_path, fsync=False)
    with pytest.raises(RuntimeError, match="inner failure") as exc_body:
        with lease4:
            (lock_path / "held" / "stray.bin").write_bytes(b"x")
            raise RuntimeError("inner failure")
    assert any("stray.bin" in note for note in getattr(exc_body.value, "__notes__", []))
    assert lease4.released is True


#
# ---- 4. `LockTimeoutError.holder_owner` & `on_contention` callback ----


def test_timeout_holder_owner_and_pickle_roundtrip(tmp_path: Path) -> None:
    lock_path = tmp_path / "holder_owner.lock"
    with xflock.xflock(lock_path, fsync=False) as holder:
        with pytest.raises(xflock.LockTimeoutError) as exc_info:
            xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False)
        err = exc_info.value
        assert err.holder_token == holder.token
        assert err.holder_state == "running"
        assert err.holder_owner is not None
        assert err.holder_owner.format == "f02"
        assert err.holder_owner.token == holder.token
        assert err.holder_owner.pid == os.getpid()

        restored = pickle.loads(pickle.dumps(err))
        assert restored.holder_owner == err.holder_owner
        assert restored.holder_token == err.holder_token
        assert restored.holder_state == err.holder_state

    # Corrupt record -> holder_owner is None.
    bad_lock = tmp_path / "corrupt_owner.lock"
    bad_lock.mkdir()
    (bad_lock / ".xflock-f02").write_bytes(b"")
    (bad_lock / "held").mkdir()
    tok = _protocol._new_lock_token()
    (bad_lock / "held" / f"owner-{tok}.json").write_bytes(b"not-json")
    with pytest.raises(xflock.LockTimeoutError) as exc_bad:
        xflock.acquire_xflock(bad_lock, timeout=0.0, fsync=False)
    assert exc_bad.value.holder_state == "invalid"
    assert exc_bad.value.holder_owner is None


def test_on_contention_once_not_on_try_lock_exception_cleanup_and_cancel(tmp_path: Path) -> None:
    lock_path = tmp_path / "contention_cb.lock"

    # Non-callable rejected immediately before touching disk.
    with pytest.raises(TypeError, match="on_contention"):
        xflock.acquire_xflock(
            tmp_path / "untouched.lock",
            timeout=0.0,
            on_contention=cast("Any", 123),
        )
    assert not (tmp_path / "untouched.lock").exists()

    # Immediate uncontended acquire never invokes on_contention.
    seen: list[xflock.LockInfo] = []
    with xflock.xflock(lock_path, timeout=1.0, fsync=False, on_contention=seen.append):
        pass
    assert seen == []

    # `timeout=0` try-lock fails immediately without invoking on_contention.
    with xflock.xflock(lock_path, fsync=False) as holder:
        with pytest.raises(xflock.LockTimeoutError):
            xflock.acquire_xflock(lock_path, timeout=0.0, fsync=False, on_contention=seen.append)
        assert seen == []

        # Callback raising aborts cleanly and removes its stage directory.
        def boom(_info: xflock.LockInfo) -> None:
            raise ValueError("abort from callback")

        with pytest.raises(ValueError, match="abort from callback"):
            xflock.acquire_xflock(
                lock_path,
                timeout=1.0,
                poll_interval=0.01,
                fsync=False,
                on_contention=boom,
            )
        assert [p.name for p in lock_path.iterdir() if p.name.startswith("stage-")] == []

        # Callback setting cancel_event cancels immediately without sleeping!
        cancel = threading.Event()
        seen_cancel: list[xflock.LockInfo] = []

        def cancel_on_wait(info: xflock.LockInfo) -> None:
            seen_cancel.append(info)
            cancel.set()

        t0 = time.monotonic()
        with pytest.raises(xflock.LockCancelledError):
            xflock.acquire_xflock(
                lock_path,
                timeout=10.0,
                poll_interval=5.0,
                fsync=False,
                cancel_event=cancel,
                on_contention=cancel_on_wait,
            )
        assert time.monotonic() - t0 < 1.0
        assert len(seen_cancel) == 1
        assert seen_cancel[0].status == "locked"
        assert seen_cancel[0].holder_state == "running"
        assert seen_cancel[0].token == holder.token
        assert seen_cancel[0].owner is not None
        assert seen_cancel[0].owner.pid == os.getpid()

    # Real contention across multiple polls invokes on_contention EXACTLY ONCE, then acquires.
    held = xflock.acquire_xflock(lock_path, fsync=False)
    events: list[xflock.LockInfo] = []

    def release_later() -> None:
        time.sleep(0.08)
        held.release()

    releaser = threading.Thread(target=release_later)
    releaser.start()
    try:
        with xflock.xflock(
            lock_path,
            timeout=5.0,
            poll_interval=0.01,
            fsync=False,
            on_contention=events.append,
        ):
            pass
    finally:
        releaser.join()
    assert len(events) == 1
    assert events[0].status == "locked"
    assert events[0].token == held.token


#
# ---- 5. `LockNameError(XfLockError, ValueError)` ----


def test_lock_name_error_hierarchy_pickle_and_cli_exit_64(tmp_path: Path) -> None:
    assert issubclass(xflock.LockNameError, xflock.XfLockError)
    assert issubclass(xflock.LockNameError, ValueError)

    bad = tmp_path / "-bad.lock"
    for fn in (
        lambda: xflock.acquire_xflock(bad, timeout=0.0),
        lambda: xflock.inspect_xflock(bad),
        lambda: xflock.clean_xflock(bad),
        lambda: xflock.release_xflock(bad, token=_protocol._new_lock_token()),
        lambda: xflock.format_release_command(bad, token=_protocol._new_lock_token()),
    ):
        with pytest.raises(xflock.LockNameError) as exc_info:
            fn()
        assert isinstance(exc_info.value, xflock.XfLockError)
        assert isinstance(exc_info.value, ValueError)
        assert exc_info.value.lock_path == bad
        unpickled = pickle.loads(pickle.dumps(exc_info.value))
        assert isinstance(unpickled, xflock.LockNameError)
        assert unpickled.lock_path == bad

    # Windows-style drive-relative and device paths also raise LockNameError.
    with pytest.raises(xflock.LockNameError):
        _protocol._anchor_lock_path(r"C:rel.lock", cwd=lambda: r"C:\work", win=True)
    with pytest.raises(xflock.LockNameError):
        _protocol._anchor_lock_path(r"\\.\C:\dev.lock", cwd=lambda: r"C:\work", win=True)

    # CLI still maps invalid lock names to exit 64 (usage error).
    assert _cli.main(["inspect", str(bad)]) == _cli.EXIT_USAGE


#
# ---- 6. `timeout=None` (wait indefinitely) ----


def test_timeout_none_waits_indefinitely_and_honors_cancel(tmp_path: Path) -> None:
    lock_path = tmp_path / "indefinite.lock"

    # Non-finite / invalid timeouts remain rejected.
    for bad_timeout in (math.inf, -math.inf, math.nan, -0.1, True, False):
        with pytest.raises(ValueError, match="timeout"):
            xflock.acquire_xflock(lock_path, timeout=cast("Any", bad_timeout))

    # Waits across contention until released by another thread.
    held = xflock.acquire_xflock(lock_path, fsync=False)
    seen: list[xflock.LockInfo] = []

    def releaser() -> None:
        time.sleep(0.06)
        held.release()

    t = threading.Thread(target=releaser)
    t.start()
    try:
        with xflock.xflock(
            lock_path,
            timeout=None,
            poll_interval=0.01,
            fsync=False,
            on_contention=seen.append,
        ) as lease:
            lease.assert_owned()
    finally:
        t.join()
    assert len(seen) == 1

    # Honors cancel_event during indefinite wait.
    with xflock.xflock(lock_path, fsync=False):
        cancel = threading.Event()
        timer = threading.Timer(0.05, cancel.set)
        timer.start()
        try:
            with pytest.raises(xflock.LockCancelledError):
                xflock.acquire_xflock(
                    lock_path,
                    timeout=None,
                    poll_interval=0.01,
                    fsync=False,
                    cancel_event=cancel,
                )
        finally:
            timer.cancel()

    # `_format_timeout_message` also formats `timeout=None` cleanly if invoked directly.
    msg = ml._format_timeout_message(  # pyright: ignore[reportPrivateUsage]
        lock_path, None, _protocol._LockInspection("absent"), time.time(), verdict="contended"
    )
    assert "no timeout" in msg


#
# ---- 7. Adversarial-review regression tests ----


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits and AF_UNIX sockets")
def test_assert_owned_readonly_held_private_takeover_and_unix_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Read-only `<lock>/held` (0o555, simulating multi-user 0o755 takeover):
    #    - while our owner file exists, assert_owned() succeeds (ignoring EACCES on futimens(held_fd))
    #    - when our owner file is absent, assert_owned() raises LockLostError (NOT PermissionError)
    lp = tmp_path / "ro_held.lock"
    lease = xflock.acquire_xflock(lp, fsync=False)
    held = lp / "held"
    owner_path = held / f"owner-{lease.token}.json"
    held.chmod(0o555)
    try:
        lease.assert_owned()
        held.chmod(0o755)
        owner_path.unlink()
        held.chmod(0o555)
        with pytest.raises(xflock.LockLostError):
            lease.assert_owned()
    finally:
        held.chmod(0o755)
        if held.exists():
            held.rmdir()

    # 2. Simulated cross-user private (0o700) `<lock>/held` takeover -> LockLostError.
    lp_priv = tmp_path / "priv_takeover.lock"
    lease_priv = xflock.acquire_xflock(lp_priv, fsync=False)
    real_open = os.open
    real_lstat = os.lstat

    def eacces_on_held_open(p: Any, *args: Any, **kwargs: Any) -> int:
        if os.fsdecode(p) == "held":
            raise PermissionError(errno.EACCES, "Permission denied", "held")
        return real_open(p, *args, **kwargs)

    def other_uid_held_lstat(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(p, *args, **kwargs)
        if os.fsdecode(p) == "held":
            return os.stat_result(
                (
                    stat.S_IFDIR | 0o700,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    os.geteuid() + 1,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )
        return st

    monkeypatch.setattr(os, "open", eacces_on_held_open)
    monkeypatch.setattr(os, "lstat", other_uid_held_lstat)
    with pytest.raises(xflock.LockLostError, match="another user"):
        lease_priv.assert_owned()
    monkeypatch.undo()
    assert lease_priv.release() is True

    # 3. Planted Unix domain socket (AF_UNIX) at owner-<token>.json -> LockLostError on macOS/Linux.
    #    Use a short `/tmp`-rooted directory so `sun_path` stays under macOS's 104-byte limit.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="x") as short_dir:
        lp_sock = Path(short_dir) / "a"
        lease_sock = xflock.acquire_xflock(lp_sock, fsync=False)
        sock_path = lp_sock / "held" / f"owner-{lease_sock.token}.json"
        sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(sock_path))
            with pytest.raises(xflock.LockLostError):
                lease_sock.assert_owned()
        finally:
            srv.close()
            if sock_path.exists():
                sock_path.unlink()
            (lp_sock / "held").rmdir()


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB simulated on POSIX")
def test_assert_owned_linux_smb_recovers_from_transient_enotdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "smb_enotdir.lock"

    def _no_look(_p: Path) -> bool:
        return False

    def _is_smb(_p: Path) -> bool:
        return True

    monkeypatch.setattr(_fs, "_may_look_into", _no_look)
    monkeypatch.setattr(_fs, "_is_linux_smb_filesystem", _is_smb)
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    owner_path = lock_path / "held" / f"owner-{lease.token}.json"

    real_lstat = os.lstat
    injected = [0]

    def flaky_lstat(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fsdecode(p) == str(owner_path) and injected[0] == 0:
            injected[0] += 1
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", str(owner_path))
        return real_lstat(p, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", flaky_lstat)
    lease.assert_owned()
    assert injected[0] == 1
    monkeypatch.undo()
    assert lease.release() is True


def test_on_contention_dead_reclaim_and_slow_callback_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "dead_cb.lock"
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")
    held = lock_path / "held"
    held.mkdir()
    dead_tok = _protocol._new_lock_token()
    rec = _protocol._serialize_owner_record(
        dead_tok,
        {
            "host": "local-test",
            "pid": 999_999_999,
            "machine_id": "m1",
            "boot_id": "b1",
            "start": 1,
            "pidns": None,
            "timens": None,
            "created_at": "2026-12-29T00:00:00Z",
        },
    )
    (held / f"owner-{dead_tok}.json").write_bytes(rec)

    def _always_dead(*_args: Any, **_kwargs: Any) -> str:
        return "dead"

    monkeypatch.setattr(_liveness, "_probe_owner_liveness_verdict", _always_dead)

    # 1. reclaim_dead=False -> on_contention fires with holder_state="dead".
    now_dead = [1000.0]

    def _sleep_dead(secs: float) -> None:
        now_dead[0] += max(0.0, secs)

    seen_dead: list[xflock.LockInfo] = []
    with monkeypatch.context() as clock_patch:
        clock_patch.setattr(time, "monotonic", lambda: now_dead[0])
        clock_patch.setattr(time, "sleep", _sleep_dead)
        with pytest.raises(xflock.LockTimeoutError) as exc_dead:
            xflock.acquire_xflock(
                lock_path,
                timeout=0.05,
                poll_interval=0.01,
                reclaim_dead=False,
                fsync=False,
                on_contention=seen_dead.append,
            )
    assert exc_dead.value.holder_state == "dead"
    assert len(seen_dead) == 1
    assert seen_dead[0].holder_state == "dead"
    assert seen_dead[0].token == dead_tok

    # 2. reclaim_dead=True -> dead holder reclaimed immediately; on_contention NEVER fires.
    seen_reclaim: list[xflock.LockInfo] = []
    with xflock.xflock(
        lock_path,
        timeout=1.0,
        poll_interval=0.01,
        reclaim_dead=True,
        fsync=False,
        on_contention=seen_reclaim.append,
    ):
        pass
    assert seen_reclaim == []
    monkeypatch.undo()

    # 3. Slow on_contention callback consuming past timeout raises immediately without extra sleep.
    with xflock.xflock(lock_path, fsync=False):
        now_slow = [1000.0]

        def _no_sleep(secs: float) -> None:
            raise AssertionError(
                f"unexpected sleep of {secs}s after slow callback exhausted timeout"
            )

        def slow_cb(_info: xflock.LockInfo) -> None:
            now_slow[0] += 0.1

        with monkeypatch.context() as clock_patch:
            clock_patch.setattr(time, "monotonic", lambda: now_slow[0])
            clock_patch.setattr(time, "sleep", _no_sleep)
            with pytest.raises(xflock.LockTimeoutError):
                xflock.acquire_xflock(
                    lock_path,
                    timeout=0.04,
                    poll_interval=5.0,
                    fsync=False,
                    on_contention=slow_cb,
                )


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits and symlinks")
def test_private_probe_mode_and_parent_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Ephemeral _probe_fs_now file during pruning uses 0o600 when private=True.
    lp = tmp_path / "priv_prune.lock"
    lp.mkdir(mode=0o700)
    (lp / ".xflock-f02").write_bytes(b"")
    (lp / f"retire-{_protocol._new_lock_token()}.json").write_bytes(b"")
    probe_modes: list[int] = []
    real_open = os.open

    def spy_open(p: Any, flags: int, mode: int = 0o777, *args: Any, **kwargs: Any) -> int:
        if os.path.basename(os.fsdecode(p)).startswith("retire-"):
            probe_modes.append(mode)
        return real_open(p, flags, mode, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    old_umask = os.umask(0o022)
    try:
        ml._prune_expired_sidecars(lp, now_s=None, file_mode=0o600)  # pyright: ignore[reportPrivateUsage]
    finally:
        os.umask(old_umask)
    monkeypatch.undo()
    assert probe_modes == [0o600]

    # 2. make_parents=True, private=True follows intermediate symlink-to-dir without chmodding target.
    target_dir = tmp_path / "sym_target"
    target_dir.mkdir(mode=0o755)
    target_dir.chmod(0o755)
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(target_dir)
    sym_lock = sym_parent / "sub" / "via_sym.lock"
    old_umask = os.umask(0o022)
    try:
        with xflock.xflock(sym_lock, make_parents=True, private=True, fsync=False):
            assert stat.S_IMODE(target_dir.lstat().st_mode) == 0o755
            assert stat.S_IMODE((sym_parent / "sub").lstat().st_mode) == 0o700
            assert stat.S_IMODE(sym_lock.lstat().st_mode) == 0o700
    finally:
        os.umask(old_umask)

    # 3. make_parents=True, private=True with a regular file as intermediate parent fails cleanly.
    blocker = tmp_path / "file_blocker"
    blocker.write_text("not a dir", encoding="utf-8")
    with pytest.raises((FileExistsError, NotADirectoryError)):
        xflock.acquire_xflock(
            blocker / "nested" / "bad.lock", make_parents=True, private=True, fsync=False
        )


def test_s9_slow_on_contention_refreshes_inspection_after_holder_releases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "s9_fresh.lock"
    holder = xflock.acquire_xflock(lock_path, fsync=False)
    seen: list[xflock.LockInfo] = []
    now = [1000.0]

    def _no_sleep(secs: float) -> None:
        raise AssertionError(f"unexpected sleep of {secs}s after slow callback exhausted timeout")

    def slow_release(info: xflock.LockInfo) -> None:
        seen.append(info)
        assert holder.release() is True
        now[0] += 0.1

    with monkeypatch.context() as clock_patch:
        clock_patch.setattr(time, "monotonic", lambda: now[0])
        clock_patch.setattr(time, "sleep", _no_sleep)
        with pytest.raises(xflock.LockTimeoutError) as exc_info:
            xflock.acquire_xflock(
                lock_path,
                timeout=0.04,
                poll_interval=5.0,
                fsync=False,
                on_contention=slow_release,
            )
    assert len(seen) == 1
    assert seen[0].token == holder.token
    # Fresh inspection after callback sees unlocked state (not stale released holder) and does
    # NOT speculatively acquire past the deadline.
    assert exc_info.value.holder_state == "contended"
    assert exc_info.value.holder_token is None
    assert exc_info.value.holder_owner is None
    assert xflock.inspect_xflock(lock_path).status == "unlocked"


def test_sleep_or_cancel_caps_delay_at_threading_timeout_max() -> None:
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(xflock.LockCancelledError):
        ml._sleep_or_cancel(  # pyright: ignore[reportPrivateUsage]
            Path("/tmp/huge_delay.lock"), cancel, threading.TIMEOUT_MAX * 2.0
        )
