"""Tests for v0.2.0 ergonomics: XfLockError, is_valid_lock_name, dotfile names, and inspect_xflock."""

from __future__ import annotations

import errno
import json
import os
import pickle
import stat
import sys
from pathlib import Path
from typing import Any, cast

import pytest

import xflock
import xflock._fs as _fs
import xflock._liveness as _liveness
import xflock._protocol as _protocol
import xflock.locking as ml


def _held(lock_path: Path) -> Path:
    """`<lock>/held`, which exists with the record in it while the lock is held."""
    return lock_path / "held"


def _write_raw_owner(
    lock_path: Path,
    token: str,
    payload: bytes | dict[str, Any],
) -> Path:
    _held(lock_path).mkdir(parents=True, exist_ok=True)
    p = _held(lock_path) / f"owner-{token}.json"
    if isinstance(payload, dict):
        raw = json.dumps(payload, separators=(",", ":")).encode("ascii") + b"\n"
    else:
        raw = payload
    p.write_bytes(raw)
    return p


def _sample_record(token: str, **overrides: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "xflock": "f01",
        "token": token,
        "host": "remote-worker.example",
        "pid": 4242,
        "machine_id": None,
        "boot_id": None,
        "pidns": None,
        "timens": None,
        "start": None,
    }
    rec.update(overrides)
    return rec


def test_is_valid_lock_name_public_api() -> None:
    for good in (
        "index.lock",
        ".xflock",
        ".app.lock",
        "_job.lock",
        "..job.lock",
        "COM0.lock",
        "x" * 128,
    ):
        assert xflock.is_valid_lock_name(good) is True, good

    for bad in (
        "",
        "x" * 129,
        "-bad.lock",
        "trailing.",
        "foo.locktmp",
        "foo.LOCKTMP",
        ".locktmp",
        "CON",
        "nul.lock",
        "dir/app.lock",
        "dir\\app.lock",
        "na\u00efve.lock",
    ):
        assert xflock.is_valid_lock_name(bad) is False, bad

    # Untyped dynamic callers get False rather than raising TypeError.
    assert xflock.is_valid_lock_name(cast("Any", None)) is False
    assert xflock.is_valid_lock_name(cast("Any", 123)) is False


def test_dotfile_lock_names_keep_every_entry_inside_the_lock_directory(tmp_path: Path) -> None:
    """A lock makes nothing beside its own directory, so `x.lock` and `.x.lock` share nothing."""
    names = ["settings.lock", ".settings.lock", ".xflock", "_job.lock", "..job.lock"]
    for name in names:
        lp = tmp_path / name
        with xflock.xflock(lp, fsync=False) as lease:
            assert (_held(lp) / f"owner-{lease.token}.json").is_file()
        assert os.listdir(lp) == []
    assert sorted(os.listdir(tmp_path)) == sorted(names)

    with (
        xflock.xflock(tmp_path / "settings.lock", fsync=False) as plain,
        xflock.xflock(tmp_path / ".settings.lock", fsync=False) as dot,
    ):
        assert plain.token != dot.token
        assert _held(tmp_path / "settings.lock").is_dir()
        assert _held(tmp_path / ".settings.lock").is_dir()
    assert not _held(tmp_path / "settings.lock").exists()
    assert not _held(tmp_path / ".settings.lock").exists()


def test_xflock_error_single_inheritance_and_b5_regressions(tmp_path: Path) -> None:
    assert issubclass(xflock.LockTimeoutError, xflock.XfLockError)
    assert issubclass(xflock.LockLostError, xflock.XfLockError)
    assert issubclass(xflock.ForeignEntriesLeftoverError, xflock.XfLockError)
    assert issubclass(xflock.LockWrongProcessError, xflock.XfLockError)
    assert not issubclass(xflock.LockTimeoutError, OSError)
    assert not issubclass(xflock.ForeignEntriesLeftoverError, OSError)

    # B5 case 1: failing `with` body + foreign entry propagates original exception with note (no AttributeError).
    lock_path = tmp_path / "b5_body.lock"
    with pytest.raises(ArithmeticError, match="boom") as exc_info:
        with xflock.xflock(lock_path, fsync=False):
            (_held(lock_path) / ".DS_Store").write_text("junk", encoding="utf-8")
            raise ArithmeticError("boom")
    notes = getattr(exc_info.value, "__notes__", [])
    assert any(".DS_Store" in note for note in notes), notes
    # Owner record was retired cleanly even though `held` remains with .DS_Store.
    assert [p.name for p in _held(lock_path).iterdir()] == [".DS_Store"]

    # B5 case 2: acquisition rollback with foreign entry attaches note cleanly (no AttributeError).
    lock_rb = tmp_path / "b5_rollback.lock"
    lease = xflock.acquire_xflock(lock_rb, fsync=False)
    (_held(lock_rb) / "stray.txt").write_text("x", encoding="utf-8")
    cause = KeyboardInterrupt("ctrl-c")
    assert (
        ml._rollback_token(_held(lock_rb), lease.token, cause, give_up_at=1e18)  # pyright: ignore[reportPrivateUsage]
        is True
    )
    assert any("stray.txt" in note for note in getattr(cause, "__notes__", []))
    assert [p.name for p in _held(lock_rb).iterdir()] == ["stray.txt"]

    # B5 case 3: dead-owner reclaim with foreign entry does not crash; returns False cleanly.
    lock_dead = tmp_path / "b5_reclaim.lock"
    dead_tok = _protocol._new_lock_token()
    _write_raw_owner(lock_dead, dead_tok, _sample_record(dead_tok))
    (_held(lock_dead) / "stray.txt").write_text("x", encoding="utf-8")
    insp = _protocol._LockInspection(
        "valid", owner_file=f"owner-{dead_tok}.json", info=_sample_record(dead_tok)
    )
    assert ml._reclaim_dead_lock(_held(lock_dead), insp) is False  # pyright: ignore[reportPrivateUsage]
    assert [p.name for p in _held(lock_dead).iterdir()] == ["stray.txt"]

    # ForeignEntriesLeftoverError carries token and survives pickle.
    lock_fe = tmp_path / "fe_token.lock"
    lease_fe = xflock.acquire_xflock(lock_fe, fsync=False)
    (_held(lock_fe) / "junk").write_text("j", encoding="utf-8")
    with pytest.raises(xflock.ForeignEntriesLeftoverError) as fe_info:
        lease_fe.release()
    assert isinstance(fe_info.value, xflock.XfLockError)
    assert fe_info.value.token == lease_fe.token
    assert fe_info.value.entries == ("junk",)
    unpickled = pickle.loads(pickle.dumps(fe_info.value))
    assert (unpickled.lock_path, unpickled.token, unpickled.entries) == (
        lock_fe,
        lease_fe.token,
        ("junk",),
    )


def test_inspect_xflock_all_states_and_invalid_reasons(tmp_path: Path) -> None:
    # 1. Unlocked (parent exists vs parent missing)
    p_absent = tmp_path / "absent.lock"
    info = xflock.inspect_xflock(p_absent)
    assert info.status == "unlocked"
    assert info.holder_state is None
    assert info.invalid_reason is None
    assert info.token is None
    assert info.record_token is None
    assert info.owner is None
    assert info.foreign_entries == ()
    assert info.detail is None

    p_missing_parent = tmp_path / "nope" / "missing.lock"
    info_mp = xflock.inspect_xflock(p_missing_parent)
    assert info_mp.status == "unlocked"
    assert info_mp.detail == "parent directory does not exist"

    # 2. A lock directory without `held` is unlocked, and an empty `held` is empty.
    p_empty = tmp_path / "empty.lock"
    p_empty.mkdir()
    (p_empty / ".DS_Store").write_text("junk", encoding="utf-8")
    info_u = xflock.inspect_xflock(p_empty)
    assert (info_u.status, info_u.detail, info_u.foreign_entries) == ("unlocked", None, ())
    _held(p_empty).mkdir()
    info_e = xflock.inspect_xflock(p_empty)
    assert info_e.status == "empty"
    assert info_e.holder_state is None

    # 3. Clean held lock (running self)
    p_held = tmp_path / "held.lock"
    with xflock.xflock(p_held, fsync=False) as lease:
        info_h = xflock.inspect_xflock(p_held)
        assert info_h.status == "locked"
        assert info_h.holder_state == "running"
        assert info_h.invalid_reason is None
        assert info_h.token == lease.token
        assert info_h.record_token == lease.token
        assert info_h.owner is not None
        assert info_h.owner.format == "f01"
        assert info_h.owner.pid == os.getpid()
        assert info_h.foreign_entries == ()

    # 4. Held lock with nullable host=None (unknown remote/unscoped)
    p_null_host = tmp_path / "null_host.lock"
    tok_nh = _protocol._new_lock_token()
    _write_raw_owner(p_null_host, tok_nh, _sample_record(tok_nh, host=None))
    info_nh = xflock.inspect_xflock(p_null_host)
    assert info_nh.status == "locked"
    assert info_nh.holder_state == "unknown"
    assert info_nh.owner is not None and info_nh.owner.host is None

    # 5. invalid: foreign_entries alongside valid owner (XF-INS-02)
    p_dirty = tmp_path / "dirty.lock"
    with xflock.xflock(p_dirty, fsync=False) as lease:
        (_held(p_dirty) / ".DS_Store").write_text("junk", encoding="utf-8")
        info_d = xflock.inspect_xflock(p_dirty)
        assert info_d.status == "invalid"
        assert info_d.invalid_reason == "foreign_entries"
        assert info_d.holder_state == "running"
        assert info_d.token == lease.token
        assert info_d.record_token == lease.token
        assert info_d.owner is not None
        assert info_d.foreign_entries == (".DS_Store",)
        (_held(p_dirty) / ".DS_Store").unlink()

    # 6. invalid: unreadable_record (0-byte, oversized, and token-mismatched regular files expose record_token)
    p_zero = tmp_path / "zero.lock"
    tok_z = _protocol._new_lock_token()
    _write_raw_owner(p_zero, tok_z, b"")
    info_z = xflock.inspect_xflock(p_zero)
    assert info_z.status == "invalid"
    assert info_z.invalid_reason == "unreadable_record"
    assert info_z.owner is None
    assert info_z.token is None
    assert info_z.holder_state is None
    assert info_z.record_token == tok_z
    assert info_z.record_token is not None
    # Operator recovers damaged record cleanly using record_token!
    assert xflock.release_xflock(p_zero, token=info_z.record_token) is True
    assert not _held(p_zero).exists()

    p_over = tmp_path / "oversized.lock"
    tok_o = _protocol._new_lock_token()
    _write_raw_owner(p_over, tok_o, b" " * 4097)
    info_o = xflock.inspect_xflock(p_over)
    assert info_o.status == "invalid"
    assert info_o.invalid_reason == "unreadable_record"
    assert info_o.record_token == tok_o

    p_mis = tmp_path / "mismatch.lock"
    tok_m1, tok_m2 = _protocol._new_lock_token(), _protocol._new_lock_token()
    _write_raw_owner(p_mis, tok_m1, _sample_record(tok_m2))
    info_mis = xflock.inspect_xflock(p_mis)
    assert info_mis.status == "invalid"
    assert info_mis.invalid_reason == "unreadable_record"
    assert info_mis.record_token == tok_m1

    # 7. invalid: unsupported_format (f02 regular file exposes record_token with upgrade detail)
    p_f02 = tmp_path / "f02.lock"
    tok_f02 = _protocol._new_lock_token()
    _write_raw_owner(
        p_f02,
        tok_f02,
        f'{{"xflock":"f02","token":"{tok_f02}"}}\n'.encode("ascii"),
    )
    info_f02 = xflock.inspect_xflock(p_f02)
    assert info_f02.status == "invalid"
    assert info_f02.invalid_reason == "unsupported_format"
    assert info_f02.owner is None
    assert info_f02.token is None
    assert info_f02.record_token == tok_f02
    assert info_f02.detail is not None and info_f02.detail.startswith(
        "unsupported lock format: f02"
    )

    # 8. invalid: multiple_owners (foreign_entries has ONLY non-owner entries)
    p_multi = tmp_path / "multi.lock"
    t1, t2 = _protocol._new_lock_token(), _protocol._new_lock_token()
    _write_raw_owner(p_multi, t1, _sample_record(t1))
    _write_raw_owner(p_multi, t2, _sample_record(t2))
    (_held(p_multi) / "stray.txt").write_text("x", encoding="utf-8")
    info_m = xflock.inspect_xflock(p_multi)
    assert info_m.status == "invalid"
    assert info_m.invalid_reason == "multiple_owners"
    assert info_m.owner is None
    assert info_m.record_token is None
    assert info_m.foreign_entries == ("stray.txt",)

    # 9. Data in the lock directory itself is not part of the lock: it is unlocked, and acquire
    #    and release leave the data alone.
    p_data = tmp_path / "notlock.lock"
    p_data.mkdir()
    items = [f"item-{i:03d}" for i in range(70)]
    for item in items:
        (p_data / item).write_text("", encoding="utf-8")
    info_data = xflock.inspect_xflock(p_data)
    assert (info_data.status, info_data.invalid_reason) == ("unlocked", None)
    assert (info_data.foreign_entries, info_data.detail) == ((), None)
    with xflock.xflock(p_data, fsync=False) as lease:
        assert xflock.inspect_xflock(p_data).token == lease.token
    assert sorted(os.listdir(p_data)) == items

    # 10. invalid: not_a_lock + 64-entry cap, for data in `held`
    p_notlock = tmp_path / "notlock_held.lock"
    _held(p_notlock).mkdir(parents=True)
    for item in items:
        (_held(p_notlock) / item).write_text("", encoding="utf-8")
    info_nl = xflock.inspect_xflock(p_notlock)
    assert info_nl.status == "invalid"
    assert info_nl.invalid_reason == "not_a_lock"
    assert info_nl.record_token is None
    assert len(info_nl.foreign_entries) == 64
    assert info_nl.detail is not None and "showing 64 of 70" in info_nl.detail

    # 11. Non-directory and invalid lock name errors
    p_file = tmp_path / "regular.lock"
    p_file.write_text("not a dir", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        xflock.inspect_xflock(p_file)
    with pytest.raises(ValueError, match="invalid lock path name"):
        xflock.inspect_xflock(tmp_path / "-bad.lock")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink and FIFO owner checks")
def test_inspect_xflock_non_regular_owner_and_unicode_sort(tmp_path: Path) -> None:
    # Symlink at lock path raises NotADirectoryError.
    target = tmp_path / "real_dir"
    target.mkdir()
    sym = tmp_path / "sym.lock"
    sym.symlink_to(target)
    with pytest.raises(NotADirectoryError):
        xflock.inspect_xflock(sym)

    # Symlink owner file inside lock dir yields unreadable_record with record_token=None.
    p_sym_owner = tmp_path / "sym_owner.lock"
    _held(p_sym_owner).mkdir(parents=True)
    tok = _protocol._new_lock_token()
    decoy = tmp_path / "decoy.json"
    decoy.write_text(json.dumps(_sample_record(tok)), encoding="utf-8")
    (_held(p_sym_owner) / f"owner-{tok}.json").symlink_to(decoy)
    info = xflock.inspect_xflock(p_sym_owner)
    assert info.status == "invalid"
    assert info.invalid_reason == "unreadable_record"
    assert info.record_token is None

    # Unicode scalar sort order: U+E000 sorts before U+10000 (unlike UTF-16 code-unit sort).
    p_sort = tmp_path / "sort.lock"
    _held(p_sort).mkdir(parents=True)
    (_held(p_sort) / "\U00010000").write_text("", encoding="utf-8")
    (_held(p_sort) / "\ue000").write_text("", encoding="utf-8")
    info_s = xflock.inspect_xflock(p_sort)
    assert info_s.foreign_entries == ("\ue000", "\U00010000")

    # Standalone non-surrogateescape lone surrogates never raise UnicodeEncodeError.
    assert _protocol._sanitize_display_name("a\ud800b") == "a\ufffdb"
    assert _protocol._sanitize_display_name("plain") == "plain"

    # Non-UTF-8 byte filename replaced with U+FFFD (valid JSON with zero lone surrogates).
    if sys.platform.startswith("linux"):
        p_raw = tmp_path / "raw_bytes.lock"
        _held(p_raw).mkdir(parents=True)
        raw_name = os.fsencode(_held(p_raw)) + b"/bad_\xff_name"
        os.close(os.open(raw_name, os.O_CREAT | os.O_WRONLY, 0o600))
        info_r = xflock.inspect_xflock(p_raw)
        assert info_r.foreign_entries == ("bad_\ufffd_name",)
        encoded = json.dumps(list(info_r.foreign_entries), ensure_ascii=False)
        assert "\\udc" not in encoded.lower()


def test_inspect_xflock_strictly_read_only_smb_fuse_estale_and_d9_recheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writes: list[str] = []

    def forbid(name: str) -> Any:
        def _boom(*args: Any, **_kwargs: Any) -> Any:
            writes.append(name)
            raise AssertionError(f"read-only inspect mutated filesystem via {name}: {args}")

        return _boom

    # Set up fixtures before arming write traps for inspect_xflock calls.
    p_smb = tmp_path / "smb.lock"
    _held(p_smb).mkdir(parents=True)
    p_churn = tmp_path / "churn.lock"
    tok_c = _protocol._new_lock_token()
    _write_raw_owner(p_churn, tok_c, _sample_record(tok_c))

    p_d9 = tmp_path / "d9.lock"
    tok_d9 = _protocol._new_lock_token()
    owner_d9 = _write_raw_owner(p_d9, tok_d9, _sample_record(tok_d9))

    p_smb_file = tmp_path / "smb_file.lock"
    p_smb_file.write_text("file", encoding="utf-8")

    # Now arm write traps for the actual inspect_xflock calls (released before tmp_path teardown).
    with monkeypatch.context() as trap:
        trap.setattr(os, "mkdir", forbid("mkdir"))
        trap.setattr(os, "rmdir", forbid("rmdir"))
        trap.setattr(os, "unlink", forbid("unlink"))
        trap.setattr(os, "rename", forbid("rename"))
        trap.setattr(os, "utime", forbid("utime"))

        def always_false(_p: Any) -> bool:
            return False

        def always_true(_p: Any) -> bool:
            return True

        # XF-INS-05 Linux SMB listing ban
        with monkeypatch.context() as m:
            m.setattr(_fs, "_may_look_into", always_false)
            m.setattr(os, "listdir", forbid("listdir"))
            info_smb = xflock.inspect_xflock(p_smb)
            assert info_smb.status == "unlisted"
            assert info_smb.holder_state is None
            assert "XF-INS-05" in (info_smb.detail or "")

        # XF-NAM-05 Linux FUSE refusal is skipped on inspect_xflock
        with monkeypatch.context() as m:
            m.setattr(_fs, "_is_linux_fuse_mount", always_true)
            info_fuse = xflock.inspect_xflock(p_smb)
            assert info_fuse.status == "empty"

        # ESTALE / disappearing entry churn returns contended without calling rmdir!
        with monkeypatch.context() as m:

            def fake_read(*_args: Any, **_kwargs: Any) -> Any:
                raise OSError(errno.ESTALE, "stale")

            m.setattr(_fs, "_read_regular_file", fake_read)
            info_churn = xflock.inspect_xflock(p_churn)
            assert info_churn.status == "contended"

        # SMB non-dir recheck in read_only=True must NOT call os.utime(parent)!
        with monkeypatch.context() as m:
            m.setattr(_fs, "_is_linux_smb_filesystem", always_true)
            m.setattr(_fs, "_is_verified_local_filesystem", always_false)
            m.setattr(_fs, "_SMB_NOT_A_DIR_RECHECK_S", 0.02)
            m.setattr(_fs, "_WIN_RETRY_POLL_S", 0.002)
            with pytest.raises(NotADirectoryError):
                xflock.inspect_xflock(p_smb_file)

        # D9 false-dead recheck: owner disappears between read and lstat recheck -> retries -> unlocked!
        with monkeypatch.context() as m:
            orig_lstat = os.lstat
            probe_calls = 0

            def fake_verdict(*_args: Any, **_kwargs: Any) -> Any:
                nonlocal probe_calls
                probe_calls += 1
                return "dead"

            def disappearing_lstat(p: Any, *args: Any, **kwargs: Any) -> os.stat_result:
                if probe_calls > 0 and Path(p) in {owner_d9, _held(p_d9)}:
                    raise FileNotFoundError(errno.ENOENT, "gone", str(p))
                return orig_lstat(p, *args, **kwargs)

            m.setattr(_liveness, "_probe_owner_liveness_verdict", fake_verdict)
            m.setattr(os, "lstat", disappearing_lstat)
            info_d9 = xflock.inspect_xflock(p_d9)
            assert probe_calls == 1
            assert info_d9.status == "unlocked"

        # Operational EIO propagates directly (XF-INS-04 read-only)
        with monkeypatch.context() as m:

            def boom_listdir(_p: Any) -> list[str]:
                raise OSError(errno.EIO, "io failure")

            m.setattr(os, "listdir", boom_listdir)
            with pytest.raises(OSError) as io_err:
                xflock.inspect_xflock(p_smb)
            assert io_err.value.errno == errno.EIO

    assert writes == []
    assert stat.S_ISDIR(os.lstat(p_churn).st_mode)
