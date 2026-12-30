"""Unit tests for fault, platform, and precedence branches of `xflock._cli`."""

from __future__ import annotations

import errno
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import xflock
import xflock._cli as cli
import xflock._fs as _fs
import xflock._protocol as _protocol
import xflock.locking as _locking


class _FailingFlushStream(io.StringIO):
    def flush(self) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")


def test_cli_inspect_linux_smb_unlisted_text_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lock_path = tmp_path / "smb.lock"
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    try:

        def _deny_look_into(_path: Path) -> bool:
            return False

        monkeypatch.setattr(_fs, "_may_look_into", _deny_look_into)

        rc_text = cli.main(["inspect", str(lock_path)])
        out_text = capsys.readouterr()
        assert rc_text == cli.EXIT_OK
        assert out_text.err == ""
        assert "status: unlisted" in out_text.out
        assert "XF-INS-05" in out_text.out

        rc_json = cli.main(["inspect", "--json", str(lock_path)])
        out_json = capsys.readouterr()
        assert rc_json == cli.EXIT_OK
        assert out_json.err == ""
        data = json.loads(out_json.out)
        assert data["schema"] == cli.SCHEMA_VERSION
        assert data["command"] == "inspect"
        assert data["status"] == "unlisted"
        assert data["holder_state"] is None
        assert data["invalid_reason"] is None
        assert data["owner"] is None
        assert data["token"] is None
        assert data["error"] is None
    finally:
        monkeypatch.undo()
        lease.release()


def test_cli_linux_fuse_enotsup_on_run_and_skipped_on_inspect_and_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lock_path = tmp_path / "fuse.lock"

    def _is_fuse(_path: Path) -> bool:
        return True

    # 1. `run` hits XF-NAM-05 and exits 74 with an xflock: diagnostic.
    monkeypatch.setattr(_fs, "_is_linux_fuse_mount", _is_fuse)
    rc_run = cli.main(["run", str(lock_path), "--", sys.executable, "-c", "pass"])
    out_run = capsys.readouterr()
    assert rc_run == cli.EXIT_IO
    assert out_run.out == ""
    assert out_run.err.startswith("xflock:")
    assert not lock_path.exists()

    # 2. `inspect` and `release` skip XF-NAM-05 so operators can always recover.
    monkeypatch.undo()
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    token = lease.token
    monkeypatch.setattr(_fs, "_is_linux_fuse_mount", _is_fuse)
    try:
        rc_insp = cli.main(["inspect", "--json", str(lock_path)])
        out_insp = capsys.readouterr()
        assert rc_insp == cli.EXIT_OK
        assert json.loads(out_insp.out)["status"] == "locked"

        rc_rel = cli.main(["release", "--json", "--token", token, str(lock_path)])
        out_rel = capsys.readouterr()
        assert rc_rel == cli.EXIT_OK
        assert json.loads(out_rel.out)["released"] is True
        assert not (lock_path / "held").exists()
        assert (lock_path / ".xflock-f02").is_file()
    finally:
        monkeypatch.undo()


def test_cli_windows_spawn_error_classification_and_exit_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _win_oserror(winerror: int, msg: str = "win failure") -> OSError:
        err = OSError(msg)
        err.winerror = winerror  # type: ignore[attr-defined]
        return err

    monkeypatch.setattr(os, "name", "nt")

    code, msg = cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
        ["deploy.cmd"], "state/app.lock", _win_oserror(193)
    )
    assert code == cli.EXIT_NOT_EXECUTABLE
    assert "cmd /c" in msg

    code, msg = cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
        ["DEPLOY.BAT"], "state/app.lock", _win_oserror(2)
    )
    assert code == cli.EXIT_NOT_FOUND
    assert "cmd /c" in msg

    code, msg = cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
        ["bad.exe"], "state/app.lock", _win_oserror(193)
    )
    assert code == cli.EXIT_NOT_EXECUTABLE
    assert "cmd /c" not in msg

    code, _ = cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
        ["missing.exe"], "state/app.lock", _win_oserror(3)
    )
    assert code == cli.EXIT_NOT_FOUND

    code, _ = cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
        ["denied.exe"], "state/app.lock", _win_oserror(5)
    )
    assert code == cli.EXIT_NOT_EXECUTABLE

    assert (
        cli._normalize_child_exit_code(0xC0000005)  # pyright: ignore[reportPrivateUsage]
        == -1073741819
    )
    assert (
        cli._normalize_child_exit_code(0x80000000)  # pyright: ignore[reportPrivateUsage]
        == -2147483648
    )
    assert (
        cli._normalize_child_exit_code(0x7FFFFFFF)  # pyright: ignore[reportPrivateUsage]
        == 0x7FFFFFFF
    )
    assert cli._normalize_child_exit_code(0) == 0  # pyright: ignore[reportPrivateUsage]

    # POSIX branch.
    monkeypatch.setattr(os, "name", "posix")
    assert (
        cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
            ["nope"], "a.lock", FileNotFoundError(errno.ENOENT, "missing")
        )[0]
        == cli.EXIT_NOT_FOUND
    )
    assert (
        cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
            ["dir"], "a.lock", IsADirectoryError(errno.EISDIR, "is dir")
        )[0]
        == cli.EXIT_NOT_EXECUTABLE
    )
    assert (
        cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
            ["bad"], "a.lock", OSError(errno.ENOEXEC, "exec format error")
        )[0]
        == cli.EXIT_NOT_EXECUTABLE
    )
    assert (
        cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
            ["io"], "a.lock", OSError(errno.EIO, "i/o error")
        )[0]
        == cli.EXIT_IO
    )


def test_cli_stdout_flush_failure_exits_74(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lock_path = tmp_path / "flush.lock"
    tok = _protocol._new_lock_token()

    monkeypatch.setattr(sys, "stdout", _FailingFlushStream())
    for argv in (
        ["--version"],
        ["--help"],
        ["inspect", str(lock_path)],
        ["inspect", "--json", str(lock_path)],
        ["release", "--json", "--token", tok, str(lock_path)],
    ):
        rc = cli.main(argv)
        captured = capsys.readouterr()
        assert rc == cli.EXIT_IO, f"argv={argv} rc={rc}"
        assert "failed writing stdout" in captured.err


def test_cli_escape_text_and_lock_age_formatting() -> None:
    escaped = cli._escape_text("a\x1b[31m\r\n\x7f\u202e\ud800b")  # pyright: ignore[reportPrivateUsage]
    assert "\x1b" not in escaped
    assert "\r" not in escaped
    assert "\n" not in escaped
    assert "\x7f" not in escaped
    assert "\u202e" not in escaped
    assert "\\x1b" in escaped
    assert "\\x0d" in escaped
    assert "\\x0a" in escaped
    assert "\\x7f" in escaped
    assert "\\u202e" in escaped
    assert "\ufffd" in escaped

    tok = "20261219T143012Z-000000-k8f2x9q1m0v7c3b5p4n"
    base = _protocol._parse_token_timestamp_utc(tok)
    assert base is not None
    fmt = cli._format_lock_age  # pyright: ignore[reportPrivateUsage]
    assert fmt(tok, now_utc=base + 12.3) == "12.3s"
    assert fmt(tok, now_utc=base + 185.0) == "3m 5s"
    assert fmt(tok, now_utc=base + 2 * 3600 + 15 * 60) == "2h 15m"
    assert fmt(tok, now_utc=base + 4 * 86400 + 3 * 3600) == "4d 3h"
    assert fmt(tok, now_utc=base - 5.0) == "(clock ahead by 5.0s)"
    assert fmt("not-a-token", now_utc=base) == "(unknown)"


@pytest.mark.parametrize(
    ("release_outcome", "expected_zero_rc", "stderr_needle"),
    [
        ("foreign", cli.EXIT_FOREIGN_ENTRIES, "foreign entries remain"),
        ("lost", cli.EXIT_LOCK_LOST, "lock was lost before release"),
        ("io", cli.EXIT_IO, "xflock release "),
    ],
)
@pytest.mark.parametrize("child_rc", [0, 7])
@pytest.mark.parametrize("quiet", [False, True])
def test_cli_run_release_failure_precedence_and_quiet(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    release_outcome: str,
    expected_zero_rc: int,
    stderr_needle: str,
    child_rc: int,
    quiet: bool,
) -> None:
    lock_path = tmp_path / f"prec-{release_outcome}-{child_rc}-{quiet}.lock"
    tok = _protocol._new_lock_token()

    class _FakeLease:
        lock_path: Path
        token: str

        def __init__(self) -> None:
            self.lock_path = lock_path
            self.token = tok

        def release(self) -> bool:
            if release_outcome == "foreign":
                raise xflock.ForeignEntriesLeftoverError(
                    "leftover", lock_path=lock_path, token=tok, entries=("junk.txt",)
                )
            if release_outcome == "lost":
                return False
            raise OSError(errno.EIO, "disk failure")

    class _FakeProc:
        def wait(self) -> int:
            return child_rc

    def _fake_acquire(*_a: Any, **_kw: Any) -> _FakeLease:
        return _FakeLease()

    def _fake_popen(*_a: Any, **_kw: Any) -> _FakeProc:
        return _FakeProc()

    monkeypatch.setattr(_locking, "acquire_xflock", _fake_acquire)
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    argv: list[str] = ["run"]
    if quiet:
        argv.append("-q")
    argv.extend([str(lock_path), "--", "dummy-cmd"])

    rc = cli.main(argv)
    captured = capsys.readouterr()
    assert rc == (expected_zero_rc if child_rc == 0 else child_rc)
    if quiet:
        assert captured.err == ""
    else:
        assert captured.err.startswith("xflock:")
        assert stderr_needle in captured.err


def test_cli_inspect_and_release_io_error_json_envelopes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tok = _protocol._new_lock_token()

    # Real regular file at lock_path -> not_a_directory at exit 74.
    reg_file = tmp_path / "regular.lock"
    reg_file.write_text("not a dir", encoding="utf-8")

    rc = cli.main(["inspect", "--json", str(reg_file)])
    data = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_IO
    assert data["status"] is None
    assert data["error"]["kind"] == "not_a_directory"

    rc = cli.main(["release", "--json", "--token", tok, str(reg_file)])
    data = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_IO
    assert data["released"] is None
    assert data["error"]["kind"] == "not_a_directory"

    # Simulated EACCES -> io_error at exit 74.
    def _deny(*_a: Any, **_kw: Any) -> Any:
        raise PermissionError(errno.EACCES, "permission denied")

    monkeypatch.setattr(_locking, "inspect_xflock", _deny)
    monkeypatch.setattr(_locking, "release_xflock", _deny)

    rc = cli.main(["inspect", "--json", str(tmp_path / "x.lock")])
    data = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_IO
    assert data["status"] is None
    assert data["error"]["kind"] == "io_error"

    rc = cli.main(["release", "--json", "--token", tok, str(tmp_path / "x.lock")])
    data = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_IO
    assert data["released"] is None
    assert data["error"]["kind"] == "io_error"


def test_cli_cp1252_stream_handles_unicode_and_replacement_chars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows redirected cp1252 pipes must never crash with UnicodeEncodeError."""
    raw_out = io.BytesIO()
    raw_err = io.BytesIO()
    cp_out = io.TextIOWrapper(raw_out, encoding="cp1252", errors="strict")
    cp_err = io.TextIOWrapper(raw_err, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", cp_out)
    monkeypatch.setattr(sys, "stderr", cp_err)

    lock_path = tmp_path / "cp1252.lock"
    info = xflock.LockInfo(
        lock_path=lock_path,
        status="invalid",
        holder_state=None,
        invalid_reason="not_a_lock",
        owner=None,
        record_token=None,
        foreign_entries=("snowman-\u2603-\ufffd.txt",),
        detail="contains \u2603 and \ufffd",
    )

    def _fake_inspect(_path: Any) -> xflock.LockInfo:
        return info

    monkeypatch.setattr(_locking, "inspect_xflock", _fake_inspect)

    # JSON mode emits RFC 8259 ASCII escapes (`\u2603`, `\ufffd`).
    rc_json = cli.main(["inspect", "--json", str(lock_path)])
    assert rc_json == cli.EXIT_OK
    decoded_json = json.loads(raw_out.getvalue().decode("cp1252"))
    assert decoded_json["foreign_entries"] == ["snowman-\u2603-\ufffd.txt"]

    # Text mode uses backslashreplace fallback without raising UnicodeEncodeError.
    raw_out.seek(0)
    raw_out.truncate(0)
    rc_text = cli.main(["inspect", str(lock_path)])
    assert rc_text == cli.EXIT_OK
    text_out = raw_out.getvalue().decode("cp1252")
    assert "\\u2603" in text_out
    assert "\\ufffd" in text_out


def test_cli_windows_pathext_batch_hint_and_strict_parser_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def _win_not_found() -> OSError:
        err = FileNotFoundError(errno.ENOENT, "missing")
        err.winerror = 2  # type: ignore[attr-defined]
        return err

    def _which_cmd(_name: str) -> str:
        return "C:\\tools\\deploy.CMD"

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(shutil, "which", _which_cmd)
    code, msg = cli._classify_spawn_error(  # pyright: ignore[reportPrivateUsage]
        ["deploy"], "state/app.lock", _win_not_found()
    )
    assert code == cli.EXIT_NOT_FOUND
    assert "cmd /c" in msg
    monkeypatch.undo()

    # Huge -E integer (exceeding Python int_max_str_digits) and repeated invalid -w -> exit 64.
    lock_path = tmp_path / "edge.lock"
    for bad_argv in (
        ["run", "-E", "9" * 5000, str(lock_path), "--", sys.executable, "-c", "pass"],
        ["run", "-w", "bad", "-w", "1", str(lock_path), "--", sys.executable, "-c", "pass"],
        ["release", "--token", "bad", "--token", _protocol._new_lock_token(), str(lock_path)],
    ):
        rc = cli.main(bad_argv)
        captured = capsys.readouterr()
        assert rc == cli.EXIT_USAGE, (bad_argv, rc, captured)
        assert captured.out == ""
        assert captured.err.startswith("xflock:")

    # Subcommand --help stdout flush failure maps cleanly to exit 74.
    monkeypatch.setattr(sys, "stdout", _FailingFlushStream())
    rc_help = cli.main(["inspect", "--help"])
    assert rc_help == cli.EXIT_IO


def test_cli_pre_spawn_cancel_queued_spawning_forward_and_tty_suppression(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import signal as _signal

    if os.name != "posix":
        pytest.skip("POSIX signal handlers")

    lock_path = tmp_path / "sig.lock"
    tok = _protocol._new_lock_token()

    # 1. Signal arriving during `pre_spawn` (e.g. during SIGCHLD reset) releases lock and never spawns.
    released_calls: list[str] = []
    spawned: list[bool] = []
    exited_sigs: list[int] = []
    captured_handlers: dict[int, Any] = {}

    class _MockLease:
        lock_path: Path
        token: str

        def __init__(self) -> None:
            self.lock_path = lock_path
            self.token = tok

        def release(self) -> bool:
            released_calls.append(self.token)
            return True

    def _fake_acquire(*_a: Any, **_kw: Any) -> _MockLease:
        return _MockLease()

    def _fake_signal(sig: int, handler: Any) -> Any:
        prev = captured_handlers.get(sig, _signal.SIG_DFL)
        if sig == _signal.SIGCHLD and handler == _signal.SIG_DFL:
            # Fire SIGTERM during pre_spawn SIGCHLD reset.
            term_h = captured_handlers.get(_signal.SIGTERM)
            if callable(term_h):
                term_h(_signal.SIGTERM, None)
        captured_handlers[sig] = handler
        return prev

    def _fake_getsignal(sig: int) -> Any:
        return captured_handlers.get(sig, _signal.SIG_DFL)

    def _fake_popen(*_a: Any, **_kw: Any) -> Any:
        spawned.append(True)
        raise AssertionError("Popen must not be called after pre_spawn cancellation")

    def _fake_exit_by_signal(signum: int) -> int:
        exited_sigs.append(signum)
        return 128 + signum

    monkeypatch.setattr(_locking, "acquire_xflock", _fake_acquire)
    monkeypatch.setattr(_signal, "signal", _fake_signal)
    monkeypatch.setattr(_signal, "getsignal", _fake_getsignal)
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(cli, "_exit_by_signal", _fake_exit_by_signal)

    rc = cli.main(["run", str(lock_path), "--", "never-spawned"])
    assert rc == 128 + _signal.SIGTERM
    assert exited_sigs == [_signal.SIGTERM]
    assert released_calls == [tok]
    assert spawned == []

    # 2. Signal arriving during `spawning` is queued and forwarded once Popen returns,
    #    while TTY SIGINT is suppressed (terminal driver already signaled foreground group).
    monkeypatch.undo()
    forwarded: list[int] = []
    handlers2: dict[int, Any] = {}

    class _MockProc:
        def send_signal(self, signum: int) -> None:
            forwarded.append(signum)

        def wait(self) -> int:
            # Also deliver TTY SIGINT while running; must NOT be forwarded when _has_tty() is True.
            int_h = handlers2.get(_signal.SIGINT)
            if callable(int_h):
                int_h(_signal.SIGINT, None)
            return 0

    def _fake_signal2(sig: int, handler: Any) -> Any:
        prev = handlers2.get(sig, _signal.SIG_DFL)
        handlers2[sig] = handler
        return prev

    def _fake_getsignal2(sig: int) -> Any:
        return handlers2.get(sig, _signal.SIG_DFL)

    def _fake_popen2(*_a: Any, **_kw: Any) -> _MockProc:
        # Simulate SIGUSR1 arriving mid-spawn before Popen returns.
        usr1_h = handlers2.get(_signal.SIGUSR1)
        if callable(usr1_h):
            usr1_h(_signal.SIGUSR1, None)
        return _MockProc()

    def _always_tty() -> bool:
        return True

    monkeypatch.setattr(_locking, "acquire_xflock", _fake_acquire)
    monkeypatch.setattr(_signal, "signal", _fake_signal2)
    monkeypatch.setattr(_signal, "getsignal", _fake_getsignal2)
    monkeypatch.setattr(subprocess, "Popen", _fake_popen2)
    monkeypatch.setattr(cli, "_has_tty", _always_tty)

    rc2 = cli.main(["run", str(lock_path), "--", "cmd"])
    assert rc2 == 0
    assert forwarded == [_signal.SIGUSR1]


def test_cli_inspect_dead_and_contended_text_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lock_path = tmp_path / "dead.lock"
    tok = _protocol._new_lock_token()

    dead_info = xflock.LockInfo(
        lock_path=lock_path,
        status="locked",
        holder_state="dead",
        invalid_reason=None,
        owner=xflock.LockOwner(
            format="f02",
            token=tok,
            host="box",
            pid=99999,
            machine_id=None,
            boot_id=None,
            pidns=None,
            timens=None,
            start=None,
        ),
        record_token=tok,
        foreign_entries=(),
        detail=None,
    )

    def _return_dead(_p: Any) -> xflock.LockInfo:
        return dead_info

    monkeypatch.setattr(_locking, "inspect_xflock", _return_dead)
    rc_d = cli.main(["inspect", str(lock_path)])
    out_d = capsys.readouterr().out
    assert rc_d == cli.EXIT_OK
    assert "holder_state: dead" in out_d
    assert "xflock release " in out_d
    assert f"--token {tok}" in out_d

    contended_info = xflock.LockInfo(
        lock_path=lock_path,
        status="contended",
        holder_state=None,
        invalid_reason=None,
        owner=None,
        record_token=None,
        foreign_entries=(),
        detail="lock changed concurrently during inspection",
    )

    def _return_contended(_p: Any) -> xflock.LockInfo:
        return contended_info

    monkeypatch.setattr(_locking, "inspect_xflock", _return_contended)
    rc_c = cli.main(["inspect", "--json", str(lock_path)])
    data_c = json.loads(capsys.readouterr().out)
    assert rc_c == cli.EXIT_OK
    assert data_c["status"] == "contended"


def test_cli_clean_subcommand_and_invalid_container_envelopes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lock_path = tmp_path / "cleanable.lock"

    # Absent container -> exit 1 (EXIT_NOT_HELD), cleaned=False.
    rc = cli.main(["clean", "--json", str(lock_path)])
    data = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_NOT_HELD
    assert data["command"] == "clean"
    assert data["cleaned"] is False
    assert data["error"] is None

    # Held container -> exit 74, invalid_container (reason=not_empty), container stays intact.
    lease = xflock.acquire_xflock(lock_path, fsync=False)
    try:
        rc = cli.main(["clean", "--json", str(lock_path)])
        data = json.loads(capsys.readouterr().out)
        assert rc == cli.EXIT_IO
        assert data["cleaned"] is None
        assert data["invalid_reason"] == "not_empty"
        assert data["entries"] == ["held"]
        assert data["error"]["kind"] == "invalid_container"
        assert (lock_path / ".xflock-f02").is_file()
    finally:
        lease.release()

    # Idle container -> exit 0, cleaned=True, container removed.
    rc = cli.main(["clean", "--json", str(lock_path)])
    data = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_OK
    assert data["cleaned"] is True
    assert not lock_path.exists()

    # Legacy f01 lock directory -> invalid_container on clean and run, legacy_f01_lock on inspect.
    f01_lock = tmp_path / "legacy.lock"
    f01_lock.mkdir()
    tok = _protocol._new_lock_token()
    (f01_lock / f"owner-{tok}.json").write_text('{"xflock":"f01"}\n', encoding="utf-8")

    rc_i = cli.main(["inspect", "--json", str(f01_lock)])
    data_i = json.loads(capsys.readouterr().out)
    assert rc_i == cli.EXIT_OK
    assert data_i["status"] == "invalid"
    assert data_i["invalid_reason"] == "legacy_f01_lock"
    assert data_i["record_token"] == tok

    rc_cl = cli.main(["clean", "--json", str(f01_lock)])
    data_cl = json.loads(capsys.readouterr().out)
    assert rc_cl == cli.EXIT_IO
    assert data_cl["error"]["kind"] == "invalid_container"
    assert (f01_lock / f"owner-{tok}.json").is_file()

    rc_run = cli.main(["run", str(f01_lock), "--", sys.executable, "-c", "pass"])
    out_run = capsys.readouterr()
    assert rc_run == cli.EXIT_IO
    assert "f01" in out_run.err
    assert not (f01_lock / ".xflock-f02").exists()
