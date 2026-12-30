"""Tests for zero-dependency `xflock` directory mutex and stdlib liveness."""

from __future__ import annotations

import ast
import contextlib
import ctypes
import dataclasses
import errno
import importlib
import inspect
import io
import itertools
import json
import logging
import os
import pickle
import platform
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import FrameType, SimpleNamespace
from typing import Any, Literal, NoReturn, cast, final

import pytest

import xflock as xflock_pkg
from xflock import (
    ForeignEntriesLeftoverError,
    InvalidLockContainerError,
    LockHolderState,
    LockLostError,
    LockTimeoutError,
    XfLock,
    acquire_xflock,
    clean_xflock,
    release_xflock,
    xflock,
)
from xflock._protocol import _LockInspection
from xflock.locking import (
    DEFAULT_LOCK_POLL_INTERVAL_S,
    DEFAULT_LOCK_TIMEOUT_S,
    LOCK_OWNER_FILE_PREFIX,
)

_protocol: Any = importlib.import_module("xflock._protocol")
_fs: Any = importlib.import_module("xflock._fs")
_liveness: Any = importlib.import_module("xflock._liveness")
ml: Any = importlib.import_module("xflock.locking")


def _locktmp(lock_path: Path) -> Path:
    return lock_path


def _held(lock_path: Path) -> Path:
    return lock_path / "held"


def _in_sidecar(lock_path: Path) -> list[str]:
    """Protocol/transient entries left in `<lock>/` (excluding `.xflock-f02` and `held`)."""
    if lock_path.is_symlink() or not lock_path.is_dir():
        return []
    return sorted(p.name for p in lock_path.iterdir() if p.name not in {".xflock-f02", "held"})


def _entries(parent: Path) -> list[Path]:
    """The entries of `parent`, excluding idle `f02` containers (sole entry `.xflock-f02`)."""
    out: list[Path] = []
    for p in parent.iterdir():
        if p.is_dir() and not p.is_symlink():
            names = [c.name for c in p.iterdir()]
            if names == [".xflock-f02"]:
                continue
        out.append(p)
    return sorted(out)


def _owner_file(lock_path: Path, token: str) -> Path:
    return lock_path / "held" / f"{LOCK_OWNER_FILE_PREFIX}{token}.json"


def _only_owner_file(lock_path: Path) -> Path:
    files = list((lock_path / "held").glob(f"{LOCK_OWNER_FILE_PREFIX}*.json"))
    assert len(files) == 1, f"expected 1 owner file in {lock_path / 'held'}, got {files}"
    return files[0]


_LABELED_TOKENS: dict[str, str] = {}


def _tok(label: str) -> str:
    """A generated-grammar lock token, stable per label within a test session."""
    return _LABELED_TOKENS.setdefault(label, _protocol._new_lock_token())


def _operator_release(lock_path: Path) -> bool:
    """The documented operator procedure: read the holder's token, then release exactly it."""
    token = _tok("operator-unreadable")
    try:
        entries = list((lock_path / "held").glob(f"{LOCK_OWNER_FILE_PREFIX}*.json"))
        if len(entries) == 1:
            rec_obj: object = json.loads(entries[0].read_text(encoding="utf-8"))
            if isinstance(rec_obj, dict):
                raw_token = cast("dict[str, object]", rec_obj).get("token")
                if isinstance(raw_token, str):
                    token = raw_token
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return release_xflock(lock_path, token=token)


def _dead_owner_record(token: str | None = None, **overrides: object) -> dict[str, object]:
    """A valid owner record of a process that does not exist on this host."""
    return {
        "xflock": "f02",
        "token": token if token is not None else _protocol._new_lock_token(),
        "host": platform.node(),
        "pid": 2147483647,
        "machine_id": _liveness._local_machine_id(),
        "boot_id": _liveness._local_boot_id(),
        "pidns": _liveness._local_pidns(),
        "timens": _liveness._local_timens() or None,
        "start": 1,
    } | overrides


def _write_flat_record(
    dir_path: Path, payload: dict[str, object], *, filename: str | None = None
) -> Path:
    """Write `owner-<tok>.json` directly inside `dir_path` (for `stage-*` / `clean-*` dirs)."""
    dir_path.mkdir(parents=True, exist_ok=True)
    if filename is None:
        raw_tok = payload.get("token")
        tok = (
            raw_tok
            if isinstance(raw_tok, str) and _protocol._is_valid_token(raw_tok)
            else _protocol._new_lock_token()
        )
        filename = f"{LOCK_OWNER_FILE_PREFIX}{tok}.json"
    rec_path = dir_path / filename
    rec_path.write_text(json.dumps(payload), encoding="utf-8")
    return rec_path


def _write_owner_record(
    lock_path: Path, payload: dict[str, object], *, filename: str | None = None
) -> Path:
    lock_path.mkdir(parents=True, exist_ok=True)
    (lock_path / ".xflock-f02").write_bytes(b"")
    return _write_flat_record(lock_path / "held", payload, filename=filename)


def _start_of(pid: int) -> int:
    """The start time of a live process, as its record has it."""
    info = _liveness._platform_pid_info(pid)
    assert info is not None and info[1] is not None
    return info[1]


def _subproc_env() -> dict[str, str]:
    env = os.environ.copy()
    assert xflock_pkg.__file__ is not None
    src_dir = str(Path(xflock_pkg.__file__).resolve().parent.parent)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
    return env


@pytest.fixture(autouse=True)
def fresh_platform_caches() -> Iterator[None]:
    """
    Recompute the cached platform reads after each test. A test that impersonates another
    platform (`sys.platform = "win32"`) would otherwise leave the value it read cached for
    every later test, so a test's outcome could depend on which tests ran before it.
    """
    yield
    for mod, name in (
        (_liveness, "_local_boot_id"),
        (_fs, "_win_kernel32"),
        (_fs, "_macos_libc"),
        (_fs, "_warn_retire_rename_not_exclusive"),
    ):
        clear = getattr(getattr(mod, name), "cache_clear", None)
        if clear is not None:
            clear()
    _liveness._clear_identity_cache()
    _fs._linux_statfs_cache = None
    ml._LAST_PRUNE_MONO.clear()


_REAL_OS_RENAME = os.rename
_REAL_RETIRE_RENAME = _fs._rename_file_exclusive_on_win32


@pytest.fixture(autouse=True)
def faults_on_os_rename_reach_the_retire_rename() -> Iterator[None]:
    """
    A test that replaces `os.rename` means every protocol rename. On Windows the retire
    rename does not call `os.rename`, so send it to the replacement there. Elsewhere the
    production function already calls it. This has its own `MonkeyPatch`, so it also survives
    a `monkeypatch.undo()` inside a test.
    """

    def retire_rename(src: Path, dst: Path) -> None:
        if os.rename is _REAL_OS_RENAME:
            _REAL_RETIRE_RENAME(src, dst)
        else:
            _fs._retry_eintr(os.rename, src, dst)

    with pytest.MonkeyPatch.context() as patch:
        if sys.platform == "win32":
            patch.setattr(_fs, "_rename_file_exclusive_on_win32", retire_rename)
        yield


def _xflock_package_sources() -> dict[str, Path]:
    """Return `{filename: path}` for every `.py` module in the `xflock` package."""
    assert xflock_pkg.__file__ is not None
    pkg_dir = Path(xflock_pkg.__file__).resolve().parent
    return {p.name: p for p in sorted(pkg_dir.glob("*.py"))}


def _extract_module_imports(source_path: Path) -> tuple[set[str], set[str]]:
    """Return `(imported_roots, imported_xflock_modules)` from AST-parsing `source_path`."""
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    imported_roots: set[str] = set()
    xflock_imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                imported_roots.add(root)
                if root == "xflock":
                    xflock_imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, (
                f"unexpected relative import in {source_path.name}: {node.module}"
            )
            assert node.module is not None
            root = node.module.split(".", 1)[0]
            imported_roots.add(root)
            if root == "xflock":
                if node.module == "xflock":
                    for alias in node.names:
                        xflock_imports.add(f"xflock.{alias.name}")
                else:
                    xflock_imports.add(node.module)
    return imported_roots, xflock_imports


def test_locking_is_zero_dependency_stdlib_only() -> None:
    """Every `xflock` module imports only Python stdlib + lower-layer `xflock.*` modules."""
    sources = _xflock_package_sources()
    allowed_xflock_imports: dict[str, set[str]] = {
        "_protocol.py": set(),
        "_fs.py": {"xflock._protocol"},
        "_liveness.py": {"xflock._protocol", "xflock._fs"},
        "locking.py": {"xflock._protocol", "xflock._fs", "xflock._liveness"},
        "__init__.py": {"xflock.locking"},
        "_cli.py": {"xflock._protocol", "xflock.locking"},
        "__main__.py": {"xflock._cli"},
    }
    assert set(sources) == set(allowed_xflock_imports), (
        f"unexpected xflock package layout: {sorted(sources)}"
    )

    for filename, source_path in sources.items():
        imported_roots, xflock_imports = _extract_module_imports(source_path)
        non_stdlib = imported_roots - sys.stdlib_module_names - {"xflock"}
        assert not non_stdlib, f"non-stdlib imports found in {filename}: {sorted(non_stdlib)}"
        disallowed = xflock_imports - allowed_xflock_imports[filename]
        assert not disallowed, (
            f"layer-boundary violation in {filename}: disallowed {sorted(disallowed)}, "
            f"allowed {sorted(allowed_xflock_imports[filename])}"
        )

    top_level_locking_exports = (
        "ForeignEntriesLeftoverError",
        "ForeignEntriesPolicy",
        "InvalidLockContainerError",
        "LockCancelledError",
        "LockContainerInvalidReason",
        "LockHolderState",
        "LockInfo",
        "LockInvalidReason",
        "LockLostError",
        "LockNameError",
        "LockOwner",
        "LockOwnerLiveness",
        "LockStatus",
        "LockTimeoutError",
        "LockWrongProcessError",
        "XfLock",
        "XfLockError",
        "acquire_xflock",
        "clean_xflock",
        "format_release_command",
        "inspect_xflock",
        "is_valid_lock_name",
        "release_xflock",
        "xflock",
    )
    submodule_constants = (
        "DEFAULT_LOCK_TIMEOUT_S",
        "DEFAULT_LOCK_POLL_INTERVAL_S",
        "LOCK_OWNER_FILE_PREFIX",
    )
    assert set(ml.__all__) == set(top_level_locking_exports) | set(submodule_constants)
    for name in top_level_locking_exports:
        assert name in xflock_pkg.__all__
        assert hasattr(xflock_pkg, name)
        assert getattr(xflock_pkg, name) is getattr(ml, name)
    for const_name in submodule_constants:
        assert const_name not in xflock_pkg.__all__
        assert not hasattr(xflock_pkg, const_name)
        assert hasattr(ml, const_name)

    # Obsolete v0 / pre-refactor symbols must be absent.
    for removed in ("LOCK_INFO_FILE_NAME", "LOCK_INSTANCE_ID_ENV"):
        assert not hasattr(ml, removed)
        assert not hasattr(xflock_pkg, removed)

    # The submodule name differs from every export, so `import xflock.locking` binds the
    # module and `xflock.xflock` is unambiguously the context manager function.
    import xflock.locking as locking_module

    assert locking_module is ml
    assert callable(xflock_pkg.xflock)
    assert xflock_pkg.xflock is ml.xflock
    assert LOCK_OWNER_FILE_PREFIX == "owner-"
    assert LockHolderState is ml.LockHolderState

    assert DEFAULT_LOCK_TIMEOUT_S > 0
    assert DEFAULT_LOCK_POLL_INTERVAL_S > 0
    assert _protocol._SIDECAR_RETENTION_S > 0
    assert issubclass(LockTimeoutError, ml.XfLockError)
    assert issubclass(LockLostError, ml.XfLockError)
    assert issubclass(ForeignEntriesLeftoverError, ml.XfLockError)
    assert issubclass(ml.LockWrongProcessError, ml.XfLockError)
    assert not issubclass(LockTimeoutError, OSError)
    assert not issubclass(ForeignEntriesLeftoverError, OSError)


def test_module_layer_dag_boundaries() -> None:
    """Internal `xflock` modules form a strict acyclic DAG with no upward edges."""
    sources = _xflock_package_sources()
    layer_rank = {
        "_protocol.py": 0,
        "_fs.py": 1,
        "_liveness.py": 2,
        "locking.py": 3,
        "__init__.py": 4,
        "_cli.py": 4,
        "__main__.py": 5,
    }
    expected_allowed: dict[str, set[str]] = {
        "_protocol.py": set(),
        "_fs.py": {"xflock._protocol"},
        "_liveness.py": {"xflock._protocol", "xflock._fs"},
        "locking.py": {"xflock._protocol", "xflock._fs", "xflock._liveness"},
        "__init__.py": {"xflock.locking"},
        "_cli.py": {"xflock._protocol", "xflock.locking"},
        "__main__.py": {"xflock._cli"},
    }
    assert set(sources) == set(layer_rank)
    for filename, source_path in sources.items():
        _, xflock_imports = _extract_module_imports(source_path)
        assert xflock_imports <= expected_allowed[filename], (
            f"{filename} imported {sorted(xflock_imports - expected_allowed[filename])}"
        )
        for dep in xflock_imports:
            dep_file = f"{dep.removeprefix('xflock.')}.py"
            assert layer_rank[dep_file] < layer_rank[filename], (
                f"non-acyclic import: {filename} (layer {layer_rank[filename]}) -> "
                f"{dep_file} (layer {layer_rank[dep_file]})"
            )


def test_context_manager_releases_lock_and_leaves_parent_clean(tmp_path: Path) -> None:
    lock_path = tmp_path / "nested" / "resource.lock"

    # Supports str, Path, and custom os.PathLike[str]. Missing parents are an error unless
    # make_parents=True, like the other strif file APIs.
    @final
    class _PathWrapper:
        def __init__(self, inner: Path) -> None:
            self._inner = inner

        def __fspath__(self) -> str:
            return str(self._inner)

    with pytest.raises(FileNotFoundError, match="make_parents=True"):
        with xflock(str(lock_path)):
            pytest.fail("acquired a lock under a missing parent directory")
    assert not lock_path.parent.exists()

    with xflock(str(lock_path), make_parents=True) as lease:
        assert isinstance(lease, XfLock)
        assert lease.lock_path == lock_path
        assert not hasattr(lease, "dev") and not hasattr(lease, "ino") and not hasattr(lease, "pid")
        assert lock_path.is_dir()
        owner_file = _owner_file(lock_path, lease.token)
        assert owner_file.is_file()
        assert _entries(lock_path.parent) == [lock_path]
        rec = json.loads(owner_file.read_text(encoding="utf-8"))
        assert rec["xflock"] == "f02"
        assert rec["pid"] == os.getpid()
        assert rec["boot_id"] == _liveness._local_boot_id()
        assert isinstance(rec["start"], int)

    assert not _held(lock_path).exists()
    assert [p.name for p in lock_path.iterdir()] == [".xflock-f02"]
    assert _entries(lock_path.parent) == []

    with xflock(_PathWrapper(lock_path)):
        assert _held(lock_path).is_dir()
    assert not _held(lock_path).exists()
    assert clean_xflock(lock_path) is True
    assert not lock_path.exists()


def test_split_lease_release_unlocks_path(tmp_path: Path) -> None:
    lock_path = tmp_path / "resource.lock"

    lease = acquire_xflock(lock_path)
    assert isinstance(lease, XfLock)
    assert _held(lock_path).is_dir()
    assert lease.token is not None
    assert lease.release() is True
    assert lease.release() is False
    assert not _held(lock_path).exists()
    assert _entries(tmp_path) == []


def test_split_lease_times_out_with_rich_holder_diagnostics(tmp_path: Path) -> None:
    lock_path = tmp_path / "resource.lock"

    with xflock(lock_path) as held, pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.05, poll_interval=0.01)

    msg = str(exc_info.value)
    assert "0.05s" in msg
    assert f"pid={os.getpid()}" in msg
    assert f"host={platform.node()!r}" in msg
    assert f"token={held.token}" in msg
    assert "age=" in msg
    # The holder is this process (a nested acquire): the message says that the lock is not
    # reentrant, not "wait for it", and offers no release of a lock in use.
    assert "this process holds the lock, and the lock is not reentrant" in msg
    assert "wait for it" not in msg
    assert "release_xflock" not in msg
    assert "removing it" not in msg
    assert exc_info.value.lock_path == lock_path
    assert exc_info.value.holder_token == held.token
    assert exc_info.value.holder_state == "running"

    # A holder that cannot be proven dead (here, on another host) is the operator's case:
    # the message says so and names the token-bound release, never a bare "remove it".
    remote = _tok("diagnostics-remote")
    _write_owner_record(lock_path, _dead_owner_record(remote, host="elsewhere.example"))
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    msg = str(exc_info.value)
    assert "cannot prove that the holder has exited" in msg
    assert f"release_xflock({str(lock_path)!r}, token={remote!r})" in msg
    assert "removing it" not in msg
    assert exc_info.value.holder_state == "unknown"
    assert _operator_release(lock_path) is True

    # A holder proven dead that `reclaim_dead=False` leaves in place is named as such.
    dead = _tok("diagnostics-dead")
    _write_owner_record(lock_path, _dead_owner_record(dead))
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0, reclaim_dead=False)
    msg = str(exc_info.value)
    assert "the holder is not running" in msg
    assert "reclaim_dead=False" in msg
    assert f"release_xflock({str(lock_path)!r}, token={dead!r})" in msg
    assert exc_info.value.holder_state == "dead"
    assert _operator_release(lock_path) is True


def _start_idle_child() -> subprocess.Popen[str]:
    """A live child process that waits until its stdin closes."""
    child = subprocess.Popen(
        [sys.executable, "-c", "import sys; print('ready', flush=True); sys.stdin.read()"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert child.stdout is not None
    assert child.stdout.readline().strip() == "ready"
    return child


def _stop_child(child: subprocess.Popen[str]) -> None:
    assert child.stdin is not None
    child.stdin.close()
    child.wait(timeout=15.0)
    if child.stdout is not None:
        child.stdout.close()


def test_timeout_says_running_only_for_a_verified_holder(tmp_path: Path) -> None:
    """
    "Running" needs a live process with the holder's PID and recorded start time; then no
    release call is offered. A live process with the holder's PID whose start cannot be
    checked (no recorded one, or a process this reader cannot inspect) could not be told
    apart from a reused PID, so the holder could not be proven dead and the release call
    is named.
    """
    lock_path = tmp_path / "verified.lock"
    child = _start_idle_child()
    try:
        token = _tok("verified-running")
        record = _dead_owner_record(token, pid=child.pid, start=_start_of(child.pid))
        _write_owner_record(lock_path, record)
        with pytest.raises(LockTimeoutError) as exc_info:
            acquire_xflock(lock_path, timeout=0.0)
        msg = str(exc_info.value)
        assert "the holder is running on this machine" in msg
        assert "wait for it, or pass a longer timeout" in msg
        assert "release_xflock" not in msg
        assert exc_info.value.holder_state == "running"
        assert _operator_release(lock_path) is True

        # The same live PID without a start time (a writer that could not read it).
        token = _tok("unverified-null-start")
        _write_owner_record(lock_path, _dead_owner_record(token, pid=child.pid, start=None))
        with pytest.raises(LockTimeoutError) as exc_info:
            acquire_xflock(lock_path, timeout=0.0)
        msg = str(exc_info.value)
        assert "a process with the holder's PID exists on this machine" in msg
        assert "cannot prove that the holder has exited" in msg
        assert "the holder is running" not in msg
        assert f"release_xflock({str(lock_path)!r}, token={token!r})" in msg
        assert exc_info.value.holder_state == "unknown"
        assert lock_path.is_dir()
        assert _operator_release(lock_path) is True
    finally:
        _stop_child(child)
    assert _entries(tmp_path) == []


def test_timeout_cannot_prove_dead_a_holder_pid_it_cannot_inspect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A record whose start is earlier than the live process's would prove PID reuse, but a
    reader that cannot inspect the process (`/proc` with `hidepid=2` hides it, and
    `kill(pid, 0)` gives `EPERM`) keeps it alive under rule 6.3. The timeout says that the
    holder could not be proven dead and names the release call, not "wait for it".
    """
    lock_path = tmp_path / "hidden.lock"
    hidden_pid = 2147483646
    real_info, real_kill = _liveness._platform_pid_info, os.kill

    def hidden_info(pid: int) -> object:
        return None if pid == hidden_pid else real_info(pid)

    def eperm_kill(pid: int, sig: int) -> None:
        if pid == hidden_pid:
            raise PermissionError(errno.EPERM, "Operation not permitted")
        real_kill(pid, sig)

    monkeypatch.setattr(_liveness, "_platform_pid_info", hidden_info)
    monkeypatch.setattr(os, "kill", eperm_kill)
    token = _tok("hidden-holder")
    _write_owner_record(lock_path, _dead_owner_record(token, pid=hidden_pid))
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    msg = str(exc_info.value)
    if sys.platform.startswith("linux") or sys.platform == "darwin":
        assert "a process with the holder's PID exists on this machine" in msg
    assert "cannot prove that the holder has exited" in msg
    assert "the holder is running" not in msg
    assert f"release_xflock({str(lock_path)!r}, token={token!r})" in msg
    assert exc_info.value.holder_state == "unknown"
    assert lock_path.is_dir()
    assert _operator_release(lock_path) is True


def test_timeout_names_why_a_dead_holder_was_not_reclaimed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    If the lock of a dead holder cannot be reclaimed in time, the error says that the holder
    is dead, names the rule for locks that users share, and names the release call.
    """
    lock_path = tmp_path / "dead.lock"
    token = _tok("dead-not-reclaimed")
    _write_owner_record(lock_path, _dead_owner_record(token))
    real_rename = os.rename

    def deny_reclaim(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            raise PermissionError(errno.EACCES, "Permission denied", str(src))
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr(_fs, "_WIN_RETRY_S", 0.02)
    monkeypatch.setattr("os.rename", deny_reclaim)
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.05, poll_interval=0.01)
    msg = str(exc_info.value)
    assert "the holder is not running" in msg
    assert "was not reclaimed before the timeout" in msg
    assert "must run as the same user, or share a group" in msg
    assert f"release_xflock({str(lock_path)!r}, token={token!r})" in msg
    assert exc_info.value.holder_state == "dead"
    monkeypatch.undo()
    assert acquire_xflock(lock_path, timeout=0.0).release() is True
    assert _entries(tmp_path) == []


def test_timeout_holder_state_for_a_contended_or_invalid_lock_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No valid lock at timeout: `contended` if it was changing hands, `invalid` if not a lock."""
    lock_path = tmp_path / "states.lock"
    real_rename = os.rename

    def contended_rename(src: object, dst: object, **kwargs: object) -> None:
        # The lock changes hands at every attempt: the commit rename finds it taken, and
        # the inspection right after finds it released again.
        if os.fspath(cast(str, dst)) == os.fspath(_held(lock_path)):
            raise FileExistsError(errno.EEXIST, "File exists", os.fspath(cast(str, dst)))
        real_rename(cast(str, src), cast(str, dst), **cast("dict[str, Any]", kwargs))

    with monkeypatch.context() as patched, pytest.raises(LockTimeoutError) as exc_info:
        patched.setattr(os, "rename", contended_rename)
        acquire_xflock(lock_path, timeout=0.0)
    assert "contended by another process" in str(exc_info.value)
    assert exc_info.value.holder_token is None
    assert exc_info.value.holder_state == "contended"
    assert _entries(tmp_path) == []

    _held(lock_path).mkdir()
    (_held(lock_path) / "foreign.txt").write_text("not a lock record", encoding="utf-8")
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    assert "is not a valid" in str(exc_info.value)
    assert exc_info.value.holder_token is None
    assert exc_info.value.holder_state == "invalid"


def test_two_waiters_dead_reclaim_aba_never_admits_two_holders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two waiters racing on a dead lock cannot evict the winner's successor."""
    lock_path = tmp_path / "resource.lock"
    _write_owner_record(lock_path, _dead_owner_record(_tok("dead-token-0001")))

    w2_paused = threading.Event()
    w1_acquired = threading.Event()
    w2_finished = threading.Event()
    acquired: list[XfLock] = []
    errors: list[Exception] = []
    results_lock = threading.Lock()
    real_reclaim = ml._reclaim_dead_lock
    call_count = 0

    def gated_reclaim(
        path: Path,
        inspection: _LockInspection,
        *,
        deadline: float | None = None,
    ) -> bool:
        nonlocal call_count
        with results_lock:
            call_count += 1
            num = call_count
        if num == 1:
            w2_paused.set()
            assert w1_acquired.wait(timeout=5.0)
        return real_reclaim(path, inspection, deadline=deadline)

    monkeypatch.setattr(ml, "_reclaim_dead_lock", gated_reclaim)

    def waiter2() -> None:
        try:
            lease = acquire_xflock(lock_path, timeout=0.15, poll_interval=0.01)
            with results_lock:
                acquired.append(lease)
        except LockTimeoutError as exc:
            with results_lock:
                errors.append(exc)
        finally:
            w2_finished.set()

    t2 = threading.Thread(target=waiter2)
    t2.start()
    assert w2_paused.wait(timeout=5.0)

    w1 = acquire_xflock(lock_path, timeout=0.5, poll_interval=0.01)
    with results_lock:
        acquired.append(w1)
    w1_acquired.set()
    t2.join(timeout=5.0)
    assert not t2.is_alive()
    assert w2_finished.is_set()

    try:
        assert len(acquired) == 1, f"expected 1 holder, got {len(acquired)}"
        assert len(errors) == 1
        assert lock_path.is_dir()
        rec = json.loads(_only_owner_file(lock_path).read_text(encoding="utf-8"))
        assert rec["token"] == w1.token
        assert _in_sidecar(lock_path) == []
    finally:
        for lease in acquired:
            lease.release()


def test_evicted_holder_late_release_cannot_delete_successor_lock(tmp_path: Path) -> None:
    """Displaced holder releasing after replacement must not delete the successor's lock."""
    lock_path = tmp_path / "resource.lock"

    holder1 = acquire_xflock(lock_path, timeout=0.1)
    assert _operator_release(lock_path) is True
    holder2 = acquire_xflock(lock_path, timeout=0.1)

    try:
        assert holder1.release() is False
        assert lock_path.is_dir(), "displaced holder deleted successor's lock directory"

        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
    finally:
        assert holder2.release() is True


def test_symlink_non_dir_and_foreign_dir_refused_fail_closed(tmp_path: Path) -> None:
    """Symlinks and regular files fail loud immediately; non-empty foreign dirs fail closed."""
    target = tmp_path / "target_dir"
    target.mkdir()
    sentinel = target / "keep.txt"
    sentinel.write_text("precious", encoding="utf-8")

    symlink_lock = tmp_path / "resource.lock"
    symlink_lock.symlink_to(target, target_is_directory=True)

    with pytest.raises(NotADirectoryError):
        acquire_xflock(symlink_lock, timeout=0.2, poll_interval=0.02)
    assert symlink_lock.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "precious"
    assert _in_sidecar(symlink_lock) == []

    with pytest.raises(OSError, match="symlink"):
        release_xflock(symlink_lock, token=_tok("any"))
    assert sentinel.read_text(encoding="utf-8") == "precious"

    regular = tmp_path / "file.lock"
    regular.write_text("not a dir", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        acquire_xflock(regular, timeout=0.2, poll_interval=0.01)
    assert regular.read_text(encoding="utf-8") == "not a dir"
    with pytest.raises(OSError, match="not a directory"):
        release_xflock(regular, token=_tok("any"))

    nested_lock = tmp_path / "nested.lock"
    (nested_lock / "foreign_subdir").mkdir(parents=True)
    keep = nested_lock / "foreign_subdir" / "data.txt"
    keep.write_text("intact", encoding="utf-8")
    with pytest.raises(InvalidLockContainerError) as ic_exc:
        acquire_xflock(nested_lock, timeout=0.04, poll_interval=0.01)
    assert ic_exc.value.reason == "not_a_lock"
    assert keep.read_text(encoding="utf-8") == "intact"
    assert not (nested_lock / ".xflock-f02").exists()
    # Foreign entry inside a verified container's `held/` fails closed on acquire & release.
    held_foreign_lock = tmp_path / "held_foreign.lock"
    held_foreign_lock.mkdir()
    (held_foreign_lock / ".xflock-f02").write_bytes(b"")
    (_held(held_foreign_lock) / "foreign_subdir").mkdir(parents=True)
    keep_h = _held(held_foreign_lock) / "foreign_subdir" / "data.txt"
    keep_h.write_text("intact", encoding="utf-8")
    with pytest.raises(LockTimeoutError, match="unexpected entry"):
        acquire_xflock(held_foreign_lock, timeout=0.04, poll_interval=0.01)
    assert keep_h.read_text(encoding="utf-8") == "intact"
    with pytest.raises(OSError, match="unexpected entry"):
        release_xflock(held_foreign_lock, token=_tok("any"))


def test_windows_file_exists_and_permission_error_raise_not_a_dir_immediately(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows FileExistsError/PermissionError on file or symlink raises NotADirectoryError immediately."""
    regular = tmp_path / "file.lock"
    regular.write_text("not a dir", encoding="utf-8")
    target = tmp_path / "real_dir"
    target.mkdir()
    sym = tmp_path / "sym.lock"
    sym.symlink_to(target, target_is_directory=True)
    real_rename = os.rename

    def win_file_exists_rename(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        dp = Path(dst)
        if dp.exists() or dp.is_symlink():
            raise FileExistsError(errno.EEXIST, "ERROR_ALREADY_EXISTS", str(src), 183, str(dst))
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr("os.rename", win_file_exists_rename)

    for bad_target in (regular, sym):
        t0 = time.monotonic()
        with pytest.raises(NotADirectoryError):
            acquire_xflock(bad_target, timeout=5.0, poll_interval=0.05)
        assert (time.monotonic() - t0) < 1.0, "spun instead of raising NotADirectoryError"

    # Also verify exhausted PermissionError against a non-directory raises NotADirectoryError.
    def win_perm_denied(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst) == regular:
            raise PermissionError("simulated WinError 5 on non-dir target")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", win_perm_denied)
    with pytest.raises(NotADirectoryError):
        acquire_xflock(regular, timeout=0.02, poll_interval=0.005)


def test_windows_ntfs_junction_reparse_point_refused_everywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows NTFS directory junction (S_IFDIR + REPARSE_POINT) is never traversed or unlinked."""
    target = tmp_path / "victim_target"
    target.mkdir()
    victim_tok = _tok("victim-tok")
    victim_owner = _write_owner_record(target, _dead_owner_record(victim_tok))

    junction_lock = tmp_path / "res.lock"
    junction_lock.symlink_to(target, target_is_directory=True)
    junc_container = tmp_path / "res_container.lock"
    junc_container.mkdir()
    (junc_container / ".xflock-f02").write_bytes(b"")
    junction_sidecar = junc_container / f"stage-{victim_tok}"
    junction_sidecar.symlink_to(target, target_is_directory=True)

    real_lstat = os.lstat
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

    def _make_junction_stat(st: os.stat_result) -> Any:
        return SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755,
            st_dev=st.st_dev,
            st_ino=st.st_ino,
            st_mtime=time.time() - 10_000.0,
            st_ctime=time.time() - 10_000.0,
            st_size=0,
            st_file_attributes=reparse_flag,
            st_reparse_tag=0xA0000003,
        )

    def win_junction_lstat(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> Any:
        st = real_lstat(path, dir_fd=dir_fd)
        if Path(path) in {junction_sidecar, junction_lock}:
            return _make_junction_stat(st)
        return st

    monkeypatch.setattr("os.lstat", win_junction_lstat)

    # 1. _remove_flat_dir refuses the junction and leaves victim_target/held/owner-*.json intact.
    with pytest.raises(NotADirectoryError):
        ml._remove_flat_dir(junction_sidecar)
    assert victim_owner.is_file()

    # 2. _prune_expired_sidecars skips the expired junction sidecar and never unlinks target.
    ml._prune_expired_sidecars(
        junc_container,
        now_s=time.time(),
    )
    assert victim_owner.is_file()

    # 3. _inspect_lock_path reports not_a_dir, _touch_dir_nofollow returns False, release raises NotADirectoryError.
    assert ml._inspect_lock_path(junction_lock).kind == "not_a_dir"
    assert _fs._touch_dir_nofollow(junction_lock) is False
    with pytest.raises(NotADirectoryError):
        release_xflock(junction_lock, token=_tok("any"))
    assert victim_owner.is_file()


def test_prepare_stage_dir_nfs_close_error_no_double_close_no_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NFS close() ENOSPC is not double-closed, not masked by EBADF, and cleans stage_dir."""
    lock_path = tmp_path / "nfs.lock"
    real_open = os.open
    real_close = os.close
    open_fds: set[int] = set()
    record_fds: set[int] = set()
    double_closed: list[int] = []
    failed_once = False

    def track_open(
        path: os.PathLike[str] | str,
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        opened = real_open(path, flags, mode, dir_fd=dir_fd)
        open_fds.add(opened)
        if Path(path).name.startswith(LOCK_OWNER_FILE_PREFIX):
            record_fds.add(opened)
        return opened

    def nfs_close_enospc(fd: int) -> None:
        nonlocal failed_once
        if fd not in open_fds:
            double_closed.append(fd)
        open_fds.discard(fd)
        if not failed_once and fd in record_fds:
            failed_once = True
            real_close(fd)  # kernel closed fd even though close() returned ENOSPC
            raise OSError(errno.ENOSPC, "No space left on device")
        real_close(fd)

    monkeypatch.setattr("os.open", track_open)
    monkeypatch.setattr("os.close", nfs_close_enospc)
    with pytest.raises(OSError) as exc_info:
        ml._prepare_stage_dir(lock_path, _protocol._new_lock_token())
    monkeypatch.setattr("os.close", real_close)
    monkeypatch.setattr("os.open", real_open)

    assert exc_info.value.errno == errno.ENOSPC
    assert not double_closed, f"fd was double-closed: {double_closed}"
    assert not open_fds, f"fd leaked: {open_fds}"
    assert _in_sidecar(lock_path) == [], "locktmp leaked after close() failure"


def test_windows_inspect_transient_oserror_race_and_owner_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows fallback re-lstats on OSError and caps owner-<token>.json reads."""
    lock_path = tmp_path / "winrace.lock"
    h1 = acquire_xflock(lock_path, timeout=0.5)
    real_read = _fs._read_regular_file
    injected = False

    def race_read(
        path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
    ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
        nonlocal injected
        if path == _owner_file(lock_path, h1.token) and not injected:
            injected = True
            assert h1.release() is True
            raise PermissionError(errno.EACCES, "simulated WinError 32 during concurrent rename")
        return real_read(path, max_bytes)

    monkeypatch.setattr(_fs, "_read_regular_file", race_read)
    insp = ml._inspect_lock_path(lock_path)
    monkeypatch.setattr(_fs, "_read_regular_file", real_read)
    assert not _held(lock_path).exists()
    assert insp.kind == "absent"

    # Hard byte cap: even if lstat reports small st_size before file grows, read is bounded.
    oversized_lock = tmp_path / "oversized.lock"
    oversized_lock.mkdir()
    (oversized_lock / ".xflock-f02").write_bytes(b"")
    _held(oversized_lock).mkdir()
    owner_file = _owner_file(oversized_lock, _tok("oversized"))
    owner_file.write_bytes(b"{" + (b" " * (_protocol._MAX_OWNER_BYTES + 128)) + b"}")
    real_lstat = os.lstat

    def spoof_small_size(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> Any:
        st = real_lstat(path, dir_fd=dir_fd)
        if Path(path) == owner_file:
            return SimpleNamespace(
                st_mode=st.st_mode,
                st_dev=st.st_dev,
                st_ino=st.st_ino,
                st_mtime=st.st_mtime,
                st_size=10,
            )
        return st

    monkeypatch.setattr("os.lstat", spoof_small_size)
    oversized_insp = ml._inspect_lock_path(oversized_lock)
    assert oversized_insp.kind == "unexpected"
    assert oversized_insp.detail == f"unreadable {owner_file.name}"


def test_reclaim_dead_policy_and_live_host_stdlib_liveness(tmp_path: Path) -> None:
    """Verify real stdlib process liveness (self, exited child, zombie, recycled, EPERM, scope)."""
    lock_path = tmp_path / "scoped.lock"
    my_start = _start_of(os.getpid())
    assert _liveness._pid_identity(os.getpid(), my_start) == "verified"

    # 1. Dead same-scope PID with reclaim_dead=False -> NEVER reclaimed.
    _write_owner_record(lock_path, _dead_owner_record(_tok("dead-no-reclaim")))
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0, reclaim_dead=False)
    assert lock_path.is_dir()

    # 2. Same dead local PID with reclaim_dead=True (default) -> reclaimed immediately.
    lease = acquire_xflock(lock_path, timeout=0.0)
    assert lease.release() is True

    # 3. Live subprocess -> NOT reclaimed; once exited (even while zombie/unreaped) -> reclaimed.
    child = subprocess.Popen(
        [sys.executable, "-c", "import sys; print('ready', flush=True); sys.stdin.read()"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert child.stdout is not None and child.stdin is not None
    assert child.stdout.readline().strip() == "ready"
    child_start = _start_of(child.pid)
    assert _liveness._pid_identity(child.pid, child_start) == "verified"
    # Signal child to exit WITHOUT reaping it yet (zombie state on POSIX / exited handle on Windows).
    child.stdin.close()
    deadline = time.monotonic() + 5.0
    while _liveness._pid_identity(child.pid, child_start) == "verified":
        assert time.monotonic() < deadline, "child did not exit in time"
        time.sleep(0.01)
    assert _liveness._pid_identity(child.pid, child_start) == "dead"
    record = _dead_owner_record(_tok("exited-child-tok"), pid=child.pid, start=child_start)
    _write_owner_record(lock_path, record)
    try:
        lease = acquire_xflock(lock_path, timeout=0.0)
        assert lease.release() is True
    finally:
        child.stdout.close()
        child.wait(timeout=5.0)
    assert _liveness._pid_identity(child.pid, child_start) == "dead"

    # 4. Live same-scope PID -> NEVER evicted by age even if backdated hours.
    record = _dead_owner_record(_tok("live-local-1"), pid=os.getpid(), start=my_start)
    _write_owner_record(lock_path, record)
    old = time.time() - 7200
    os.utime(lock_path, (old, old))
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    assert _operator_release(lock_path) is True

    # 5. Recycled PID: an earlier start time than the live process has proves reuse.
    record = _dead_owner_record(
        _tok("recycled-pid"), pid=os.getpid(), start=max(0, my_start - 30_000)
    )
    _write_owner_record(lock_path, record)
    lease = acquire_xflock(lock_path, timeout=0.0)
    assert lease.release() is True

    # 6. Other-user live PID (PID 1 on POSIX, EPERM) -> fail-closed alive.
    if sys.platform in {"darwin", "linux"}:
        assert _liveness._pid_identity(1, None) == "unverified"

    # 7. Mismatched host, machine id, pidns, or time namespace -> unknown (fail closed).
    scope_cases: list[tuple[str, dict[str, object]]] = [
        ("remote-host", {"host": "other-host.example"}),
        ("other-machine", {"machine_id": "f" * 32}),
        ("other-pidns", {"pidns": "pid:[9999999999]"}),
    ]
    if sys.platform.startswith("linux"):
        scope_cases.append(("other-timens", {"timens": "time:[9999999999]"}))
    for label, overrides in scope_cases:
        record = _dead_owner_record(_tok(f"scope-{label}"), **overrides)
        _write_owner_record(lock_path, record)
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
        assert _operator_release(lock_path) is True


def test_stdlib_liveness_edge_cases_and_linux_proc_stat_parser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Validate Linux /proc/pid/stat parsing, an unsupported OS, and a missing scope."""
    # Linux /proc/<pid>/stat parser handles spaces and nested parentheses inside (comm).
    tricky_stat = "1234 (my (weird) proc) S " + " ".join(["0"] * 18) + " 500 0 0"
    assert _protocol._parse_linux_proc_stat(tricky_stat) == (True, 500)
    zombie_stat = "1234 (defunct (1)) Z " + " ".join(["0"] * 18) + " 500 0 0"
    assert _protocol._parse_linux_proc_stat(zombie_stat) == (False, None)

    # An unsupported OS proves nothing.
    monkeypatch.setattr(sys, "platform", "plan9")
    assert _liveness._pid_identity(os.getpid(), 1) is None
    monkeypatch.undo()

    # Missing boot_id or Linux pidns fails closed instead of probing local PIDs.
    lock_path = tmp_path / "strict.lock"
    _write_owner_record(lock_path, _dead_owner_record(_tok("missing-pidns"), pidns=None))

    def init_pidns() -> str:
        return "pid:[4026531836]"

    monkeypatch.setattr(_liveness, "_local_pidns", init_pidns)
    monkeypatch.setattr(_liveness, "_procfs_is_own_pidns", lambda: True)
    _liveness._clear_identity_cache()
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    assert _operator_release(lock_path) is True

    missing_boot = _dead_owner_record(_tok("missing-boot"), boot_id=None, pidns=init_pidns())
    _write_owner_record(lock_path, missing_boot)
    if sys.platform == "win32":
        lease = acquire_xflock(lock_path, timeout=0.0)
        assert lease.release() is True
    else:
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
        assert _operator_release(lock_path) is True


def test_sidecar_retention_and_flat_sidecar_pruning(tmp_path: Path) -> None:
    """The holder prunes entries that are older than 1 h, whatever its timeout is."""
    lock_path = tmp_path / "resource.lock"
    locktmp = _locktmp(lock_path)
    locktmp.mkdir()
    dead_tok = _protocol._new_lock_token()
    _write_owner_record(lock_path, _dead_owner_record(dead_tok))
    old = time.time() - 3600
    os.utime(lock_path, (old, old))

    stage_tok = _protocol._new_lock_token()
    expired_stage = locktmp / f"stage-{stage_tok}"
    _write_flat_record(expired_stage, _dead_owner_record(stage_tok))
    cleanup_id = _protocol._new_lock_token()
    expired_cleanup = locktmp / f"clean-{cleanup_id}"
    _write_flat_record(expired_cleanup, _dead_owner_record(_tok("cleanuptok")))
    unrelated_rel = tmp_path / ".resource.lock.rel-oldrel"
    unrelated_file = _write_flat_record(unrelated_rel, _dead_owner_record(_tok("oldrel")))
    expired_mtime = time.time() - (_protocol._SIDECAR_RETENTION_S + 60)
    for sidecar in (expired_stage, expired_cleanup, unrelated_rel):
        os.utime(sidecar, (expired_mtime, expired_mtime))

    external_target = tmp_path / "external_target"
    external_target.mkdir()
    (external_target / "keep.txt").write_text("safe", encoding="utf-8")
    symlink_sidecar = locktmp / f"stage-{_protocol._new_lock_token()}"
    symlink_sidecar.symlink_to(external_target, target_is_directory=True)

    lease = acquire_xflock(lock_path, timeout=0.5)
    try:
        assert not expired_stage.exists()
        assert not expired_cleanup.exists()
        # Sibling dirs outside <lock>/ are never touched at all.
        assert unrelated_file.is_file()
        assert symlink_sidecar.is_symlink()
        assert (external_target / "keep.txt").read_text(encoding="utf-8") == "safe"
    finally:
        lease.release()

    kept_tok = _protocol._new_lock_token()
    long_kept = locktmp / f"stage-{kept_tok}"
    _write_flat_record(long_kept, _dead_owner_record(kept_tok))
    os.utime(long_kept, (time.time() - 3500, time.time() - 3500))
    exp_tok = _protocol._new_lock_token()
    long_expired = locktmp / f"stage-{exp_tok}"
    _write_flat_record(long_expired, _dead_owner_record(exp_tok))
    os.utime(long_expired, (time.time() - 3700, time.time() - 3700))

    ml._LAST_PRUNE_MONO.clear()
    with xflock(lock_path, timeout=600.0):
        assert long_kept.is_dir()
        assert not long_expired.exists()


def test_lost_nfs_rename_reply_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If os.rename succeeds on the server then raises ENOENT on replay, waiter recognizes win."""
    lock_path = tmp_path / "nfs.lock"
    real_rename = os.rename
    dropped_once = False

    def drop_first_reply(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal dropped_once
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if Path(dst) == _held(lock_path) and not dropped_once:
            dropped_once = True
            raise FileNotFoundError("simulated lost NFSv3 RENAME reply on retransmit")

    monkeypatch.setattr("os.rename", drop_first_reply)
    lease = acquire_xflock(lock_path, timeout=0.0)
    monkeypatch.setattr("os.rename", real_rename)
    try:
        assert dropped_once is True
        assert _held(lock_path).is_dir()
        rec = json.loads(_owner_file(lock_path, lease.token).read_text(encoding="utf-8"))
        assert rec["token"] == lease.token
    finally:
        assert lease.release() is True


def test_publish_that_left_an_empty_lock_is_no_acquisition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A server can hold a publish rename back while a holder prunes the stage and releases. Samba
    then moves the emptied directory to `<lock>/held` and answers OK. Nobody holds that lock.
    """
    lock_path = tmp_path / "x.lock"
    real_rename = os.rename
    lost: list[str] = []

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        real_rename(src, dst, **kwargs)
        if Path(dst) == _held(lock_path) and not lost:
            (record,) = _held(lock_path).iterdir()
            lost.append(record.name)
            record.unlink()

    monkeypatch.setattr("os.rename", rename)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0)
    assert len(lost) == 1
    assert _entries(tmp_path) == []

    lost.clear()
    lock = acquire_xflock(lock_path, timeout=10)
    assert len(lost) == 1
    assert [entry.name for entry in _held(lock_path).iterdir()] == [f"owner-{lock.token}.json"]
    assert lock.release() is True
    assert _entries(tmp_path) == []


def test_publish_whose_record_cannot_be_reached_is_no_acquisition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After the publish, an error that says that the record is not at its path is no success."""
    lock_path = tmp_path / "x.lock"
    real_rename = os.rename

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        real_rename(src, dst, **kwargs)
        if Path(dst) == _held(lock_path):
            shutil.rmtree(_held(lock_path))
            _held(lock_path).write_text("not a lock", encoding="utf-8")

    with monkeypatch.context() as patch:
        patch.setattr("os.rename", rename)
        with pytest.raises(LockTimeoutError, match="is not a directory"):
            acquire_xflock(lock_path, timeout=0)
    assert _held(lock_path).read_text(encoding="utf-8") == "not a lock"
    _held(lock_path).unlink()

    real_utime = os.utime
    codes = (errno.ENOTDIR, errno.ELOOP, errno.ESTALE)
    for code, timeout in itertools.product(codes, (0, 10)):
        touched: list[str] = []

        def utime(path: Any, *args: Any, _code: int = code, **kwargs: Any) -> None:
            if Path(path).parent == _held(lock_path):
                touched.append(Path(path).name)  # noqa: B023
                if len(touched) == 1:  # noqa: B023
                    raise OSError(_code, os.strerror(_code), str(path))
            real_utime(path, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr("os.utime", utime)
            lock = acquire_xflock(lock_path, timeout=timeout)
        # The record was there after all, so the caller holds the lock that it published first.
        assert touched[0] == f"owner-{lock.token}.json"
        assert [entry.name for entry in _held(lock_path).iterdir()] == touched[:1]
        assert lock.release() is True
        assert _entries(tmp_path) == []

    # Fallback path when os.utime lacks follow_symlinks (e.g. Windows): pre-checks lstat so
    # symlinks, reparse points, and non-regular files return False without calling os.utime.
    fallback_dir = tmp_path / "fallback_touch"
    fallback_dir.mkdir()
    regular = fallback_dir / "regular.json"
    regular.write_text("{}", encoding="utf-8")
    subdir = fallback_dir / "subdir.json"
    subdir.mkdir()
    utime_targets: list[Path] = []

    def record_utime(path: Any, *args: Any, **kwargs: Any) -> None:
        utime_targets.append(Path(path))
        real_utime(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr("os.supports_follow_symlinks", frozenset[object]())
        patch.setattr("os.utime", record_utime)
        if sys.platform != "win32":
            sym = fallback_dir / "symlink.json"
            sym.symlink_to(regular)
            assert _fs._touch_owner_file_best_effort(fallback_dir, "symlink.json") is False
        assert _fs._touch_owner_file_best_effort(fallback_dir, "subdir.json") is False
        assert utime_targets == []
        assert _fs._touch_owner_file_best_effort(fallback_dir, "regular.json") is True
        assert utime_targets == [regular]
    shutil.rmtree(fallback_dir)


def test_pruned_stage_dir_refreshes_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Active waiter refreshes its stage_dir mtime and recovers cleanly if stage_dir vanishes."""
    lock_path = tmp_path / "resource.lock"
    real_prepare = ml._prepare_stage_dir

    vanished_once = False

    def vanish_once(path: Path, tok: str, **kwargs: Any) -> Path:
        nonlocal vanished_once
        stage: Path = real_prepare(path, tok, **kwargs)
        if not vanished_once:
            vanished_once = True
            ml._remove_flat_dir(stage)
        return stage

    monkeypatch.setattr(ml, "_prepare_stage_dir", vanish_once)
    lease = acquire_xflock(lock_path, timeout=0.5, poll_interval=0.01)
    monkeypatch.setattr(ml, "_prepare_stage_dir", real_prepare)
    try:
        assert vanished_once is True
        assert _owner_file(lock_path, lease.token).is_file()
    finally:
        assert lease.release() is True

    holder = acquire_xflock(lock_path, timeout=0.5)
    stage_dirs: list[Path] = []
    refreshed_event = threading.Event()
    real_touch = _fs._touch_dir_nofollow

    def track_and_backdate(path: Path, tok: str, **kwargs: Any) -> Path:
        stage: Path = real_prepare(path, tok, **kwargs)
        old = time.time() - 10_000
        os.utime(stage, (old, old))
        stage_dirs.append(stage)
        return stage

    def hooked_touch(path: Path) -> bool:
        ok = real_touch(path)
        if path in stage_dirs:
            refreshed_event.set()
        return ok

    monkeypatch.setattr(ml, "_prepare_stage_dir", track_and_backdate)
    monkeypatch.setattr(_fs, "_touch_dir_nofollow", hooked_touch)
    monkeypatch.setattr(ml, "_SIDECAR_INTERVAL_S", 0.01)

    def release_after_refresh() -> None:
        assert refreshed_event.wait(timeout=5.0)
        holder.release()

    t = threading.Thread(target=release_after_refresh)
    t.start()
    refreshed_lease = acquire_xflock(lock_path, timeout=5.0, poll_interval=0.01)
    t.join(timeout=5.0)
    assert not t.is_alive()
    try:
        assert refreshed_event.is_set()
        assert len(stage_dirs) == 1
        assert (time.time() - os.lstat(lock_path).st_mtime) < 60.0
    finally:
        assert refreshed_lease.release() is True


def test_windows_transient_permission_error_retries_acquire_release_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "resource.lock"
    real_rename = os.rename
    real_rmdir = os.rmdir
    acquire_attempts = 0
    release_attempts = 0
    rmdir_attempts = 0

    def flaky_rename(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal acquire_attempts, release_attempts
        if Path(dst) == _held(lock_path) and acquire_attempts < 2:
            acquire_attempts += 1
            raise PermissionError("simulated WinError 5 on acquire")
        if Path(dst).name.startswith("retire-") and release_attempts < 2:
            release_attempts += 1
            raise PermissionError("simulated WinError 32 on release")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def flaky_rmdir(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> None:
        nonlocal rmdir_attempts
        if Path(path) == _held(lock_path) and rmdir_attempts < 2:
            rmdir_attempts += 1
            raise PermissionError("simulated WinError 32 on lock rmdir")
        real_rmdir(path, dir_fd=dir_fd)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr("os.rename", flaky_rename)
    monkeypatch.setattr("os.rmdir", flaky_rmdir)

    lease = acquire_xflock(lock_path, timeout=0.5, poll_interval=0.01)
    assert acquire_attempts == 2
    assert lease.release() is True
    assert release_attempts == 2
    assert rmdir_attempts == 2
    assert not _held(lock_path).exists()

    def always_denied(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst) == _held(lock_path):
            raise PermissionError("persistent WinError 5")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", always_denied)
    with pytest.raises(LockTimeoutError, match="refused with persistent WinError 5"):
        acquire_xflock(lock_path, timeout=0.04, poll_interval=0.01)


def test_local_stale_inspection_race_never_synthesizes_unexpected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A waiter racing across one release and a successor's acquire returns absent, never unexpected."""
    lock_path = tmp_path / "resource.lock"
    h1 = acquire_xflock(lock_path, timeout=0.5)

    w1_in_scan = threading.Event()
    h2_active = threading.Event()
    real_read = _fs._read_regular_file
    paused = False

    def hooked_read(
        path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
    ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
        nonlocal paused
        if not paused and path.parent == _held(lock_path):
            paused = True
            w1_in_scan.set()
            assert h2_active.wait(timeout=5.0)
        return real_read(path, max_bytes)

    monkeypatch.setattr(_fs, "_read_regular_file", hooked_read)
    inspections: list[_LockInspection] = []
    t = threading.Thread(target=lambda: inspections.append(ml._inspect_lock_path(lock_path)))
    t.start()
    assert w1_in_scan.wait(timeout=5.0)

    assert h1.release() is True
    h2 = acquire_xflock(lock_path, timeout=0.5)
    h2_active.set()
    t.join(timeout=5.0)
    assert not t.is_alive()

    try:
        assert len(inspections) == 1
        # On filesystems that never reuse freed inodes immediately (APFS), the race returns
        # "absent"; on ext4/tmpfs where h2 can immediately reuse h1's freed inode number, the
        # bounded retry reads h2's live record cleanly ("valid", h2.token). Neither may ever
        # report "unexpected" or stale h1.token.
        assert inspections[0].kind in ("absent", "valid")
        if inspections[0].kind == "valid":
            assert inspections[0].token == h2.token
        rec = json.loads(_owner_file(lock_path, h2.token).read_text(encoding="utf-8"))
        assert rec["token"] == h2.token
    finally:
        assert h2.release() is True


def test_release_neither_lists_the_lock_nor_reads_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The name of the record is enough to release it, so a lock that cannot be read is released."""
    lock_path = tmp_path / "unreadable.lock"
    lease = acquire_xflock(lock_path, timeout=0.1)
    _owner_file(lock_path, lease.token).write_text("{corrupt", encoding="utf-8")
    real_listdir, real_read = os.listdir, _fs._read_regular_file
    looked: list[Path] = []

    def denied_listdir(path: Any = ".") -> list[str]:
        if Path(path) == _held(lock_path):
            looked.append(_held(lock_path))
            raise PermissionError(errno.EACCES, "listing denied", str(path))
        return cast("list[str]", real_listdir(path))

    def denied_read(path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES) -> Any:
        if path.parent == _held(lock_path):
            looked.append(path)
            raise PermissionError(errno.EACCES, "reading denied", str(path))
        return real_read(path, max_bytes)

    monkeypatch.setattr(os, "listdir", denied_listdir)
    monkeypatch.setattr(_fs, "_read_regular_file", denied_read)
    with pytest.raises(LockTimeoutError, match="listing denied") as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    assert exc_info.value.holder_state == "unknown"
    looked.clear()
    assert lease.release() is True
    assert looked == []
    monkeypatch.undo()
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB is simulated on POSIX only")
@pytest.mark.parametrize("on_smb", [False, True])
def test_release_lists_a_lock_that_is_not_empty_only_off_smb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on_smb: bool
) -> None:
    """
    `rmdir` finds the lock of a successor, or foreign entries. On Linux SMB a listing would hold up
    the successor, so release does not tell the two apart there.
    """
    lock_path = tmp_path / "left.lock"

    def is_smb(_path: Path) -> bool:
        return on_smb

    _simulate_linux_smb(monkeypatch, is_smb)
    listed: list[Path] = []
    real_listdir = os.listdir

    def listdir(path: Any = ".") -> list[str]:
        if Path(path) == _held(lock_path):
            listed.append(Path(path))
        return cast("list[str]", real_listdir(path))

    lease = acquire_xflock(lock_path, timeout=0.1)
    (_held(lock_path) / "notes.txt").write_text("keep", encoding="utf-8")
    monkeypatch.setattr(os, "listdir", listdir)
    if on_smb:
        assert lease.release() is True
        assert listed == []
    else:
        with pytest.raises(ForeignEntriesLeftoverError):
            lease.release()
        assert listed == [_held(lock_path)]
    assert real_listdir(_held(lock_path)) == ["notes.txt"]


def test_xflock_threaded_and_multiprocess_mutual_exclusion_counter_oracle(
    tmp_path: Path,
) -> None:
    """Both multi-thread and multi-process xflock counters lose zero updates."""
    thread_lock = tmp_path / "thread.lock"
    shared = [0]

    def bump_threads() -> None:
        for _ in range(15):
            with xflock(thread_lock, timeout=10.0, poll_interval=0.002):
                val = shared[0]
                time.sleep(0.001)
                shared[0] = val + 1

    threads = [threading.Thread(target=bump_threads) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)
        assert not t.is_alive()
    assert shared[0] == 60
    assert not _held(thread_lock).exists()

    lock_path = tmp_path / "counter.lock"
    counter_path = tmp_path / "counter.txt"
    counter_path.write_text("0", encoding="utf-8")

    workers = 4
    increments_per_worker = 15
    worker_script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from xflock import xflock\n"
        "lock_p, cnt_p, n = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])\n"
        "for _ in range(n):\n"
        "    with xflock(lock_p, timeout=20.0, poll_interval=0.005):\n"
        "        val = int(cnt_p.read_text(encoding='utf-8'))\n"
        "        time.sleep(0.002)\n"
        "        cnt_p.write_text(str(val + 1), encoding='utf-8')\n"
    )

    procs = [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                worker_script,
                str(lock_path),
                str(counter_path),
                str(increments_per_worker),
            ],
            env=_subproc_env(),
        )
        for _ in range(workers)
    ]
    for proc in procs:
        assert proc.wait(timeout=30.0) == 0

    assert int(counter_path.read_text(encoding="utf-8")) == workers * increments_per_worker
    assert not _held(lock_path).exists()
    assert _entries(tmp_path) == [counter_path]


def test_windows_ctypes_ffi_signatures_64bit_handles_and_last_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows kernel32 FFI uses isolated WinDLL(use_last_error=True), 64-bit HANDLE, CloseHandle."""
    win_handle = 0x0000_0001_0000_0042  # > 2**32: would truncate under default c_int restype
    last_error_box = [0]
    set_last_error_calls: list[int] = []
    closed_handles: list[int] = []
    windll_init_args: list[tuple[str, bool]] = []
    exit_code_box = [259]  # STILL_ACTIVE
    open_mode = ["ok"]

    @final
    class _FakeFn:
        def __init__(self, impl: Callable[..., Any]) -> None:
            self.argtypes: Any = None
            self.restype: Any = None
            self._impl = impl

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    def _noop_zero(*_args: Any) -> int:
        return 0

    def _wait_timeout(_handle: int, _ms: int) -> int:
        return 0x0000_0102

    @final
    class _FakeKernel32:
        def __init__(self) -> None:
            self.OpenProcess = _FakeFn(self._open_process)
            self.WaitForSingleObject = _FakeFn(_wait_timeout)
            self.GetExitCodeProcess = _FakeFn(self._get_exit_code)
            self.GetProcessTimes = _FakeFn(self._get_process_times)
            self.CreateFileW = _FakeFn(_noop_zero)
            self.GetFileInformationByHandle = _FakeFn(_noop_zero)
            self.ReadFile = _FakeFn(_noop_zero)
            self.CloseHandle = _FakeFn(self._close_handle)
            self.FlushFileBuffers = _FakeFn(self._flush_file_buffers)

        def _flush_file_buffers(self, _handle: int) -> int:
            return 1

        def _open_process(self, _access: int, _inherit: int, _pid: int) -> int:
            if open_mode[0] == "access_denied":
                last_error_box[0] = 5
                return 0
            if open_mode[0] == "invalid_param":
                last_error_box[0] = 87
                return 0
            return win_handle

        def _get_exit_code(self, handle: int, code_ptr: Any) -> int:
            assert handle == win_handle
            if open_mode[0] == "exit_code_raises":
                raise RuntimeError("boom inside GetExitCodeProcess")
            ctypes.cast(code_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = exit_code_box[0]
            return 1

        def _get_process_times(
            self,
            handle: int,
            c_ptr: Any,
            _e: Any,
            _k: Any,
            _u: Any,
        ) -> int:
            assert handle == win_handle
            # 1700000000.5s since Unix epoch in 100ns FILETIME ticks since 1601-01-01
            ft_val = int((1700000000.5 + 11644473600.0) * 10_000_000)
            ctypes.cast(c_ptr, ctypes.POINTER(ctypes.c_uint64)).contents.value = ft_val
            return 1

        def _close_handle(self, handle: int) -> int:
            closed_handles.append(handle)
            return 1

    fake_k32 = _FakeKernel32()

    def _fake_windll(name: str, *, use_last_error: bool = False) -> _FakeKernel32:
        windll_init_args.append((name, use_last_error))
        return fake_k32

    def _fake_set_last_error(code: int) -> None:
        set_last_error_calls.append(code)
        last_error_box[0] = code

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", _fake_windll, raising=False)
    monkeypatch.setattr(ctypes, "set_last_error", _fake_set_last_error, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: last_error_box[0], raising=False)
    _fs._win_kernel32.cache_clear()
    try:
        # 1. An active 64-bit handle gives the start time in Unix milliseconds and is closed. The
        #    DLL is an isolated WinDLL with explicit restype/argtypes.
        assert _liveness._platform_pid_info(4242) == (True, 1_700_000_000_500)
        assert windll_init_args == [("kernel32", True)]
        assert fake_k32.OpenProcess.restype is ctypes.c_void_p
        assert fake_k32.WaitForSingleObject.argtypes == [ctypes.c_void_p, ctypes.c_uint32]
        assert fake_k32.WaitForSingleObject.restype is ctypes.c_uint32
        assert fake_k32.CreateFileW.restype is ctypes.c_void_p
        assert fake_k32.GetFileInformationByHandle.restype is ctypes.c_int
        assert fake_k32.ReadFile.restype is ctypes.c_int
        assert fake_k32.CloseHandle.argtypes == [ctypes.c_void_p]
        assert fake_k32.FlushFileBuffers.argtypes == [ctypes.c_void_p]
        assert fake_k32.FlushFileBuffers.restype is ctypes.c_int

        assert closed_handles == [win_handle]
        assert set_last_error_calls[-1] == 0

        # 2. Non-STILL_ACTIVE exit code -> dead.
        exit_code_box[0] = 0
        assert _liveness._platform_pid_info(4242) == (False, None)
        assert closed_handles[-1] == win_handle

        # 3. ERROR_ACCESS_DENIED (5) -> fail-closed alive.
        open_mode[0] = "access_denied"
        assert _liveness._platform_pid_info(4242) == (True, None)

        # 4. ERROR_INVALID_PARAMETER (87) -> dead.
        open_mode[0] = "invalid_param"
        assert _liveness._platform_pid_info(4242) == (False, None)

        # 5. CloseHandle runs in finally even on exception.
        open_mode[0] = "exit_code_raises"
        before = len(closed_handles)
        with pytest.raises(RuntimeError, match="boom"):
            _liveness._platform_pid_info(4242)
        assert len(closed_handles) == before + 1
        assert closed_handles[-1] == win_handle
    finally:
        _fs._win_kernel32.cache_clear()


def test_linux_hidepid2_is_alive_and_start_ticks_decide_reuse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Linux /proc hidepid=2 falls through to os.kill(pid, 0), and clock ticks tell a reused PID."""
    real_read_text = Path.read_text
    btime_box = [1000]
    proc_stat_box: list[str | BaseException] = [FileNotFoundError("hidden by hidepid=2")]

    def fake_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        s = self.as_posix()
        if s == "/proc/stat":
            return f"cpu  0 0 0 0\nbtime {btime_box[0]}\n"
        if s == "/proc/4242/stat":
            val = proc_stat_box[0]
            if isinstance(val, BaseException):
                raise val
            return val
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        _liveness, "_procfs_is_own_pidns", lambda: True
    )  # a /proc of our own PID ns
    monkeypatch.setattr(Path, "read_text", fake_read_text)

    # 1. hidepid=2: ENOENT on /proc/<pid>/stat + EPERM on os.kill -> alive (fail closed).
    def kill_eperm(_pid: int, _sig: int) -> None:
        raise PermissionError("EPERM")

    monkeypatch.setattr(os, "kill", kill_eperm)
    assert _liveness._pid_identity(4242, 500) == "unverified"

    # 2. ENOENT + os.kill succeeds -> alive.
    def kill_ok(_pid: int, _sig: int) -> None:
        return None

    monkeypatch.setattr(os, "kill", kill_ok)
    assert _liveness._pid_identity(4242, 500) == "unverified"

    # 3. ENOENT + ESRCH -> proven dead.
    def kill_esrch(_pid: int, _sig: int) -> None:
        raise ProcessLookupError("ESRCH")

    monkeypatch.setattr(os, "kill", kill_esrch)
    assert _liveness._pid_identity(4242, 500) == "dead"

    # 4. linux_boot_time_s is NOT cached across calls.
    assert _liveness._linux_boot_time_s() == 1000
    btime_box[0] = 1005
    assert _liveness._linux_boot_time_s() == 1005

    # 5. Equal ticks are the same process, fewer recorded ones a reused PID, and a recorded start
    #    after the live one is impossible, so it is unknown.
    proc_stat_box[0] = "4242 (daemon) S " + " ".join(["0"] * 18) + " 500 0 0"
    assert _liveness._pid_identity(4242, 500) == "verified"
    assert _liveness._pid_identity(4242, 499) == "dead"
    assert _liveness._pid_identity(4242, 501) is None


def test_release_and_reclaim_monotonicity_under_windows_retry_and_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows retry re-inspects without evicting successors; concurrent handle releases serialize."""
    lock_path = tmp_path / "mono.lock"
    real_rename = os.rename

    # 1. Windows PermissionError retry on release re-inspects and does NOT evict the successor.
    h1 = acquire_xflock(lock_path, timeout=0.5)
    h2_box: list[XfLock] = []
    injected = False

    def win_retry_race_release(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal injected
        if Path(dst).name.startswith("retire-") and not injected:
            injected = True
            tmp_det = tmp_path / ".mono.lock.ext-swap"
            real_rename(_held(lock_path), tmp_det)
            ml._remove_flat_dir(tmp_det)
            h2_box.append(acquire_xflock(lock_path, timeout=0.5))
            raise PermissionError("simulated WinError 32")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr("os.rename", win_retry_race_release)
    assert h1.release() is False
    monkeypatch.setattr("os.rename", real_rename)
    monkeypatch.undo()
    assert len(h2_box) == 1
    assert _held(lock_path).is_dir()
    assert (
        json.loads(_only_owner_file(lock_path).read_text(encoding="utf-8"))["token"]
        == h2_box[0].token
    )
    assert h2_box[0].release() is True

    # 2. Windows PermissionError retry on _reclaim_dead_lock re-inspects and does NOT evict the successor.
    _write_owner_record(lock_path, _dead_owner_record(_tok("dead-win-retry")))
    dead_snap = ml._inspect_lock_path(lock_path)
    h2_q: list[XfLock] = []
    q_injected = False

    def win_retry_race_reclaim(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal q_injected
        if Path(dst).name.startswith("retire-") and not q_injected:
            q_injected = True
            tmp_det = tmp_path / ".mono.lock.ext-qswap"
            real_rename(_held(lock_path), tmp_det)
            ml._remove_flat_dir(tmp_det)
            h2_q.append(acquire_xflock(lock_path, timeout=0.5))
            raise PermissionError("simulated WinError 32 on reclaim")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr("os.rename", win_retry_race_reclaim)
    assert ml._reclaim_dead_lock(lock_path, dead_snap) is True  # The dead record is gone.
    monkeypatch.setattr("os.rename", real_rename)
    monkeypatch.undo()
    assert len(h2_q) == 1
    assert (
        json.loads(_only_owner_file(lock_path).read_text(encoding="utf-8"))["token"]
        == h2_q[0].token
    )
    assert h2_q[0].release() is True

    # 3. Concurrent in-process release() on the same XfLock never deletes the successor.
    h1_conc = acquire_xflock(lock_path, timeout=0.5)
    t1_in_rename = threading.Event()
    t2_started = threading.Event()
    h2_conc: list[XfLock] = []
    results: list[bool] = []
    first_rename_done = False

    def paced_rename(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal first_rename_done
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if Path(dst).name.startswith("retire-") and not first_rename_done:
            first_rename_done = True
            t1_in_rename.set()
            assert t2_started.wait(timeout=5.0)
            h2_conc.append(acquire_xflock(lock_path, timeout=0.5))

    monkeypatch.setattr("os.rename", paced_rename)
    t1 = threading.Thread(target=lambda: results.append(h1_conc.release()))
    t2 = threading.Thread(target=lambda: (t2_started.set(), results.append(h1_conc.release())))
    t1.start()
    assert t1_in_rename.wait(timeout=5.0)
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert not t1.is_alive()
    assert not t2.is_alive()
    monkeypatch.setattr("os.rename", real_rename)
    assert sorted(results) == [False, True]
    assert len(h2_conc) == 1
    assert lock_path.is_dir()
    assert (
        json.loads(_only_owner_file(lock_path).read_text(encoding="utf-8"))["token"]
        == h2_conc[0].token
    )
    assert h2_conc[0].release() is True


def test_post_commit_base_exception_lazy_fs_probe_and_fresh_commit_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Uncontended acquire skips fs-clock probe, refreshes mtime, and releases on BaseException."""
    lock_path = tmp_path / "post.lock"
    probe_calls = 0
    real_probe = ml._probe_fs_now

    def spy_probe(parent: Path) -> float:
        nonlocal probe_calls
        probe_calls += 1
        return real_probe(parent)

    monkeypatch.setattr(ml, "_probe_fs_now", spy_probe)
    lease = acquire_xflock(lock_path, timeout=0.5)
    try:
        assert probe_calls == 0
    finally:
        assert lease.release() is True

    # Stale pre-wait stage_dir mtime is refreshed on commit.
    real_prepare = ml._prepare_stage_dir

    def backdated_prepare(path: Path, tok: str, **kwargs: Any) -> Path:
        stage: Path = real_prepare(path, tok, **kwargs)
        old = time.time() - 120.0
        os.utime(stage, (old, old))
        return stage

    monkeypatch.setattr(ml, "_prepare_stage_dir", backdated_prepare)
    fresh_lease = acquire_xflock(lock_path, timeout=0.5)
    try:
        assert (time.time() - os.lstat(lock_path).st_mtime) < 5.0
    finally:
        assert fresh_lease.release() is True
    monkeypatch.setattr(ml, "_prepare_stage_dir", real_prepare)

    # BaseException during post-commit pruning releases the committed lock (no leak).
    def interrupt_prune(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt("simulated interrupt during post-commit prune")

    ml._LAST_PRUNE_MONO.clear()
    monkeypatch.setattr(ml, "_prune_expired_sidecars", interrupt_prune)
    with pytest.raises(KeyboardInterrupt):
        acquire_xflock(lock_path, timeout=0.5)
    assert not _held(lock_path).exists()
    assert _entries(tmp_path) == []


def test_displaced_release_unexpected_dir_validation_touch_symlink_and_stale_fd_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify displaced release, empty-dir release, symlink touch, stale-fd error order, and validation."""
    # Invalid lock_path names and non-finite / negative timeouts raise ValueError.
    for bad_path in (Path("/"), Path("."), Path(".."), ""):
        with pytest.raises(ValueError, match="invalid lock path name"):
            acquire_xflock(bad_path, timeout=0.0)
        with pytest.raises(ValueError, match="invalid lock path name"):
            release_xflock(bad_path, token=_tok("any"))
    for bad_val in (float("nan"), float("inf"), float("-inf"), -0.1):
        with pytest.raises(ValueError, match="timeout"):
            acquire_xflock(tmp_path / "v.lock", timeout=bad_val)
        with pytest.raises(ValueError, match="poll_interval"):
            acquire_xflock(tmp_path / "v.lock", timeout=0.0, poll_interval=bad_val)

    # _touch_dir_nofollow returns False on symlink (ELOOP), never True via path.exists().
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_stage"
    sym_dir.symlink_to(real_dir, target_is_directory=True)
    assert _fs._touch_dir_nofollow(sym_dir) is False

    # Already-released XfLock.release() on a replacement foreign dir returns False;
    # operator release on a foreign non-empty `held/` raises OSError; empty `held/` returns False.
    lock_path = tmp_path / "displaced.lock"
    h1 = acquire_xflock(lock_path, timeout=0.5)
    replacement = tmp_path / "replacement_dir"
    replacement.mkdir()
    foreign_file = replacement / "foreign.txt"
    foreign_file.write_text("keep", encoding="utf-8")
    assert h1.release() is True
    replacement.rename(_held(lock_path))
    assert h1.release() is False
    with pytest.raises(OSError, match="unexpected entry"):
        _operator_release(lock_path)
    (_held(lock_path) / "foreign.txt").unlink()
    # An empty `held/` directory is unlocked/in-transition: release returns False (never OSError).
    assert release_xflock(lock_path, token=_tok("any")) is False
    _held(lock_path).rmdir()
    assert clean_xflock(lock_path) is True

    # Path-based read error after lock directory vanishes returns "absent".
    h2 = acquire_xflock(lock_path, timeout=0.5)
    real_read = _fs._read_regular_file

    def detach_and_error(
        path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
    ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
        del path, max_bytes
        monkeypatch.setattr(_fs, "_read_regular_file", real_read)
        assert h2.release() is True
        raise OSError(errno.EIO, "simulated EIO on vanished lock")

    monkeypatch.setattr(_fs, "_read_regular_file", detach_and_error)
    assert ml._inspect_lock_path(lock_path).kind == "absent"


@pytest.mark.parametrize("reclaim_dead", [True, False])
def test_pruner_preserves_unrelated_dirs_and_independent_live_locks(
    tmp_path: Path, reclaim_dead: bool
) -> None:
    """Pruner never unlinks unrelated sibling dirs, NFS .nfs* files, or independent live locks."""
    lock_path = tmp_path / "data.lock"
    locktmp = _locktmp(lock_path)
    locktmp.mkdir()
    (locktmp / ".xflock-f02").write_bytes(b"")
    old_mtime = time.time() - 10_000.0

    # 1. Aged sibling .data.lock.stage-report/ -> survives completely intact.
    report_dir = tmp_path / ".data.lock.stage-report"
    report_dir.mkdir()
    report_json = report_dir / "owner-report.json"
    report_json.write_text('{"note": "user report"}', encoding="utf-8")
    (report_dir / "payload.txt").write_text("precious payload", encoding="utf-8")
    os.utime(report_dir, (old_mtime, old_mtime))

    # 2. Aged <lock>/stage-<id>/ with valid f02 owner file + extra payload.txt -> survives.
    gen_with_extra_tok = _protocol._new_lock_token()
    hex_with_extra = locktmp / f"stage-{gen_with_extra_tok}"
    extra_rec = _dead_owner_record(gen_with_extra_tok)
    extra_owner = _write_flat_record(hex_with_extra, extra_rec)
    (hex_with_extra / "payload.txt").write_text("keep me", encoding="utf-8")
    os.utime(hex_with_extra, (old_mtime, old_mtime))

    # 3. NFS silly-rename file inside locktmp -> ignored and preserved.
    nfs_silly = locktmp / ".nfs0000000000abcdef00000001"
    nfs_silly.write_bytes(b"in-use-by-reader")
    os.utime(nfs_silly, (old_mtime, old_mtime))

    # 4. An aged live lock beside this one, whose name begins with the name of this one -> survives.
    live = acquire_xflock(tmp_path / "data.lock.stage-orders", timeout=0.5)
    os.utime(live.lock_path, (old_mtime, old_mtime))

    # 5. Empty stage-<id> and clean-<id> inside locktmp are rmdir'd; unknown dir is skipped.
    unknown_dir = locktmp / f"stale-{_protocol._new_lock_token()}"
    empty_stage = locktmp / f"stage-{_protocol._new_lock_token()}"
    empty_cleanup = locktmp / f"clean-{_protocol._new_lock_token()}"
    for d in (unknown_dir, empty_stage, empty_cleanup):
        d.mkdir()
        os.utime(d, (old_mtime, old_mtime))

    try:
        with xflock(lock_path, timeout=0.5, reclaim_dead=reclaim_dead):
            pass

        assert report_json.read_text(encoding="utf-8") == '{"note": "user report"}'
        assert (report_dir / "payload.txt").read_text(encoding="utf-8") == "precious payload"
        assert extra_owner.is_file()
        assert (hex_with_extra / "payload.txt").read_text(encoding="utf-8") == "keep me"
        assert nfs_silly.is_file()

        assert unknown_dir.is_dir()
        assert not empty_stage.exists()
        assert not empty_cleanup.exists()

        assert live.lock_path.is_dir()
    finally:
        assert live.release() is True


def test_interrupted_stage_prune_detaches_first_and_never_publishes_empty_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Interrupted pruning between unlink and rmdir cannot let paused waiter publish empty dir."""
    lock_path = tmp_path / "c2.lock"
    real_prepare = ml._prepare_stage_dir
    real_rmdir = os.rmdir

    captured_stages: list[tuple[Path, str]] = []
    paused_event = threading.Event()
    resume_event = threading.Event()
    leases: list[XfLock] = []
    errors: list[BaseException] = []

    def pause_first_stage(path: Path, tok: str, **kwargs: Any) -> Path:
        stage: Path = real_prepare(path, tok, **kwargs)
        captured_stages.append((stage, tok))
        if len(captured_stages) == 1:
            old = time.time() - (_protocol._SIDECAR_RETENTION_S + 120.0)
            os.utime(stage, (old, old))
            paused_event.set()
            assert resume_event.wait(timeout=5.0)
        return stage

    monkeypatch.setattr(ml, "_prepare_stage_dir", pause_first_stage)

    def waiter1() -> None:
        try:
            leases.append(acquire_xflock(lock_path, timeout=2.0, poll_interval=0.01))
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=waiter1)
    t1.start()
    assert paused_event.wait(timeout=5.0)
    first_stage, first_tok = captured_stages[0]
    assert (first_stage / _protocol._owner_filename(first_tok)).is_file()

    # Simulate an interruption between unlink(owner-<tok>.json) and rmdir() during stage pruning.
    interrupted_cleanup_dirs: list[Path] = []

    def fail_cleanup_rmdir(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> None:
        p = Path(path)
        if p.parent == _locktmp(lock_path) and p.name.startswith("clean-"):
            interrupted_cleanup_dirs.append(p)
            raise OSError(errno.EIO, "simulated crash between unlink and rmdir")
        real_rmdir(path, dir_fd=dir_fd)

    monkeypatch.setattr("os.rmdir", fail_cleanup_rmdir)
    ml._prune_expired_sidecars(lock_path, now_s=time.time())
    monkeypatch.setattr("os.rmdir", real_rmdir)

    # Original stage_dir was atomically detached to clean-<id> BEFORE unlinking owner-<tok>.json.
    assert not first_stage.exists()
    assert len(interrupted_cleanup_dirs) == 1
    assert interrupted_cleanup_dirs[0].is_dir()
    assert list(interrupted_cleanup_dirs[0].iterdir()) == []

    # Resume waiter 1: sees ENOENT on first_stage, rebuilds fresh stage, and publishes valid lock.
    resume_event.set()
    t1.join(timeout=5.0)
    assert not t1.is_alive()
    assert not errors
    assert len(leases) == 1
    lease1 = leases[0]
    try:
        assert len(captured_stages) == 2
        assert lease1.token != first_tok
        owner_p = _owner_file(lock_path, lease1.token)
        assert owner_p.is_file()
        rec = json.loads(owner_p.read_text(encoding="utf-8"))
        assert rec["token"] == lease1.token
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
    finally:
        assert lease1.release() is True

    # Also verify a timeout=0 paused waiter whose stage was detached raises LockTimeoutError.
    monkeypatch.setattr(ml, "_prepare_stage_dir", real_prepare)
    captured_zero: list[Path] = []

    def detach_zero_stage(path: Path, tok: str, **kwargs: Any) -> Path:
        stage: Path = real_prepare(path, tok, **kwargs)
        captured_zero.append(stage)
        old = time.time() - (_protocol._SIDECAR_RETENTION_S + 120.0)
        os.utime(stage, (old, old))
        ml._prune_expired_sidecars(lock_path, now_s=time.time())
        return stage

    monkeypatch.setattr(ml, "_prepare_stage_dir", detach_zero_stage)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    assert not _held(lock_path).exists()
    assert len(captured_zero) == 1 and not captured_zero[0].exists()


def test_linux_dual_unknown_pidns_fails_closed_without_probing_pid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On Linux, both pidns=None fails closed (None) without calling PID probe."""
    probe_called = False
    kill_called = False

    def fail_probe(*_args: object) -> str:
        nonlocal probe_called
        probe_called = True
        raise AssertionError("the PID probe must not run when Linux pidns is unknown")

    def fail_kill(*_args: object, **_kwargs: object) -> None:
        nonlocal kill_called
        kill_called = True
        raise AssertionError("os.kill must not run when Linux pidns is unknown")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_liveness, "_local_boot_id", lambda: "11111111-2222-3333-4444-555555555555")

    def no_pidns() -> None:
        return None

    monkeypatch.setattr(_liveness, "_local_pidns", no_pidns)
    monkeypatch.setattr(_liveness, "_pid_identity", fail_probe)
    monkeypatch.setattr(os, "kill", fail_kill)

    owner_obj: dict[str, object] = {
        "host": platform.node(),
        "machine_id": _liveness._local_machine_id(),
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "pidns": None,
        "timens": None,
        "pid": 2147483647,
        "start": 1,
    }
    assert _liveness._probe_owner_liveness(owner_obj) is None
    assert probe_called is False
    assert kill_called is False

    # On non-Linux (e.g. macOS), both pidns=None still proceeds to the PID probe.
    non_linux_probed: list[object] = []

    def _record_probe(pid: int, _start: int | None) -> str:
        non_linux_probed.append(pid)
        return "dead"

    monkeypatch.setattr(sys, "platform", "darwin")
    owner_obj["machine_id"] = _liveness._local_machine_id()
    monkeypatch.setattr(_liveness, "_pid_identity", _record_probe)
    assert _liveness._probe_owner_liveness(owner_obj) is False
    assert non_linux_probed == [2147483647]


def test_interrupt_immediately_after_rename_releases_lock_and_preserves_other_holder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """KeyboardInterrupt immediately after os.rename releases our lock; pre-rename preserves others."""
    lock_path = tmp_path / "c5.lock"
    real_rename = os.rename
    injected = False

    def rename_then_interrupt(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal injected
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if Path(dst) == _held(lock_path) and not injected:
            injected = True
            raise KeyboardInterrupt("simulated interrupt immediately after rename")

    monkeypatch.setattr("os.rename", rename_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        acquire_xflock(lock_path, timeout=0.5)
    monkeypatch.setattr("os.rename", real_rename)

    assert injected is True
    assert not _held(lock_path).exists()
    assert _entries(tmp_path) == []

    retry_lease = acquire_xflock(lock_path, timeout=0.0)
    assert retry_lease.release() is True

    other = acquire_xflock(lock_path, timeout=0.5)
    try:

        def interrupt_before_rename(
            src: os.PathLike[str] | str,
            dst: os.PathLike[str] | str,
            *,
            src_dir_fd: int | None = None,
            dst_dir_fd: int | None = None,
        ) -> None:
            if Path(dst) == _held(lock_path):
                raise KeyboardInterrupt("simulated interrupt before rename")
            real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        monkeypatch.setattr("os.rename", interrupt_before_rename)
        with pytest.raises(KeyboardInterrupt):
            acquire_xflock(lock_path, timeout=0.5)
        monkeypatch.setattr("os.rename", real_rename)

        assert _held(lock_path).is_dir()
        rec = json.loads(_owner_file(lock_path, other.token).read_text(encoding="utf-8"))
        assert rec["token"] == other.token
        assert _in_sidecar(lock_path) == []
    finally:
        assert other.release() is True


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX named pipes only")
def test_fifo_owner_file_respects_zero_timeout_without_blocking(tmp_path: Path) -> None:
    """Named pipe at <lock>/held/owner-<tok>.json or <lock>/retire-<id>.json never blocks."""
    mkfifo: Callable[[Path], None] | None = getattr(os, "mkfifo", None)
    if mkfifo is None:
        pytest.skip("POSIX named pipes only")
    lock_path = tmp_path / "fifo.lock"
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")
    _held(lock_path).mkdir()
    fifo_path = _owner_file(lock_path, _protocol._new_lock_token())
    try:
        mkfifo(fifo_path)
    except OSError as exc:
        if exc.errno in {
            errno.EPERM,
            errno.EOPNOTSUPP,
            getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
            errno.ENOSYS,
        }:
            pytest.skip(f"filesystem does not support named pipes: {exc}")
        raise

    script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from xflock import LockTimeoutError, acquire_xflock\n"
        "p = Path(sys.argv[1])\n"
        "t0 = time.monotonic()\n"
        "try:\n"
        "    acquire_xflock(p, timeout=0.0)\n"
        "except LockTimeoutError:\n"
        "    elapsed = time.monotonic() - t0\n"
        "    assert elapsed < 1.5, f'blocked for {elapsed:.2f}s'\n"
        "else:\n"
        "    raise AssertionError('expected LockTimeoutError on FIFO owner file')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, str(lock_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=3.0,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert stat.S_ISFIFO(os.lstat(fifo_path).st_mode)

    # A FIFO masquerading as retire-<id>.json inside locktmp does not block pruning and is skipped.
    fifo_locktmp = _locktmp(lock_path)
    fifo_retire = fifo_locktmp / f"retire-{_protocol._new_lock_token()}.json"
    mkfifo(fifo_retire)
    old = time.time() - (_protocol._SIDECAR_RETENTION_S + 120.0)
    os.utime(fifo_retire, (old, old))
    t0 = time.monotonic()
    ml._prune_expired_sidecars(lock_path, now_s=time.time())
    assert (time.monotonic() - t0) < 1.5
    assert stat.S_ISFIFO(os.lstat(fifo_retire).st_mode)


def test_relative_lock_path_anchored_across_chdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Relative lock paths anchor at acquisition without resolving final symlinks."""
    sub = tmp_path / "sub"
    sub.mkdir()

    monkeypatch.chdir(tmp_path)
    with xflock("path.lock", timeout=0.5):
        assert _held(tmp_path / "path.lock").is_dir()
        os.chdir(sub)
    assert not _held(tmp_path / "path.lock").exists()
    assert not (sub / "path.lock").exists()

    monkeypatch.chdir(tmp_path)
    lease = acquire_xflock("split.lock", timeout=0.5)
    assert lease.lock_path.is_absolute()
    assert lease.lock_path == Path(os.getcwd()) / "split.lock"
    os.chdir(sub)
    assert lease.release() is True
    assert not _held(tmp_path / "split.lock").exists()

    monkeypatch.chdir(tmp_path)
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    rel_sym = tmp_path / "lock.lnk"
    rel_sym.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(NotADirectoryError):
        acquire_xflock("lock.lnk", timeout=0.0)
    assert rel_sym.is_symlink()

    for bad_rel in (".", "..", "sub/.", "sub/..", "sub/./", "sub/../"):
        with pytest.raises(ValueError, match="invalid lock path name"):
            acquire_xflock(bad_rel, timeout=0.0)
        with pytest.raises(ValueError, match="invalid lock path name"):
            release_xflock(bad_rel, token=_tok("any"))


def _imported_roots(node: ast.AST) -> set[str]:
    """Top-level module names that an import statement names."""
    if isinstance(node, ast.Import):
        return {alias.name.split(".", 1)[0] for alias in node.names}
    if isinstance(node, ast.ImportFrom):
        return {(node.module or "").split(".", 1)[0]}
    return set()


def test_no_function_level_imports_on_lock_paths() -> None:
    """
    A fork while another thread is inside an import leaves the child with an import lock that
    nothing releases, so lock operations must not import. Windows, which has no fork, may.
    """
    windows_only = {"msvcrt", "winreg"}
    for filename, source_path in _xflock_package_sources().items():
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(func):
                lazy = _imported_roots(node) - windows_only
                assert not lazy, f"{filename}:{func.name} imports {sorted(lazy)}"


_NO_LAZY_IMPORT_SCRIPT = """
import os, sys
from pathlib import Path
import xflock
import xflock._fs as _fs

loaded = set(sys.modules)
lock_path = Path(sys.argv[1]) / "x.lock"
held = xflock.acquire_xflock(lock_path)
try:
    xflock.acquire_xflock(lock_path, timeout=0)
except xflock.LockTimeoutError:
    pass
assert held.release()
holder = os.fork()
if holder == 0:
    xflock.acquire_xflock(lock_path)
    os._exit(0)
os.waitpid(holder, 0)
with xflock.xflock(lock_path, timeout=5):  # Reclaims the dead holder's lock.
    pass
print(sorted(set(sys.modules) - loaded))
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
@pytest.mark.parametrize("utf8_at_startup", [True, False])
def test_lock_operations_import_no_module(tmp_path: Path, utf8_at_startup: bool) -> None:
    """
    The standard library must not import lazily on behalf of a lock operation either.

    In a locale without UTF-8, Python starts without the UTF-8 codec. With `-S` it finds no
    package metadata, which `import xflock` would read as UTF-8, as in a vendored copy.
    """
    env = _subproc_env()
    options: list[str] = []
    if not utf8_at_startup:
        env |= {"LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
        options = ["-S"]
    proc = subprocess.run(
        [sys.executable, *options, "-c", _NO_LAZY_IMPORT_SCRIPT, str(tmp_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30.0,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "[]"


_FORK_DURING_CTYPES_IMPORT_SCRIPT = """
import importlib.abc, os, signal, sys, threading, time
from pathlib import Path

importing = threading.Event()

class SlowCtypes(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname == "_ctypes":
            importing.set()
            time.sleep(0.5)
        return None

sys.meta_path.insert(0, SlowCtypes())
import xflock

root = Path(sys.argv[1])
worker = threading.Thread(target=lambda: xflock.acquire_xflock(root / "worker.lock").release())
worker.start()
assert importing.wait(10)
child = os.fork()
if child == 0:
    signal.alarm(5)  # Its default action ends a child that hangs.
    held = xflock.acquire_xflock(root / "child.lock", timeout=1)
    os._exit(0 if held.release() else 1)
worker.join()
print(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
def test_fork_during_the_first_lock_operation_does_not_hang_the_child(tmp_path: Path) -> None:
    """A slow `ctypes` import in one thread must not leave a forked child stuck in `release()`."""
    proc = subprocess.run(
        [sys.executable, "-c", _FORK_DURING_CTYPES_IMPORT_SCRIPT, str(tmp_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=30.0,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "0", proc.stderr
    assert _entries(tmp_path) == []


def test_import_and_xflock_work_without_ctypes(tmp_path: Path) -> None:
    """Importing xflock and acquiring/releasing a lock work when ctypes/_ctypes are unavailable."""
    guarded: list[str] = []
    for filename, source_path in _xflock_package_sources().items():
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        found = [node for node in ast.walk(tree) if "ctypes" in _imported_roots(node)]
        absorbed = [
            node
            for block in tree.body
            if isinstance(block, ast.Try)
            and [ast.unparse(h.type) for h in block.handlers if h.type] == ["ImportError"]
            for node in block.body
            if "ctypes" in _imported_roots(node)
        ]
        assert found == absorbed, f"unguarded ctypes import in {filename}"
        guarded.extend([filename] * len(found))
    assert guarded == ["_fs.py"]

    script = (
        "import importlib.abc, sys\n"
        "from pathlib import Path\n"
        "class _BlockCtypes(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        root = fullname.split('.', 1)[0]\n"
        "        if root in {'ctypes', '_ctypes'}:\n"
        "            raise ModuleNotFoundError(f'blocked {fullname}')\n"
        "        return None\n"
        "sys.meta_path.insert(0, _BlockCtypes())\n"
        "sys.modules['ctypes'] = None\n"
        "sys.modules['_ctypes'] = None\n"
        "import xflock\n"
        "root = Path(sys.argv[1])\n"
        "lock_p = root / 'noctypes.lock'\n"
        "with xflock.xflock(lock_p, timeout=0.5):\n"
        "    assert (lock_p / 'held').is_dir()\n"
        "assert not (lock_p / 'held').exists()\n"
        "assert [p.name for p in lock_p.iterdir()] == ['.xflock-f02']\n"
        "assert [p.name for p in root.iterdir()] == ['noctypes.lock']\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=10.0,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_non_self_release_propagates_oserror_on_unwritable_parent_or_erofs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """release_xflock propagates OSError on unwritable parent/EROFS and preserves lock."""
    geteuid = getattr(os, "geteuid", None)
    if sys.platform != "win32" and (geteuid is None or geteuid() != 0):
        ro_parent = tmp_path / "ro_parent"
        ro_lock = ro_parent / "ro.lock"
        owner_p = _write_owner_record(ro_lock, _dead_owner_record(_tok("ro-parent-tok")))
        ro_lock.chmod(0o555)
        ro_parent.chmod(0o555)
        try:
            with pytest.raises(OSError):
                _operator_release(ro_lock)
            assert owner_p.is_file()
        finally:
            ro_parent.chmod(0o755)
            ro_lock.chmod(0o755)
        assert _operator_release(ro_lock) is True
        assert not _held(ro_lock).exists()

    lock_path = tmp_path / "erofs.lock"
    owner_p = _write_owner_record(lock_path, _dead_owner_record(_tok("erofs-tok")))
    real_rename = os.rename

    def fail_retire_rename(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst).name.startswith("retire-"):
            raise OSError(errno.EROFS, "Read-only file system")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", fail_retire_rename)
    with pytest.raises(OSError) as exc_info:
        _operator_release(lock_path)
    monkeypatch.setattr("os.rename", real_rename)
    assert exc_info.value.errno == errno.EROFS
    assert owner_p.is_file()
    assert _in_sidecar(lock_path) == []
    assert _operator_release(lock_path) is True


def _spawn_exited_lock_holder(lock_path: Path) -> tuple[str, int, int]:
    """Acquire `lock_path` in a child subprocess that exits without releasing, returning (token, dev, ino)."""
    script = (
        "import json, os, sys\n"
        "from xflock import acquire_xflock\n"
        "lease = acquire_xflock(sys.argv[1], timeout=5.0)\n"
        "st = os.lstat(lease.lock_path)\n"
        "print(json.dumps({'token': lease.token, 'dev': st.st_dev, 'ino': st.st_ino}), flush=True)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, str(lock_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=15.0,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    info = json.loads(proc.stdout.strip())
    return str(info["token"]), int(info["dev"]), int(info["ino"])


def test_delayed_self_release_with_subprocess_cannot_delete_successor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Delayed owner release paused before retire rename cannot displace a successor."""
    lock_path = tmp_path / "d1.lock"
    h1 = acquire_xflock(lock_path, timeout=0.5)
    assert h1.token is not None

    real_rename = os.rename
    owner_tid: list[int | None] = [None]
    paused = threading.Event()
    resume = threading.Event()
    owner_results: list[bool] = []
    owner_errors: list[BaseException] = []

    def pause_owner_release_rename(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst).name.startswith("retire-") and threading.get_ident() == owner_tid[0]:
            paused.set()
            assert resume.wait(timeout=10.0)
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def run_owner_release() -> None:
        owner_tid[0] = threading.get_ident()
        try:
            owner_results.append(h1.release())
        except BaseException as exc:
            owner_errors.append(exc)

    monkeypatch.setattr("os.rename", pause_owner_release_rename)
    t_owner = threading.Thread(target=run_owner_release)
    t_owner.start()
    h2: XfLock | None = None
    try:
        assert paused.wait(timeout=5.0)

        # A real subprocess releases the exact same token.
        sub_script = (
            "import sys\n"
            "from pathlib import Path\n"
            "from xflock.locking import _release_checked\n"
            "ok = _release_checked(Path(sys.argv[1]), token=sys.argv[2])\n"
            "assert ok is True, f'expected True, got {ok}'\n"
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                sub_script,
                str(lock_path),
                h1.token,
            ],
            env=_subproc_env(),
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

        # Acquire a new live successor handle h2 at lock_path.
        h2 = acquire_xflock(lock_path, timeout=0.0)
        assert h2.token != h1.token

        # Resume owner's delayed release: MUST return False and leave h2 intact!
        resume.set()
        t_owner.join(timeout=5.0)
        assert not t_owner.is_alive()
        assert not owner_errors
        assert owner_results == [False]

        assert lock_path.is_dir()
        rec = json.loads(_owner_file(lock_path, h2.token).read_text(encoding="utf-8"))
        assert rec["token"] == h2.token
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
        assert h2.release() is True
        h2 = None
    finally:
        resume.set()
        t_owner.join(timeout=5.0)
        monkeypatch.setattr("os.rename", real_rename)
        if h2 is not None:
            h2.release()


def test_mixed_case_volume_lock_name_alias_interoperates(tmp_path: Path) -> None:
    """On case-insensitive volumes, uppercase and lowercase lock path spellings interoperate."""
    probe_lo = tmp_path / "case_probe_lo"
    probe_lo.write_text("x", encoding="utf-8")
    is_case_insensitive = (tmp_path / "CASE_PROBE_LO").exists()
    probe_lo.unlink()
    if not is_case_insensitive:
        pytest.skip("requires a case-insensitive filesystem")

    lower_lock = tmp_path / "record.lock"
    upper_lock = tmp_path / "RECORD.LOCK"
    lease = acquire_xflock(lower_lock, timeout=0.5)
    try:
        insp = ml._inspect_lock_path(upper_lock)
        assert insp.kind == "valid"
        assert insp.token == lease.token
        with pytest.raises(LockTimeoutError) as exc_info:
            acquire_xflock(upper_lock, timeout=0.0)
        assert exc_info.value.holder_token == lease.token
    finally:
        assert lease.release() is True

    dead_tok, _dev, _ino = _spawn_exited_lock_holder(lower_lock)
    assert dead_tok
    reclaimed = acquire_xflock(upper_lock, timeout=0.0)
    assert reclaimed.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("code", [errno.EIO, errno.ETIMEDOUT])
@pytest.mark.parametrize("stage_stays_visible", [False, True])
def test_publish_that_ran_and_reported_an_io_error_is_adopted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int, stage_stays_visible: bool
) -> None:
    """
    An error of the publish rename does not tell whether it ran. If it ran, the acquirer finds its
    own record at the lock path. If not, it waits like any other waiter, and the holder keeps the
    lock. A network client can go on showing a stage that is gone.
    """
    lock_path = tmp_path / "d5.lock"
    if stage_stays_visible:
        _client_still_shows_the_published_stage(monkeypatch, lock_path, "lasting")
    real_rename = os.rename
    runs = True

    def rename_then_error(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) != _held(lock_path):
            return real_rename(src, dst, *args, **kwargs)
        if runs:
            real_rename(src, dst, *args, **kwargs)
        raise OSError(code, os.strerror(code), str(src))

    monkeypatch.setattr("os.rename", rename_then_error)
    lease = acquire_xflock(lock_path, timeout=0.5)
    assert _only_owner_file(lock_path) == _owner_file(lock_path, lease.token)

    runs = False
    with pytest.raises(LockTimeoutError, match=re.escape(os.strerror(code))) as exc_info:
        acquire_xflock(lock_path, timeout=0.05, poll_interval=0.01)
    assert exc_info.value.holder_token == lease.token
    monkeypatch.undo()
    assert _in_sidecar(lock_path) == []
    assert lease.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("reclaim_dead", [False, True])
def test_pruner_preserves_unrelated_entries(tmp_path: Path, reclaim_dead: bool) -> None:
    """The pruner removes expired sidecars, but never another name or foreign JSON."""
    lock_path = tmp_path / "data.lock"
    locktmp = _locktmp(lock_path)
    locktmp.mkdir()
    (locktmp / ".xflock-f02").write_bytes(b"")
    old_mtime = time.time() - 10_000.0

    # 1. Sibling outside <lock>/: intact.
    sibling_report = tmp_path / ".data.lock.stage-report"
    sibling_tok = _protocol._new_lock_token()
    sibling_payload = _dead_owner_record(sibling_tok, pid=os.getpid(), start=None)
    sibling_file = _write_flat_record(sibling_report, sibling_payload)
    os.utime(sibling_report, (old_mtime, old_mtime))

    # 2. Non-generated name inside <lock>/ -> intact.
    inner_report = locktmp / "stage-report"
    inner_file = _write_flat_record(inner_report, sibling_payload)
    os.utime(inner_report, (old_mtime, old_mtime))

    # 3. Generated stage-<id>/ with non-lock foreign JSON inside <lock>/ -> intact.
    foreign_tok = _protocol._new_lock_token()
    foreign_stage = locktmp / f"stage-{foreign_tok}"
    foreign_stage_file = _write_flat_record(
        foreign_stage,
        {"not_a_lock": True},
        filename=f"{LOCK_OWNER_FILE_PREFIX}{foreign_tok}.json",
    )
    os.utime(foreign_stage, (old_mtime, old_mtime))

    # 4. Expired stage-<id>/, retire-<id>.json, and .init-<tok> -> pruned.
    expired_tok = _protocol._new_lock_token()
    expired_stage_dir = locktmp / f"stage-{expired_tok}"
    expired_stage_file = _write_flat_record(expired_stage_dir, _dead_owner_record(expired_tok))
    os.utime(expired_stage_dir, (old_mtime, old_mtime))

    retired_tok = _protocol._new_lock_token()
    expired_retire = locktmp / f"retire-{_protocol._new_lock_token()}.json"
    expired_retire.write_text(json.dumps(_dead_owner_record(retired_tok)), encoding="utf-8")
    os.utime(expired_retire, (old_mtime, old_mtime))

    expired_init = locktmp / f".init-{_protocol._new_lock_token()}"
    expired_init.write_bytes(b"")
    os.utime(expired_init, (old_mtime, old_mtime))

    with xflock(lock_path, timeout=0.5, reclaim_dead=reclaim_dead):
        assert _held(lock_path).is_dir()

    # Prune with future `now_s` so POSIX `max(mtime, ctime)` ages past retention for retire files.
    ml._prune_expired_sidecars(lock_path, now_s=time.time() + 10_000.0)

    for preserved_file in (sibling_file, inner_file, foreign_stage_file):
        assert preserved_file.is_file()
    assert not expired_stage_file.exists()
    assert not expired_retire.exists()
    assert not expired_init.exists()
    assert (locktmp / ".xflock-f02").is_file()

    # 5. Cleanup re-verification (_remove_verified_cleanup_dir) refuses foreign JSON, cleans valid records.
    clean_bad_tok = _protocol._new_lock_token()
    clean_bad = locktmp / f"clean-{clean_bad_tok}"
    clean_bad_file = _write_flat_record(
        clean_bad,
        {"not_a_lock": True},
        filename=f"{LOCK_OWNER_FILE_PREFIX}{clean_bad_tok}.json",
    )
    assert ml._remove_verified_cleanup_dir(clean_bad, suffix_token=clean_bad_tok) is False
    assert clean_bad_file.is_file()


def test_readme_read_modify_write_example_preserves_state_on_read_io_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The README lock example keeps existing state: read errors propagate, fields survive."""
    readme_text = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    marker = "# Portable cross-process lock:"
    split_marker = "# Split acquire/release"
    assert marker in readme_text and split_marker in readme_text
    block_start = readme_text.rindex("```python\n", 0, readme_text.index(marker))
    block_end = readme_text.index("```\n", readme_text.index(split_marker))
    snippet = readme_text[block_start + len("```python\n") : block_end]
    assert "exists()" not in snippet, "README example must use except FileNotFoundError"

    monkeypatch.chdir(tmp_path)
    counter_path = tmp_path / "state" / "counter.json"
    counter_path.parent.mkdir(parents=True)
    initial_bytes = b'{"count": 41, "preserved": true}'
    counter_path.write_bytes(initial_bytes)

    real_read_text = Path.read_text
    for fail_on_read in (1, 2):
        for err in (
            OSError(errno.EIO, "simulated EIO reading state"),
            PermissionError(errno.EACCES, "simulated EACCES reading state"),
        ):
            reads: list[int] = []

            def fail_read(
                self: Path,
                *args: Any,
                _err: BaseException = err,
                _nth: int = fail_on_read,
                _reads: list[int] = reads,
                **kwargs: Any,
            ) -> str:
                if self.resolve() == counter_path.resolve():
                    _reads.append(1)
                    if len(_reads) == _nth:
                        raise _err
                return real_read_text(self, *args, **kwargs)

            counter_path.write_bytes(initial_bytes)
            monkeypatch.setattr(Path, "read_text", fail_read)
            with pytest.raises(OSError):
                exec(compile(snippet, "README.md", "exec"), {})
            monkeypatch.setattr(Path, "read_text", real_read_text)
            assert len(reads) == fail_on_read
            expected = {"count": 41 + fail_on_read - 1, "preserved": True}
            assert json.loads(counter_path.read_text(encoding="utf-8")) == expected
            assert _entries(counter_path.parent) == [counter_path]

    # The whole block, run against existing state, keeps unrelated fields in both halves.
    counter_path.write_bytes(initial_bytes)
    exec(compile(snippet, "README.md", "exec"), {})
    assert json.loads(counter_path.read_text(encoding="utf-8")) == {"count": 43, "preserved": True}
    assert _entries(counter_path.parent) == [counter_path]


def test_locktmp_stays_and_must_be_a_directory(tmp_path: Path) -> None:
    """Nothing removes `<lock>/` or `.xflock-f02`. A symlink or file at `<lock>` or `held` is refused."""
    lock_path = tmp_path / "kept.lock"

    held = acquire_xflock(lock_path, timeout=0.5)
    first = os.lstat(lock_path)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    ml._prune_expired_sidecars(lock_path, now_s=time.time() + 10_000)
    assert held.release() is True
    assert list(tmp_path.iterdir()) == [lock_path]
    assert [p.name for p in lock_path.iterdir()] == [".xflock-f02"]
    assert os.path.samestat(os.lstat(lock_path), first)
    assert clean_xflock(lock_path) is True
    assert not lock_path.exists()

    victim = tmp_path / "victim_dir"
    victim.mkdir()
    (victim / ".xflock-f02").write_bytes(b"")
    sentinel = victim / "precious.txt"
    sentinel.write_text("keep", encoding="utf-8")
    lock_path.symlink_to(victim, target_is_directory=True)
    with pytest.raises(NotADirectoryError):
        acquire_xflock(lock_path, timeout=0.5)
    assert lock_path.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "keep"
    with pytest.raises(NotADirectoryError):
        release_xflock(lock_path, token=_protocol._new_lock_token())
    lock_path.unlink()

    lock_path.write_text("not a dir", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        acquire_xflock(lock_path, timeout=0.5)
    assert lock_path.read_text(encoding="utf-8") == "not a dir"
    lock_path.unlink()


def test_locktmp_deleted_by_hand_is_made_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    If an idle container is removed mid-acquire, acquire recreates it; if `.xflock-f02` is
    removed externally while held, release still succeeds without requiring `.xflock-f02`.
    """
    lock_path = tmp_path / "x.lock"
    real_ensure = ml._ensure_container_dir
    left = [1]

    def deleted_after_ensure(path: Path, **kwargs: Any) -> Path:
        container: Path = real_ensure(path, **kwargs)
        if left[0] > 0:
            left[0] -= 1
            shutil.rmtree(container)
        return container

    monkeypatch.setattr(ml, "_ensure_container_dir", deleted_after_ensure)
    held = acquire_xflock(lock_path, timeout=0.5)
    assert left == [0]
    # Deleting `.xflock-f02` externally must never trap a live holder's release!
    (lock_path / ".xflock-f02").unlink()
    assert held.release() is True
    assert not _held(lock_path).exists()
    # Next acquire re-initializes the empty container cleanly.
    held2 = acquire_xflock(lock_path, timeout=0.5)
    assert (lock_path / ".xflock-f02").is_file()
    assert held2.release() is True
    assert _entries(tmp_path) == []


def test_xflock_context_propagates_release_oserror_and_preserves_body_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """xflock() propagates release OSError on normal exit, preserves body exceptions."""
    lock_path = tmp_path / "g2.lock"
    real_rename = os.rename

    # 1. Normal exit + single-shot EIO on retirement rename -> OSError propagates (no silent stranded lock).
    eio_once = [False]

    def fail_retire_eio(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if (
            Path(src).parent == _held(lock_path)
            and Path(dst).name.startswith("retire-")
            and not eio_once[0]
        ):
            eio_once[0] = True
            raise OSError(errno.EIO, "Input/output error")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    captured_token = [""]
    monkeypatch.setattr("os.rename", fail_retire_eio)
    with pytest.raises(OSError) as normal_exc, xflock(lock_path, timeout=0.5) as normal_lease:
        captured_token[0] = normal_lease.token
        assert _held(lock_path).is_dir()
    monkeypatch.setattr("os.rename", real_rename)

    assert normal_exc.value.errno == errno.EIO
    # The error names the lock and the token, and says how to release it.
    release_by_token = f"release_xflock({str(lock_path)!r}, token={captured_token[0]!r})"
    assert [release_by_token in note for note in getattr(normal_exc.value, "__notes__", [])] == [
        True
    ]
    assert eio_once[0] is True
    assert _held(lock_path).is_dir()
    assert _operator_release(lock_path) is True
    assert not _held(lock_path).exists()

    # 2. Normal exit + a container that somebody made read-only (POSIX non-root) -> the error says
    #    which rule is broken, and the lock stays held until the container is writable again.
    ro_lock = tmp_path / "g2_ro.lock"
    geteuid = getattr(os, "geteuid", None)
    if os.name == "posix" and (geteuid is None or geteuid() != 0):
        try:
            with (
                pytest.raises(PermissionError, match="must run as the same user"),
                xflock(ro_lock, timeout=0.5) as ro_lease,
            ):
                ro_lock.chmod(0o555)
            assert ml._inspect_lock_path(ro_lock).token == ro_lease.token
        finally:
            ro_lock.chmod(0o755)
        assert _operator_release(ro_lock) is True
        assert not _held(ro_lock).exists()

    # 3. Body raises RuntimeError("boom") + retirement rename fails with EIO -> body exception
    #    preserved, warning logged, AND recovery note attached via __notes__ (Review Q6).
    eio_once[0] = False
    monkeypatch.setattr("os.rename", fail_retire_eio)
    with (
        caplog.at_level(logging.WARNING, logger="xflock.locking"),
        pytest.raises(RuntimeError, match="boom") as body_exc_info,
        xflock(lock_path, timeout=0.5) as held_lease,
    ):
        captured_token[0] = held_lease.token
        raise RuntimeError("boom")
    monkeypatch.setattr("os.rename", real_rename)

    assert eio_once[0] is True
    assert any(
        "Failed to release directory lock" in rec.getMessage()
        and str(lock_path) in rec.getMessage()
        for rec in caplog.records
    )
    notes = getattr(body_exc_info.value, "__notes__", [])
    assert any(
        str(lock_path) in note and captured_token[0] in note and "release_xflock(" in note
        for note in notes
    ), notes
    assert _held(lock_path).is_dir()
    assert _operator_release(lock_path) is True
    assert not _held(lock_path).exists()

    # 4. Split acquire_xflock() / lock.release() allows exact-owner retry after transient release OSError.
    lease = acquire_xflock(lock_path, timeout=0.5)
    eio_once[0] = False
    monkeypatch.setattr("os.rename", fail_retire_eio)
    with pytest.raises(OSError) as split_exc:
        lease.release()
    monkeypatch.setattr("os.rename", real_rename)
    assert split_exc.value.errno == errno.EIO
    assert _held(lock_path).is_dir()
    assert lease.release() is True
    assert _entries(tmp_path) == []


#
# ---- Fork contract, lost locks, and release semantics ----

_FORK_CONTEND_SCRIPT = (
    "import sys\n"
    "from xflock import LockTimeoutError, acquire_xflock\n"
    "try:\n"
    "    acquire_xflock(sys.argv[1], timeout=0).release()\n"
    "    print('acquired')\n"
    "except LockTimeoutError:\n"
    "    print('timeout')\n"
)

_FORK_UNWIND_SCRIPT = (
    "import os, subprocess, sys\n"
    "from pathlib import Path\n"
    "from xflock import xflock\n"
    "import xflock.locking as ml\n"
    "lock, mode, contend = Path(sys.argv[1]), sys.argv[2], sys.argv[3]\n"
    "def contender() -> str:\n"
    "    return subprocess.run([sys.executable, '-c', contend, str(lock)],\n"
    "                          capture_output=True, text=True, check=True).stdout.strip()\n"
    "def body() -> str:\n"
    "    with xflock(lock) as lease:\n"
    "        sys.stdout.flush()\n"
    "        pid = os.fork()\n"
    "        if pid == 0:\n"
    "            if mode == 'return':\n"
    "                return 'child'\n"
    "            if mode == 'raise':\n"
    "                raise RuntimeError('child unwinds')\n"
    "            if mode == 'exit':\n"
    "                sys.exit(0)\n"
    "            try:\n"
    "                lease.release()\n"
    "            except ml.LockWrongProcessError as exc:\n"
    "                os._exit(0 if 'forked child' in str(exc) else 5)\n"
    "            os._exit(6)\n"
    "        _, status = os.waitpid(pid, 0)\n"
    "        print('child_exit', os.waitstatus_to_exitcode(status), flush=True)\n"
    "        print('during', contender(), flush=True)\n"
    "    print('after', contender(), flush=True)\n"
    "    return 'parent'\n"
    "try:\n"
    "    who = body()\n"
    "except RuntimeError:\n"
    "    who = 'child'\n"
    "if who == 'child':\n"
    "    os._exit(0)\n"
)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
@pytest.mark.parametrize("mode", ["return", "raise", "exit", "release"])
def test_forked_child_never_releases_parents_lock(tmp_path: Path, mode: str) -> None:
    """A forked child that unwinds `with xflock()` or calls `release()` keeps the parent's lock."""
    lock_path = tmp_path / "fork.lock"
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            _FORK_UNWIND_SCRIPT,
            str(lock_path),
            mode,
            _FORK_CONTEND_SCRIPT,
        ],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=60.0,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    lines = proc.stdout.split("\n")
    assert "child_exit 0" in lines, proc.stdout
    assert "during timeout" in lines, proc.stdout
    assert "after acquired" in lines, proc.stdout
    assert _entries(tmp_path) == []


_FORK_DURING_RELEASE_SCRIPT = (
    "import faulthandler, os, sys, threading\n"
    "from pathlib import Path\n"
    "import xflock.locking as ml\n"
    "lock = Path(sys.argv[1])\n"
    "in_release, resume = threading.Event(), threading.Event()\n"
    "real_unlink = ml._unlink_retire_receipt\n"
    "def slow_unlink(locktmp, retire_name):\n"
    "    if threading.current_thread().name == 'releaser':\n"
    "        in_release.set()\n"
    "        resume.wait(30)\n"
    "    return real_unlink(locktmp, retire_name)\n"
    "ml._unlink_retire_receipt = slow_unlink\n"
    "held = ml.acquire_xflock(lock, timeout=5)\n"
    "releaser = threading.Thread(target=held.release, name='releaser')\n"
    "releaser.start()\n"
    "assert in_release.wait(10)\n"
    "sys.stdout.flush()\n"
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    faulthandler.dump_traceback_later(20, exit=True)\n"
    "    child = ml.acquire_xflock(lock, timeout=10)\n"
    "    os._exit(0 if child.release() else 4)\n"
    "_, status = os.waitpid(pid, 0)\n"
    "resume.set()\n"
    "releaser.join(10)\n"
    "print('child_exit', os.waitstatus_to_exitcode(status), flush=True)\n"
)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
def test_child_forked_during_another_threads_release_can_release(tmp_path: Path) -> None:
    """In-process release locks are reset in a forked child, so the child's own release never hangs."""
    lock_path = tmp_path / "fork_release.lock"
    proc = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", _FORK_DURING_RELEASE_SCRIPT, str(lock_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=60.0,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "child_exit 0" in proc.stdout.split("\n"), f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert not _held(lock_path).exists()


def test_split_release_refuses_other_process_and_requires_token(tmp_path: Path) -> None:
    """`XfLock.release()` runs only in the acquiring process; `release_xflock()` needs a token."""
    lock_path = tmp_path / "split.lock"
    lease = acquire_xflock(lock_path)
    try:
        foreign = XfLock(lease.lock_path, lease.token, _owner_pid=os.getpid() + 1)
        with pytest.raises(ml.LockWrongProcessError, match="forked child never owns") as wrong_exc:
            foreign.release()
        assert wrong_exc.value.lock_path == lease.lock_path
        assert wrong_exc.value.token == lease.token
        assert wrong_exc.value.owner_pid == os.getpid() + 1
        assert wrong_exc.value.current_pid == os.getpid()
        assert lock_path.is_dir()

        untyped_release = cast(Any, release_xflock)
        with pytest.raises(TypeError):
            untyped_release(lock_path)
        for bad_token in ("", "abc_DEF-123", "../x", 123):
            with pytest.raises(ValueError, match="invalid lock token"):
                untyped_release(lock_path, token=bad_token)
        # A failed acquire followed by a release can no longer break the holder's lock:
        # the caller has no token for it, and any other token releases nothing.
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
        assert release_xflock(lock_path, token=_protocol._new_lock_token()) is False
        assert lock_path.is_dir()
    finally:
        assert lease.release() is True


def test_lost_lock_raises_on_normal_exit_and_warns_after_body_exception(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A lock released or reclaimed under a live `with` block is reported, never silently dropped."""
    lock_path = tmp_path / "lost.lock"
    leases: list[XfLock] = []
    successors: list[XfLock] = []
    with pytest.raises(LockLostError) as exc_info:
        with xflock(lock_path) as lease:
            leases.append(lease)
            assert _operator_release(lock_path) is True
            successors.append(acquire_xflock(lock_path, timeout=0.0))
    assert exc_info.value.lock_path == lock_path
    assert exc_info.value.token == leases[0].token
    assert "may not have been exclusive" in str(exc_info.value)
    rec = json.loads(_owner_file(lock_path, successors[0].token).read_text(encoding="utf-8"))
    assert rec["token"] == successors[0].token
    assert successors[0].release() is True

    with (
        caplog.at_level(logging.WARNING, logger="xflock.locking"),
        pytest.raises(ValueError, match="body failed"),
    ):
        with xflock(lock_path):
            assert _operator_release(lock_path) is True
            raise ValueError("body failed")
    assert any("no longer held" in rec.getMessage() for rec in caplog.records)
    assert not _held(lock_path).exists()


#
# ---- Strict record validation ----


def test_non_generated_token_is_unexpected_and_fails_closed(
    tmp_path: Path,
) -> None:
    """The generated token grammar is normative for both filenames and JSON bodies."""
    # Non-generated token in filename fails the owner-<TOKEN>.json entry regex.
    lock_a = tmp_path / "grammar_name.lock"
    _write_owner_record(
        lock_a,
        _dead_owner_record("abc_DEF-123"),
        filename="owner-abc_DEF-123.json",
    )
    with pytest.raises(LockTimeoutError, match="unexpected entry"):
        acquire_xflock(lock_a, timeout=0.0)
    assert lock_a.is_dir()
    assert _in_sidecar(lock_a) == []

    # Valid filename with non-generated token inside JSON body fails with "unreadable".
    lock_b = tmp_path / "grammar_body.lock"
    _write_owner_record(lock_b, _dead_owner_record("abc_DEF-123"))
    with pytest.raises(LockTimeoutError, match="unreadable owner-"):
        acquire_xflock(lock_b, timeout=0.0)
    assert lock_b.is_dir()
    assert _in_sidecar(lock_b) == []


def test_reserved_and_unsafe_lock_names_are_rejected_at_acquisition(tmp_path: Path) -> None:
    """Every form of the lock name rule, through both functions that take a path."""
    names = [
        "x" * 129,
        "my index.lock",
        "host:port.lock",
        "\u00e9.lock",
        "bad\udcff.lock",
        "index.lock\n",
        ".",
        "..",
        "...",
        ".foo.",
        "-x.lock",
        "-app.lock",
        "trailing.",
        "NUL",
        "NUL.lock",
        "con.lock",
        "COM1.lock",
    ]
    if sys.platform != "win32":  # On Windows a backslash separates path components.
        names.append("back\\slash.lock")
    for name in names:
        raw_path = f"{tmp_path}{os.sep}{name}"
        with pytest.raises(ValueError, match="invalid lock path name.* 1 to 128 ASCII letters"):
            acquire_xflock(raw_path, timeout=0.0)
        with pytest.raises(ValueError, match="invalid lock path name"):
            release_xflock(raw_path, token=_protocol._new_lock_token())
    assert _entries(tmp_path) == []
    for valid_name in (
        "x" * 128,
        "_My-app_2..lock",
        "COM0.lock",
        "locktmp",
        ".locktmp",
        "foo.locktmp",
        ".app.lock.locktmp",
        ".xflock",
        ".app.lock",
        ".cache.lock",
        ".NUL",
        ".con.lock",
        "..a",
        ".a-b_c",
    ):
        with xflock(tmp_path / valid_name, fsync=False):
            pass

    dot_lock = tmp_path / ".app.lock"
    held = acquire_xflock(dot_lock, timeout=1.0, fsync=False)
    try:
        assert (_held(dot_lock) / _protocol._owner_filename(held.token)).is_file()
        assert (dot_lock / ".xflock-f02").is_file()
        with pytest.raises(LockTimeoutError) as exc_info:
            acquire_xflock(dot_lock, timeout=0.0, fsync=False)
        assert exc_info.value.holder_state == "running"
        assert exc_info.value.holder_token == held.token
    finally:
        assert held.release() is True
    assert not _held(dot_lock).exists()
    assert [p.name for p in dot_lock.iterdir()] == [".xflock-f02"]
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission semantics")
def test_posix_permission_errors_name_the_cross_user_precondition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    `EACCES` and `EPERM` name the rule for shared locks: at once if this user cannot write the
    container directory, otherwise in the timeout error.
    """
    lock_path = tmp_path / "perm.lock"
    real_mkdir, real_rename, real_access = os.mkdir, os.rename, os.access

    def deny_stage_mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path).name.startswith("stage-"):
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        real_mkdir(path, *args, **kwargs)

    monkeypatch.setattr("os.mkdir", deny_stage_mkdir)
    with pytest.raises(PermissionError, match="same user") as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    assert exc_info.value.errno == errno.EACCES
    monkeypatch.setattr("os.mkdir", real_mkdir)

    def deny_commit(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path):
            raise PermissionError(errno.EPERM, "Operation not permitted", str(src))
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", deny_commit)
    with pytest.raises(LockTimeoutError, match=r"was refused with .*same user") as timeout_info:
        acquire_xflock(lock_path, timeout=0.05, poll_interval=0.01)
    assert timeout_info.value.holder_state == "contended"

    seen_effective_ids: list[bool] = []

    def read_only_container(path: Any, mode: int, **kwargs: Any) -> bool:
        if Path(path) == lock_path:
            seen_effective_ids.append(bool(kwargs.get("effective_ids", False)))
            return False
        return real_access(path, mode, **kwargs)

    monkeypatch.setattr("os.access", read_only_container)
    with pytest.raises(PermissionError, match=r"cannot publish lock .*same user"):
        acquire_xflock(lock_path, timeout=30.0)
    assert seen_effective_ids == [real_access in os.supports_effective_ids]
    monkeypatch.undo()
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("code", [errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)])
def test_publish_on_a_full_disk_fails_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """Waiting does not make room, so the caller gets the error of the file system."""
    lock_path = tmp_path / "full.lock"
    real_rename = os.rename

    def full(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path):
            raise OSError(code, os.strerror(code), str(src))
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", full)
    began = time.monotonic()
    with pytest.raises(OSError) as exc_info:
        acquire_xflock(lock_path, timeout=30.0)
    assert exc_info.value.errno == code
    assert time.monotonic() - began < 10.0
    monkeypatch.undo()
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
@pytest.mark.parametrize(
    "code", [errno.ENOENT, errno.EIO, errno.EACCES, errno.EPERM, errno.EBUSY, errno.EINVAL]
)
def test_a_refused_publish_waits_whatever_its_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """
    While its stage is in place, an acquirer does not hold the lock. It tries again until its
    deadline, and the timeout error names the refusal.
    """
    lock_path = tmp_path / "refused.lock"
    real_rename = os.rename
    refusals = [6.0]

    def rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path) and refusals[0] > 0:
            refusals[0] -= 1
            raise OSError(code, os.strerror(code), str(src))
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", rename)
    lease = acquire_xflock(lock_path, timeout=30.0, poll_interval=0.01)
    assert refusals == [0]
    assert lease.release() is True

    refusals[0] = float("inf")
    with pytest.raises(LockTimeoutError, match=re.escape(os.strerror(code))) as exc_info:
        acquire_xflock(lock_path, timeout=0.05, poll_interval=0.01)
    assert exc_info.value.holder_state == "contended"
    monkeypatch.undo()
    assert _entries(tmp_path) == []


def test_contention_polling_is_jittered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Waiters sleep between 0.5x and 1.5x of `poll_interval` so they do not poll in phase."""
    lock_path = tmp_path / "jitter.lock"
    sleeps: list[float] = []

    class _StopPolling(Exception):
        pass

    def record_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) >= 12:
            raise _StopPolling

    holder = acquire_xflock(lock_path)
    try:
        monkeypatch.setattr(ml.time, "sleep", record_sleep)
        with pytest.raises(_StopPolling):
            acquire_xflock(lock_path, timeout=60.0, poll_interval=0.1)
    finally:
        monkeypatch.undo()
        assert holder.release() is True
    assert len(sleeps) == 12
    assert all(0.05 - 1e-9 <= s <= 0.15 + 1e-9 for s in sleeps), sleeps
    assert len({round(s, 6) for s in sleeps}) > 1
    assert _entries(tmp_path) == []


#
# ---- Ambiguous commit recovery matrix ----

_RenameMode = (
    str  # ok, lost_reply, pruned, eio_after, eio_before, interrupt_after, interrupt_before
)
_RecordFault = str  # none, enoent_once, eio_once, estale_once, enoent_always

# (rename mode, record fault after the commit, lock held by another process, expected outcome).
# Outcomes: "acquired"; "timeout" (the other holder is intact); "<Error>:absent" (raised,
# nothing left behind).
_COMMIT_RECOVERY_CASES: list[tuple[_RenameMode, _RecordFault, bool, str]] = [
    ("ok", "none", False, "acquired"),
    ("lost_reply", "none", False, "acquired"),
    ("pruned", "none", False, "acquired"),
    ("eio_after", "none", False, "acquired"),
    ("eio_after", "enoent_once", False, "acquired"),
    ("eio_after", "eio_once", False, "acquired"),
    ("eio_after", "estale_once", False, "acquired"),
    ("eio_after", "enoent_always", False, "acquired"),
    ("eio_before", "none", False, "acquired"),
    ("interrupt_after", "none", False, "KeyboardInterrupt:absent"),
    ("interrupt_before", "none", False, "KeyboardInterrupt:absent"),
    ("ok", "none", True, "timeout"),
    ("pruned", "none", True, "timeout"),
    ("pruned", "enoent_once", True, "timeout"),
]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX pinned-handle record reads")
@pytest.mark.parametrize(
    ("rename_mode", "record_fault", "contended", "expected"), _COMMIT_RECOVERY_CASES
)
def test_ambiguous_commit_recovery_matrix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rename_mode: _RenameMode,
    record_fault: _RecordFault,
    contended: bool,
    expected: str,
) -> None:
    """Every ambiguous commit ends in a lease or a clean failure."""
    lock_path = tmp_path / "commit.lock"
    holder = acquire_xflock(lock_path) if contended else None
    real_rename = os.rename
    real_open = os.open
    renamed: list[bool] = []
    faults_fired: list[str] = []
    armed = [False]

    def faulty_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) != _held(lock_path) or renamed:
            return real_rename(src, dst, *args, **kwargs)
        renamed.append(True)
        if rename_mode == "pruned":
            ml._remove_flat_dir(Path(src))
            return real_rename(src, dst, *args, **kwargs)
        if rename_mode.endswith("_before"):
            raise (
                KeyboardInterrupt
                if rename_mode.startswith("interrupt")
                else OSError(errno.EIO, "simulated I/O error before commit")
            )
        real_rename(src, dst, *args, **kwargs)
        armed[0] = True
        if rename_mode == "lost_reply":
            raise FileNotFoundError(errno.ENOENT, "simulated lost RENAME reply")
        if rename_mode == "eio_after":
            raise OSError(errno.EIO, "simulated I/O error after commit")
        if rename_mode == "interrupt_after":
            raise KeyboardInterrupt

    def faulty_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        p = Path(path)
        if (
            armed[0]
            and p.parent == _held(lock_path)
            and p.name.startswith(LOCK_OWNER_FILE_PREFIX)
            and record_fault != "none"
            and (record_fault == "enoent_always" or not faults_fired)
        ):
            faults_fired.append(record_fault)
            code = {"eio_once": errno.EIO, "estale_once": errno.ESTALE}.get(
                record_fault, errno.ENOENT
            )
            raise OSError(code, os.strerror(code), str(p))
        return real_open(path, flags, mode, dir_fd=dir_fd)

    if rename_mode == "pruned":
        armed[0] = True
    monkeypatch.setattr("os.rename", faulty_rename)
    monkeypatch.setattr("os.open", faulty_open)
    lease: XfLock | None = None
    raised: BaseException | None = None
    try:
        lease = acquire_xflock(lock_path, timeout=0.5, poll_interval=0.01)
    except (OSError, LockTimeoutError, KeyboardInterrupt) as exc:
        raised = exc
    finally:
        monkeypatch.undo()

    assert renamed == [True]
    assert bool(faults_fired) == (record_fault != "none")
    outcome = expected.partition(":")[0]
    if outcome == "acquired":
        assert lease is not None and raised is None
        rec = json.loads(_owner_file(lock_path, lease.token).read_text(encoding="utf-8"))
        assert rec["token"] == lease.token
        assert lease.release() is True
    elif outcome == "timeout":
        assert isinstance(raised, LockTimeoutError) and holder is not None
        assert raised.holder_token == holder.token
        assert holder.release() is True
    else:
        assert lease is None and type(raised).__name__ == outcome, repr(raised)
    assert _entries(tmp_path) == []


#
# ---- Review I: pickling, namespaces, re-entry, crash leftovers, transient denials ----


_MAY_HOLD_NOTE = "may still hold this process's record"
_RENAME_REFUSALS = [errno.EEXIST, errno.ENOTEMPTY, errno.EACCES, errno.EPERM, errno.EBUSY]


def _publish_applies_then_reports(
    monkeypatch: pytest.MonkeyPatch, lock_path: Path, code: int, *, failed_listings: float
) -> dict[str, Any]:
    """The first rename onto `<lock>/held` runs and raises `code`; then listings of it fail."""
    seen: dict[str, Any] = {"renames": 0, "left": 0.0, "token": None}
    real_rename, real_listdir = os.rename, os.listdir
    held = _held(lock_path)

    def rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        real_rename(src, dst, *args, **kwargs)
        if Path(dst) == held and seen["renames"] == 0:
            seen["renames"] = 1
            seen["left"] = failed_listings
            seen["token"] = Path(src).name.removeprefix("stage-")
            raise OSError(code, os.strerror(code), str(dst))

    def listdir(path: Any = ".") -> list[str]:
        if Path(path) == held and seen["left"] > 0:
            seen["left"] -= 1
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
        return cast("list[str]", real_listdir(path))

    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(os, "listdir", listdir)
    return seen


def _client_still_shows_the_published_stage(
    monkeypatch: pytest.MonkeyPatch, lock_path: Path, client: str
) -> dict[str, bool]:
    """
    After the rename onto `<lock>/held`, a network client answers from its cache that the stage is
    still there. An NFS client also sets its timestamp, through the file handle, until `<lock>/`
    changes. An SMB client finds out when it sends the server a change to the stage by path. With
    the client `lasting`, neither change corrects the answer.
    """
    cache = {"stale": False}
    stage = ""
    held = _held(lock_path)
    real_rename, real_utime = os.rename, os.utime

    def rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal stage
        if Path(dst) == held:
            stage, cache["stale"] = str(src), True
        real_rename(src, dst, *args, **kwargs)

    def cached(real: Callable[..., os.stat_result]) -> Callable[..., os.stat_result]:
        def call(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            shown = cache["stale"] and str(path) == stage
            return real(held if shown else path, *args, **kwargs)

        return call

    def utime(path: Any, *args: Any, **kwargs: Any) -> None:
        if cache["stale"] and str(path) == stage:
            if client == "smb":
                cache["stale"] = False
            else:
                path = held
        elif client == "nfs" and str(path) == str(lock_path):
            cache["stale"] = False
        real_utime(path, *args, **kwargs)

    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(os, "stat", cached(os.stat))
    monkeypatch.setattr(os, "lstat", cached(os.lstat))
    monkeypatch.setattr(os, "utime", utime)
    return cache


@pytest.mark.parametrize("client", ["local", "nfs", "smb"])
@pytest.mark.parametrize("code", _RENAME_REFUSALS)
def test_applied_publish_that_reported_a_refusal_is_rolled_back_at_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int, client: str
) -> None:
    lock_path = tmp_path / "refused.lock"
    cache = {"stale": False}
    if client != "local":
        cache = _client_still_shows_the_published_stage(monkeypatch, lock_path, client)
    seen = _publish_applies_then_reports(monkeypatch, lock_path, code, failed_listings=1)
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    monkeypatch.undo()
    assert seen["renames"] == 1 and seen["left"] == 0
    assert not getattr(exc_info.value, "__notes__", [])
    assert _entries(tmp_path) == []
    assert cache["stale"] is False


@pytest.mark.parametrize("refused", ["stage", ".locktmp"])
@pytest.mark.parametrize("code", [errno.ESTALE, errno.EIO, errno.EPERM])
@pytest.mark.parametrize("reported", [errno.ENOTEMPTY, errno.ENOENT])
def test_applied_publish_with_a_stage_that_only_lstat_shows_is_not_left_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refused: str, code: int, reported: int
) -> None:
    """
    `lstat` shows the published stage at its old place, and setting a timestamp fails. That does
    not prove that the publish rename did not run.
    """
    lock_path = tmp_path / "unproven.lock"
    _client_still_shows_the_published_stage(monkeypatch, lock_path, "lasting")
    seen = _publish_applies_then_reports(
        monkeypatch, lock_path, reported, failed_listings=int(reported == errno.ENOTEMPTY)
    )
    cached_utime = os.utime
    refusals: list[Path] = []

    def utime(path: Any, *args: Any, **kwargs: Any) -> None:
        p = Path(path)
        if seen["renames"] and (
            p.name.startswith("stage-") if refused == "stage" else p == lock_path
        ):
            refusals.append(p)
            raise OSError(code, os.strerror(code), str(path))
        cached_utime(path, *args, **kwargs)

    monkeypatch.setattr(os, "utime", utime)
    if reported == errno.ENOENT:
        lease = acquire_xflock(lock_path, timeout=0.0)
        assert lease.token == seen["token"]
        assert lease.release() is True
    else:
        with pytest.raises(LockTimeoutError) as exc_info:
            acquire_xflock(lock_path, timeout=0.0)
        assert not getattr(exc_info.value, "__notes__", [])
        assert refusals
    monkeypatch.undo()
    assert seen["renames"] == 1 and seen["left"] == 0
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("code", [errno.ENOTEMPTY, errno.EACCES])
def test_applied_publish_that_stays_unreadable_is_rolled_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    lock_path = tmp_path / "unreadable.lock"
    seen = _publish_applies_then_reports(monkeypatch, lock_path, code, failed_listings=float("inf"))
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    monkeypatch.undo()
    assert seen["renames"] == 1
    assert not getattr(exc_info.value, "__notes__", [])
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("code", [errno.ENOTEMPTY, errno.EACCES])
def test_applied_publish_that_reported_a_refusal_is_rolled_back_on_interrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    lock_path = tmp_path / "interrupted.lock"
    seen = _publish_applies_then_reports(monkeypatch, lock_path, code, failed_listings=1)

    def interrupted_sleep(_seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(ml.time, "sleep", interrupted_sleep)
    with pytest.raises(KeyboardInterrupt) as exc_info:
        acquire_xflock(lock_path, timeout=5.0)
    monkeypatch.undo()
    assert seen["renames"] == 1 and seen["left"] == 0
    assert not getattr(exc_info.value, "__notes__", [])
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB is simulated on POSIX only")
@pytest.mark.parametrize(
    ("code", "ending"),
    [(errno.EIO, "timeout"), (errno.EIO, "interrupt"), (errno.EIO, "next attempt")]
    + [(errno.ENOTDIR, "timeout"), (errno.ENOTDIR, "interrupt"), (errno.ENOTDIR, "next attempt")]
    + [(errno.ENOENT, "last look"), (errno.ENOENT, "next attempt")],
)
def test_linux_smb_applied_publish_that_reported_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int, ending: str
) -> None:
    """
    A waiter on SMB learns from its stage that the rename ran: at the next attempt, or when it
    gives up. After `ENOENT`, `<lock>` also looks absent at first, so acquire stages again, or it
    looks at `<lock>` for the last time. It then finds its first record by its name.
    """
    lock_path = tmp_path / "smb.lock"
    _forbid_a_look_into(monkeypatch, lock_path)
    seen = _publish_applies_then_reports(monkeypatch, lock_path, code, failed_listings=0)
    real_lstat = os.lstat
    hidden = [0]
    # Linux asks once more when it refreshes its view of `<lock>`, before the last look.
    wrong_answers = 2 if sys.platform.startswith("linux") else 1

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        hide = code == errno.ENOENT and seen["renames"] and hidden[0] < wrong_answers
        if hide and Path(path) == _held(lock_path):
            hidden[0] += 1
            raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)

    def interrupted_sleep(_seconds: float) -> None:
        raise KeyboardInterrupt

    if ending in {"last look", "next attempt"}:
        lease = acquire_xflock(lock_path, timeout=0.0 if ending == "last look" else 5.0)
        assert lease.token == seen["token"]
        assert lease.release() is True
    else:
        if ending == "interrupt":
            monkeypatch.setattr(ml.time, "sleep", interrupted_sleep)
        expected = LockTimeoutError if ending == "timeout" else KeyboardInterrupt
        with pytest.raises(expected) as exc_info:
            acquire_xflock(lock_path, timeout=0.0 if ending == "timeout" else 5.0)
        assert not getattr(exc_info.value, "__notes__", [])
    monkeypatch.undo()
    assert seen["renames"] == 1
    assert hidden == ([wrong_answers] if code == errno.ENOENT else [0])
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("holder_state", ["valid", "unreadable", "invalid"])
def test_plain_timeout_checks_only_its_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, holder_state: str
) -> None:
    """No release attempt, no delay, and no note."""
    lock_path = tmp_path / "held.lock"
    holder: XfLock = acquire_xflock(lock_path)
    record = _owner_file(lock_path, holder.token)
    if holder_state == "invalid":
        record.write_text("{", encoding="utf-8")
    before = record.read_bytes()
    calls: dict[str, list[Any]] = {"retire": [], "sleep": [], "listdir": [], "rename": []}
    real_retire, real_listdir, real_rename = ml._retire_lock, os.listdir, os.rename

    def retire(*args: Any, **kwargs: Any) -> bool:
        calls["retire"].append(args)
        return real_retire(*args, **kwargs)

    def listdir(path: Any = ".") -> list[str]:
        if Path(path) == _held(lock_path):
            calls["listdir"].append(path)
            if holder_state == "unreadable":
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        return cast("list[str]", real_listdir(path))

    def rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        calls["rename"].append((Path(src).name, Path(dst).name))
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr(ml, "_retire_lock", retire)
    monkeypatch.setattr(ml.time, "sleep", calls["sleep"].append)
    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(os, "rename", rename)
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    monkeypatch.undo()
    assert not getattr(exc_info.value, "__notes__", [])
    assert calls["retire"] == []
    # On Windows, the one inspection repeats a refused listing, because a deletion may be pending.
    if holder_state != "unreadable" or sys.platform != "win32":
        assert len(calls["listdir"]) == 1
    assert len(calls["sleep"]) == len(calls["listdir"]) - 1
    assert [dst for _src, dst in calls["rename"]] == ["held"]
    assert record.read_bytes() == before
    assert _entries(tmp_path) == [lock_path]


@pytest.mark.parametrize(
    "raw",
    [
        "1:",
        "1:app.lock",
        "C:app.lock",
        "\\app.lock",
        "/app.lock",
        "1:\\app.lock",
        "\u00e9:app.lock",
        "\u0131:\\app.lock",
        "::app.lock",
    ]
    + ["\\\\server", "//server", "\\\\server\\"],
)
def test_windows_path_without_a_usable_drive_is_refused_by_every_python(raw: str) -> None:
    """Python 3.11 takes these for names below the working directory, unlike later versions."""
    with pytest.raises(ValueError, match="invalid lock path name|unsupported lock path"):
        _protocol._anchor_lock_path(raw, cwd=lambda: "C:\\work", win=True)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
def test_scoped_release_error_names_lock_and_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    When the release at the end of a `with` block fails, the lock stays held. The error then
    names the lock and the token, with which `release_xflock` can release it later.
    """
    lock_path = tmp_path / "x.lock"
    real_rename = os.rename
    held: list[XfLock] = []

    def fail_retire(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(src))
        real_rename(src, dst, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(os, "rename", fail_retire)
        with pytest.raises(OSError) as failed, xflock(lock_path, timeout=0) as lock:
            held.append(lock)
    assert failed.value.errno == errno.EIO
    notes = "\n".join(getattr(failed.value, "__notes__", []))
    assert str(lock_path) in notes and held[0].token in notes
    assert held[0].released is False
    assert _only_owner_file(lock_path) == _owner_file(lock_path, held[0].token)
    assert release_xflock(lock_path, token=held[0].token) is True
    assert _entries(tmp_path) == []


def test_foreign_entries_leftover_error_is_public_and_marks_released(tmp_path: Path) -> None:
    """The error means that the lock is released and that only `<lock>/held` is left."""
    assert "ForeignEntriesLeftoverError" in xflock_pkg.__all__
    lock_path = tmp_path / "x.lock"
    lock = acquire_xflock(lock_path)
    for name in ("b.txt", "a.txt"):
        (_held(lock_path) / name).write_bytes(b"")
    with pytest.raises(ForeignEntriesLeftoverError) as left:
        lock.release()
    assert left.value.lock_path == lock_path
    assert left.value.entries == ("a.txt", "b.txt")
    assert lock.released is True
    assert lock.release() is False
    assert sorted(p.name for p in _held(lock_path).iterdir()) == ["a.txt", "b.txt"]
    assert _in_sidecar(lock_path) == []


def test_lock_errors_survive_pickling() -> None:
    """The exceptions keep their message and keyword-only attributes across pickling."""
    timeout_exc = LockTimeoutError(
        "busy", lock_path=Path("/x/a.lock"), holder_token="tok", holder_state="running"
    )
    copy = pickle.loads(pickle.dumps(timeout_exc))
    assert type(copy) is LockTimeoutError
    assert (copy.args, copy.lock_path, copy.holder_token, copy.holder_state) == (
        ("busy",),
        Path("/x/a.lock"),
        "tok",
        "running",
    )
    # Without a verdict, the state is the one that never invites a silent retry loop.
    assert LockTimeoutError("busy", lock_path=Path("/x/a.lock")).holder_state == "unknown"
    lost_exc = LockLostError("lost", lock_path=Path("/y/b.lock"), token="tk")
    copy2 = pickle.loads(pickle.dumps(lost_exc))
    assert type(copy2) is LockLostError
    assert (copy2.args, copy2.lock_path, copy2.token) == (("lost",), Path("/y/b.lock"), "tk")
    left_exc = ForeignEntriesLeftoverError(
        "left", lock_path=Path("/z/c.lock"), token="tk", entries=[".DS_Store"]
    )
    left_exc.add_note("a note")
    copy3 = pickle.loads(pickle.dumps(left_exc))
    assert type(copy3) is ForeignEntriesLeftoverError
    assert (copy3.args, copy3.lock_path, copy3.token, copy3.entries) == (
        ("left",),
        Path("/z/c.lock"),
        "tk",
        (".DS_Store",),
    )
    assert getattr(copy3, "__notes__", []) == ["a note"]
    wrong_exc = ml.LockWrongProcessError(
        "wrong", lock_path=Path("/z/d.lock"), token="tk2", owner_pid=10, current_pid=20
    )
    copy4 = pickle.loads(pickle.dumps(wrong_exc))
    assert type(copy4) is ml.LockWrongProcessError
    assert (
        copy4.args,
        copy4.lock_path,
        copy4.token,
        copy4.owner_pid,
        copy4.current_pid,
    ) == (("wrong",), Path("/z/d.lock"), "tk2", 10, 20)


def test_lock_timeout_in_a_process_pool_worker_does_not_break_the_pool(tmp_path: Path) -> None:
    """A `LockTimeoutError` raised in a worker reaches the caller, and the pool stays usable."""
    script = tmp_path / "pool_script.py"
    script.write_text(
        "import concurrent.futures, sys\n"
        "from xflock import LockTimeoutError, acquire_xflock\n"
        "def contend(path):\n"
        "    return acquire_xflock(path, timeout=0.0)\n"
        "def three():\n"
        "    return 3\n"
        "if __name__ == '__main__':\n"
        "    lease = acquire_xflock(sys.argv[1])\n"
        "    with concurrent.futures.ProcessPoolExecutor(max_workers=1) as pool:\n"
        "        try:\n"
        "            pool.submit(contend, sys.argv[1]).result(timeout=60)\n"
        "        except LockTimeoutError as exc:\n"
        "            print('timeout', exc.holder_token == lease.token, flush=True)\n"
        "        print('next', pool.submit(three).result(timeout=60), flush=True)\n"
        "    print('released', lease.release(), flush=True)\n",
        encoding="utf-8",
    )
    lock_path = tmp_path / "locks" / "pool.lock"
    lock_path.parent.mkdir()
    proc = subprocess.run(
        [sys.executable, str(script), str(lock_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=120.0,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split("\n")[:3] == ["timeout True", "next 3", "released True"]
    assert _entries(lock_path.parent) == []


def test_nstgid_decides_whether_procfs_belongs_to_our_pid_namespace() -> None:
    """One `NStgid` entry equal to our PID means procfs is ours; more entries mean a foreign one."""
    assert _liveness._nstgid_names_only("Name:\tpython\nNStgid:\t42\n", 42) is True
    assert _liveness._nstgid_names_only("NStgid:\t4242\t42\n", 42) is False
    assert _liveness._nstgid_names_only("NStgid:\t7\n", 42) is False
    assert _liveness._nstgid_names_only("Name:\tpython\n", 42) is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux procfs only")
def test_foreign_procfs_makes_local_liveness_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under a /proc of another PID namespace, nothing is read from it and nothing is reclaimed."""
    lock_path = tmp_path / "foreign_proc.lock"
    _write_owner_record(lock_path, _dead_owner_record(_tok("foreign-proc")))
    monkeypatch.setattr(_liveness, "_procfs_is_own_pidns", lambda: False)
    owner = _liveness._build_owner_identity()
    assert (owner["pidns"], owner["start"]) == (None, None)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    monkeypatch.undo()
    assert _operator_release(lock_path) is True


def test_unrepresentable_linux_start_time_is_alive_without_a_start_time() -> None:
    """A `starttime` too large for a record counts as unparsable."""

    def stat_line(starttime: int) -> str:
        return f"42 (sleep) {' '.join(['S', *['0'] * 18, str(starttime)])}"

    parse = _protocol._parse_linux_proc_stat
    assert parse(stat_line(500)) == (True, 500)
    assert parse(stat_line(10**400)) == (True, None)


def test_zombie_thread_group_leader_with_live_threads_is_alive() -> None:
    """State `Z` proves death only when `num_threads` (field 20) is at most 1."""

    def stat_line(state: str, num_threads: int) -> str:
        # Fields 4-19, then num_threads (20), itrealvalue (21), starttime (22), and more.
        fields = ["0"] * 16 + [str(num_threads), "0", "500", "0", "0"]
        return f"1234 (leader) {state} " + " ".join(fields)

    parse = _protocol._parse_linux_proc_stat
    assert parse(stat_line("Z", 2)) == (True, 500)
    for state, threads in (("Z", 0), ("Z", 1), ("X", 3)):
        assert parse(stat_line(state, threads)) == (False, None)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_release_reentered_from_a_signal_handler_does_not_deadlock(tmp_path: Path) -> None:
    """A signal handler that releases while its thread is inside `release()` proceeds."""
    script = (
        "import os, signal, sys\n"
        "import xflock._fs as _fs\n"
        "from xflock import acquire_xflock\n"
        "lease = acquire_xflock(sys.argv[1])\n"
        "results = []\n"
        "signal.signal(signal.SIGUSR1, lambda *_: results.append(('handler', lease.release())))\n"
        "real_touch = _fs._touch_owner_file_best_effort\n"
        "fired = []\n"
        "def touch(*args, **kwargs):\n"
        "    if not fired:\n"
        "        fired.append(True)\n"
        "        os.kill(os.getpid(), signal.SIGUSR1)\n"
        "    return real_touch(*args, **kwargs)\n"
        "_fs._touch_owner_file_best_effort = touch\n"
        "results.append(('outer', lease.release()))\n"
        "print(results, flush=True)\n"
    )
    lock_path = tmp_path / "locks" / "reentry.lock"
    lock_path.parent.mkdir()
    proc = subprocess.run(
        [sys.executable, "-c", script, str(lock_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=60.0,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "[('handler', True), ('outer', False)]"
    assert _entries(lock_path.parent) == []


def test_stage_lost_while_being_built_is_staged_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stage pruned before its record is written, or a retransmitted MKDIR, restages."""
    lock_path = tmp_path / "restage.lock"
    real_open = os.open
    real_mkdir = os.mkdir
    pruned: list[str] = []

    def pruning_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        p = Path(path)
        if (
            p.name.startswith(LOCK_OWNER_FILE_PREFIX)
            and p.parent.name.startswith("stage-")
            and not pruned
        ):
            pruned.append(p.parent.name)
            os.rmdir(p.parent)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr("os.open", pruning_open)
    lease = acquire_xflock(lock_path, timeout=5.0)
    assert len(pruned) == 1 and pruned[0] != f"stage-{lease.token}"
    assert lease.release() is True

    # Past the deadline (always the case after a pause longer than the retention period),
    # the caller gets `LockTimeoutError`, not a raw `FileNotFoundError`.
    pruned.clear()
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    monkeypatch.setattr("os.open", real_open)
    assert _entries(tmp_path) == []

    retransmitted: list[str] = []

    def retransmitting_mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
        real_mkdir(path, *args, **kwargs)
        if Path(path).name.startswith("stage-") and not retransmitted:
            retransmitted.append(Path(path).name)
            raise FileExistsError(errno.EEXIST, "File exists", str(path))

    monkeypatch.setattr("os.mkdir", retransmitting_mkdir)
    lease = acquire_xflock(lock_path, timeout=5.0)
    monkeypatch.setattr("os.mkdir", real_mkdir)
    assert len(retransmitted) == 1 and retransmitted[0] != f"stage-{lease.token}"
    assert lease.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("error_class", [FileNotFoundError, FileExistsError])
@pytest.mark.parametrize("failing_step", ["flush-file", "flush-dir", "close"])
def test_flush_error_is_never_taken_for_a_vanished_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error_class: type[OSError],
    failing_step: str,
) -> None:
    """
    Review N4: a failed flush (of the record, of the stage directory, or on `close()`)
    under `fsync=True` fails the acquisition with its own error, whatever its class. On
    Windows CPython builds `FileNotFoundError` or `FileExistsError` from some Win32 codes
    (53, 67, 183), which must not read as a vanished stage and restage until the deadline.
    """
    if failing_step == "flush-dir" and not _fs._O_DIRECTORY:
        pytest.skip("directories are not flushed on this platform")
    lock_path = tmp_path / "flush.lock"
    code = errno.ENOENT if error_class is FileNotFoundError else errno.EEXIST
    attempts: list[str] = []
    real_flush = _fs._fsync_if_supported
    real_open = os.open
    real_close = os.close
    record_fds: set[int] = set()

    def failing_flush(fd: int) -> None:
        step = "flush-dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "flush-file"
        if step == failing_step:
            attempts.append(step)
            raise error_class(code, "simulated flush failure")
        real_flush(fd)

    def track_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if Path(path).name.startswith(LOCK_OWNER_FILE_PREFIX) and flags & os.O_CREAT:
            record_fds.add(fd)
        return fd

    def failing_close(fd: int) -> None:
        real_close(fd)
        if fd in record_fds:
            record_fds.discard(fd)
            attempts.append("close")
            raise error_class(code, "simulated flush failure on close")

    monkeypatch.setattr(_fs, "_fsync_if_supported", failing_flush)
    if failing_step == "close":
        monkeypatch.setattr("os.open", track_open)
        monkeypatch.setattr("os.close", failing_close)
    start = time.monotonic()
    with pytest.raises(error_class, match="simulated flush failure"):
        acquire_xflock(lock_path, timeout=5.0, poll_interval=0.01, fsync=True)
    elapsed = time.monotonic() - start
    monkeypatch.undo()
    assert attempts == [failing_step]
    assert elapsed < 2.5
    assert _entries(tmp_path) == []


def test_zero_length_crash_leftovers_are_pruned_after_retention(tmp_path: Path) -> None:
    """
    Zero-length `retire-<id>.json` files, and `stage-<tok>` / `clean-<id>` dirs holding an
    empty `owner-<tok>.json` record (writer crashes or data lost in an unclean shutdown),
    are pruned once aged; non-empty unrecognised files stay.
    """
    lock_path = tmp_path / "crash.lock"
    locktmp = _locktmp(lock_path)
    locktmp.mkdir()
    (locktmp / ".xflock-f02").write_bytes(b"")
    empty_retire = locktmp / f"retire-{_protocol._new_lock_token()}.json"
    empty_retire.write_bytes(b"")
    stage_tok = _protocol._new_lock_token()
    stage_dir = locktmp / f"stage-{stage_tok}"
    stage_dir.mkdir()
    stage_owner = stage_dir / _protocol._owner_filename(stage_tok)
    stage_owner.write_bytes(b"")
    clean_dir = locktmp / f"clean-{_protocol._new_lock_token()}"
    clean_dir.mkdir()
    clean_owner = clean_dir / _protocol._owner_filename(_protocol._new_lock_token())
    clean_owner.write_bytes(b"")
    junk_retire = locktmp / f"retire-{_protocol._new_lock_token()}.json"
    junk_retire.write_bytes(b"not a retire record")
    everything = _in_sidecar(lock_path)

    # Fresh leftovers stay: their writers may still be between create and write.
    assert ml._prune_expired_sidecars(lock_path) is False
    assert _in_sidecar(lock_path) == everything

    old = time.time() - 10_000
    for entry in (
        empty_retire,
        stage_owner,
        clean_owner,
        junk_retire,
        stage_dir,
        clean_dir,
    ):
        os.utime(entry, (old, old))
    retire_st = os.lstat(empty_retire)
    assert ml._prune_expired_sidecars(lock_path) is True
    remaining = _in_sidecar(lock_path)
    assert stage_dir.name not in remaining
    assert clean_dir.name not in remaining
    assert junk_retire.name in remaining
    if sys.platform == "win32":
        assert remaining == [junk_retire.name]
    else:
        # On POSIX, retire-*.json age uses max(st_mtime, st_ctime) (Guard #3), so
        # os.utime refreshes ctime and empty_retire waits until ctime ages past the retention.
        assert empty_retire.name in remaining
        assert (
            ml._prune_expired_sidecars(
                lock_path,
                now_s=max(retire_st.st_mtime, retire_st.st_ctime)
                + _protocol._SIDECAR_RETENTION_S
                + 1.0,
            )
            is True
        )
        assert _in_sidecar(lock_path) == [junk_retire.name]


def test_release_whose_rename_reply_is_lost_reports_the_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A release rename that committed but reported ENOENT still releases cleanly (Guard #4)."""
    lock_path = tmp_path / "lost_reply.lock"
    real_rename = os.rename
    lost: list[str] = []

    def lost_reply_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        real_rename(src, dst, *args, **kwargs)
        if Path(dst).name.startswith("retire-") and not lost:
            lost.append(Path(dst).name)
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(src))

    with xflock(lock_path):
        monkeypatch.setattr("os.rename", lost_reply_rename)
    assert len(lost) == 1 and lost[0].startswith("retire-")
    assert _entries(tmp_path) == []

    lost.clear()
    lease = acquire_xflock(lock_path)
    assert lease.release() is True
    assert len(lost) == 1 and lost[0].startswith("retire-")
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("node", ["", "(none)", "bell\x07host", "bidi\u202eoverride", "h" * 256])
def test_unusual_node_name_is_recorded_as_unknown_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, node: str
) -> None:
    """A node name that a record cannot hold is written as `null` and never matches local scope."""
    monkeypatch.setattr(_liveness, "_local_host", lambda: node)
    lock_path = tmp_path / "node.lock"
    lease = acquire_xflock(lock_path, timeout=1.0)
    info = json.loads(_owner_file(lock_path, lease.token).read_text(encoding="utf-8"))
    assert info["host"] is None
    assert _liveness._probe_owner_liveness(info) is None
    assert lease.release() is True
    assert _entries(tmp_path) == []


def test_every_record_the_writer_produces_passes_its_reader(tmp_path: Path) -> None:
    """Owner and lock record written here are accepted by the readers."""
    lock_path = tmp_path / "roundtrip.lock"
    lease = acquire_xflock(lock_path)
    assert (
        _protocol._parse_owner_record(_owner_file(lock_path, lease.token).read_bytes()) is not None
    )
    assert lease.release() is True
    assert _entries(tmp_path) == []


def test_waiter_sleeps_after_repeated_absent_inspection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cached negative lookup of a held lock (NFSv4) does not turn polling into a spin."""
    lock_path = tmp_path / "negative_lookup.lock"
    holder = acquire_xflock(lock_path)
    attempts = 0
    real_rename = os.rename

    def counting_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal attempts
        if Path(dst) == _held(lock_path):
            attempts += 1
        real_rename(src, dst, *args, **kwargs)

    def always_absent(_path: Path, **_kwargs: Any) -> _LockInspection:
        return _LockInspection(kind="absent")

    monkeypatch.setattr("os.rename", counting_rename)
    monkeypatch.setattr(ml, "_inspect_lock_path", always_absent)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=1.5, poll_interval=0.25)
    monkeypatch.undo()
    assert 2 <= attempts <= 40, attempts
    assert holder.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("err", [errno.EACCES, errno.EPERM, errno.EBUSY])
def test_release_retries_transient_denials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    """EACCES, EPERM, and EBUSY from the release rename are retried."""
    lock_path = tmp_path / "transient.lock"
    real_rename = os.rename
    rename_failures = 0

    def flaky_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal rename_failures
        if Path(dst).name.startswith("retire-") and rename_failures < 3:
            rename_failures += 1
            raise OSError(err, os.strerror(err), str(src))
        real_rename(src, dst, *args, **kwargs)

    lease = acquire_xflock(lock_path)
    monkeypatch.setattr("os.rename", flaky_rename)
    assert lease.release() is True
    monkeypatch.undo()
    assert rename_failures == 3
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission semantics")
def test_persistent_release_denial_raises_after_bounded_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A denial that outlasts the retry window raises with the hint; the lock stays held."""
    lock_path = tmp_path / "denied.lock"
    real_rename = os.rename

    def deny_release(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            raise PermissionError(errno.EACCES, "Permission denied", str(src))
        real_rename(src, dst, *args, **kwargs)

    lease = acquire_xflock(lock_path)
    monkeypatch.setattr(_fs, "_WIN_RETRY_S", 0.05)
    monkeypatch.setattr("os.rename", deny_release)
    with pytest.raises(PermissionError, match="same user"):
        lease.release()
    monkeypatch.undo()
    assert _owner_file(lock_path, lease.token).is_file()
    assert _in_sidecar(lock_path) == []
    assert lease.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission semantics")
def test_contender_waits_for_another_users_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    In a sticky directory, `rename` onto the lock of another user is refused with `EPERM` while
    that user holds it. The lock is free afterwards, so this is contention.
    """
    lock_path = tmp_path / "other_user.lock"
    holder = acquire_xflock(lock_path)
    real_rename, real_lstat = os.rename, os.lstat
    denials = 0

    def sticky(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal denials
        if Path(dst) == _held(lock_path) and _held(lock_path).exists():
            denials += 1
            if denials == 3:
                holder.release()
            raise PermissionError(errno.EPERM, "Operation not permitted", str(src))
        real_rename(src, dst, *args, **kwargs)

    def other_owner(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(path, *args, **kwargs)
        return (
            os.stat_result((*st[:4], st.st_uid + 1, *st[5:]))
            if Path(path) == _held(lock_path)
            else st
        )

    monkeypatch.setattr("os.rename", sticky)
    monkeypatch.setattr("os.lstat", other_owner)
    lease = acquire_xflock(lock_path, timeout=30.0, poll_interval=0.01)
    assert denials == 3
    assert holder.released is True
    assert lease.release() is True
    monkeypatch.undo()
    assert _entries(tmp_path) == []


_EARLIER_BOOT_ID = "00000000-0000-4000-8000-000000000000"
_EARLIER_BOOT_TOKEN = "20000101T000000Z-000000-earlierboot1"


def _always_local_fs(_path: Path) -> bool:
    return True


def _earlier_boot_tok(suffix: str) -> str:
    """Return a valid lock token with a UTC timestamp strictly before any modern host's boot."""
    cleaned = re.sub(r"[^0-9a-z]", "", suffix.lower())[:24] or "old"
    return f"20000101T000000Z-000000-{cleaned}"


@pytest.mark.skipif(
    _liveness._local_boot_id() is None,
    reason="needs an exact kernel boot id",
)
def test_owner_from_an_earlier_boot_of_this_host_is_reclaimed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same host, verified local FS, earlier token timestamp, and initial PID ns: owner exited."""
    lock_path = tmp_path / "reboot.lock"
    if sys.platform.startswith("linux"):
        # The rule holds only in the initial PID namespace; pin it so the test means the same
        # thing when the suite itself runs in a container.
        def initial_pidns() -> str:
            return _liveness._INITIAL_PIDNS

        monkeypatch.setattr(_liveness, "_local_pidns", initial_pidns)
        monkeypatch.setattr(_liveness, "_procfs_is_own_pidns", lambda: True)
    # A PID that is alive now: the boot rule decides without probing it, when the lock is on a
    # verified local FS and its token timestamp strictly precedes this host's boot time.
    live_pid_overrides: dict[str, object] = {
        "boot_id": _EARLIER_BOOT_ID,
        "pid": os.getpid(),
        "start": None,
    }
    _write_owner_record(
        lock_path,
        _dead_owner_record(
            _earlier_boot_tok("reboot"),
            **live_pid_overrides,
        ),
    )
    if not _fs._is_verified_local_filesystem(lock_path):
        # e.g., test suite running inside a container overlayfs root.
        monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _always_local_fs)
    lease = acquire_xflock(lock_path, timeout=0.0)
    assert lease.release() is True

    # Not provable: another machine id (a second machine with this host name), another
    # PID namespace.
    for label, overrides in [
        ("reboot-other-machine", {**live_pid_overrides, "machine_id": "f" * 32}),
        ("reboot-other-pidns", {**live_pid_overrides, "pidns": "pid:[9999999999]"}),
    ]:
        _write_owner_record(
            lock_path,
            _dead_owner_record(_earlier_boot_tok(label), **overrides),
        )
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
        assert _operator_release(lock_path) is True

    # Without a machine id on either side, a host name alone never qualifies.
    def no_machine_id() -> None:
        return None

    with monkeypatch.context() as m:
        m.setattr(_liveness, "_local_machine_id", no_machine_id)
        _write_owner_record(
            lock_path,
            _dead_owner_record(
                _earlier_boot_tok("reboot-unknown-machine"),
                **{**live_pid_overrides, "machine_id": None},
            ),
        )
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.0)
        assert _operator_release(lock_path) is True

    # A generic host name is shared by unrelated machines, so it never qualifies.
    monkeypatch.setattr(_liveness, "_local_host", lambda: "localhost")
    _write_owner_record(
        lock_path,
        _dead_owner_record(
            _earlier_boot_tok("reboot-generic-host"),
            **{**live_pid_overrides, "host": "localhost"},
        ),
    )
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    assert _operator_release(lock_path) is True
    assert _entries(tmp_path) == []


_CONTAINER_PIDNS = "pid:[4026532305]"


@pytest.mark.parametrize(
    ("label", "platform_name", "local_pidns", "recorded_pidns", "expected"),
    [
        ("linux-initial", "linux", "pid:[4026531836]", "pid:[4026531836]", False),
        # A PID namespace does not outlive a boot: an equal number on another boot or host
        # is a coincidence, so a container never proves an earlier boot.
        ("linux-container", "linux", _CONTAINER_PIDNS, _CONTAINER_PIDNS, None),
        ("linux-recorded-in-container", "linux", "pid:[4026531836]", _CONTAINER_PIDNS, None),
        ("linux-reader-in-container", "linux", _CONTAINER_PIDNS, "pid:[4026531836]", None),
        ("linux-foreign-procfs", "linux", None, "pid:[4026531836]", None),
        ("linux-unrecorded", "linux", "pid:[4026531836]", None, None),
        ("macos-no-namespaces", "darwin", None, None, False),
    ],
)
def test_earlier_boot_rule_decision_table(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    label: str,
    platform_name: str,
    local_pidns: str | None,
    recorded_pidns: str | None,
    expected: bool | None,
) -> None:
    """Rule 6.2 proves an earlier boot only where PID namespaces mean the same across boots."""
    del label

    def probe_must_not_run(*_args: object) -> str:
        raise AssertionError("a boot mismatch is decided without probing the PID")

    def pidns() -> str | None:
        return local_pidns

    monkeypatch.setattr(sys, "platform", platform_name)
    monkeypatch.setattr(_liveness, "_local_host", lambda: "worker-01.example")
    monkeypatch.setattr(_liveness, "_local_machine_id", lambda: "a" * 32)
    monkeypatch.setattr(_liveness, "_local_boot_id", lambda: "11111111-2222-4333-8444-555555555555")
    monkeypatch.setattr(_liveness, "_local_pidns", pidns)
    monkeypatch.setattr(_liveness, "_procfs_is_own_pidns", lambda: True)
    monkeypatch.setattr(_liveness, "_pid_identity", probe_must_not_run)
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _always_local_fs)
    monkeypatch.setattr(_liveness, "_get_current_boot_time_utc", lambda: 1_700_000_000.0)
    owner: dict[str, object] = {
        "pid": 4242,
        "host": "worker-01.example",
        "machine_id": "a" * 32,
        "boot_id": _EARLIER_BOOT_ID,
        "pidns": recorded_pidns,
        "timens": None,
        "start": None,
    }
    assert (
        _liveness._probe_owner_liveness(owner, lock_path=tmp_path, token=_EARLIER_BOOT_TOKEN)
        is expected
    )


_BOOT_ID = "0f1e2d3c-4b5a-4697-8a8b-9c0d1e2f3a4b"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no exact boot id")
def test_local_boot_id_is_in_the_canonical_form_rule_6_2_takes() -> None:
    """The writer records this platform's boot id in the form the reader takes as exact."""
    current = _liveness._local_boot_id()
    if current is None:
        pytest.skip("no kernel boot id here")
    assert _protocol._normalize_boot_id(current) == current


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("worker-01.example", True),
        ("", False),
        ("localhost", False),
        ("LOCALHOST.localdomain", False),
        ("localhost6.localdomain6", False),
    ],
)
def test_earlier_boot_rule_needs_a_specific_host_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str, expected: bool
) -> None:
    """
    Review N5: an unknown host, and the generic names that unrelated machines share, never
    prove an earlier boot.
    """
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _always_local_fs)
    monkeypatch.setattr(_liveness, "_get_current_boot_time_utc", lambda: 1_700_000_000.0)

    def probe_must_not_run(*_args: object) -> str:
        raise AssertionError("a boot mismatch is decided without probing the PID")

    def initial_pidns() -> str:
        return _liveness._INITIAL_PIDNS

    monkeypatch.setattr(_liveness, "_local_host", lambda: host)
    monkeypatch.setattr(_liveness, "_local_machine_id", lambda: "a" * 32)
    monkeypatch.setattr(_liveness, "_local_boot_id", lambda: _BOOT_ID)
    monkeypatch.setattr(_liveness, "_local_pidns", initial_pidns)
    monkeypatch.setattr(_liveness, "_procfs_is_own_pidns", lambda: True)
    monkeypatch.setattr(_liveness, "_pid_identity", probe_must_not_run)
    owner: dict[str, object] = {
        "pid": 4242,
        "host": host or None,
        "machine_id": "a" * 32,
        "boot_id": _EARLIER_BOOT_ID,
        "pidns": _liveness._INITIAL_PIDNS,
        "timens": None,
        "start": None,
    }
    assert _liveness._probe_owner_liveness(
        owner, lock_path=tmp_path, token=_EARLIER_BOOT_TOKEN
    ) is (False if expected else None)


def test_container_still_reclaims_a_dead_owner_of_its_own_boot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In a non-initial PID namespace, the same boot's owners are still probed and reclaimed."""
    probed: list[object] = []

    def record_probe(pid: int, _start: int | None) -> str:
        probed.append(pid)
        return "dead"

    def pidns() -> str:
        return _CONTAINER_PIDNS

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_liveness, "_local_host", lambda: "worker-01.example")
    monkeypatch.setattr(_liveness, "_local_machine_id", lambda: "a" * 32)
    monkeypatch.setattr(_liveness, "_local_boot_id", lambda: _EARLIER_BOOT_ID)
    monkeypatch.setattr(_liveness, "_local_pidns", pidns)
    monkeypatch.setattr(_liveness, "_procfs_is_own_pidns", lambda: True)
    monkeypatch.setattr(_liveness, "_local_timens", lambda: "time:[4026531834]")
    monkeypatch.setattr(_liveness, "_pid_identity", record_probe)
    owner: dict[str, object] = {
        "pid": 4242,
        "host": "worker-01.example",
        "machine_id": "a" * 32,
        "boot_id": _EARLIER_BOOT_ID,
        "pidns": _CONTAINER_PIDNS,
        "timens": "time:[4026531834]",
        "start": None,
    }
    assert _liveness._probe_owner_liveness(owner) is False
    assert probed == [4242]


# Real kernel namespaces for rule 6.2. The driver stands in for one container image (a fixed
# host name and a machine id baked into the image) and runs either as PID 1 of a fresh PID
# namespace or in the initial one. Each contender runs in its own mount namespace, where a
# bind mount over `boot_id` makes it look like a host that booted separately (or, with
# `other-machine`, a container that reads another image's machine id).
# The holder publishes its token under a temporary name and renames it onto `ready`, so the
# driver, which waits only for `ready` to exist, never reads it half-written (review N2).
_NS_HOLDER_SCRIPT = (
    "import os, sys, time\n"
    "from pathlib import Path\n"
    "from xflock import acquire_xflock\n"
    "lock, ready, go = (Path(arg) for arg in sys.argv[1:4])\n"
    "lease = acquire_xflock(lock, timeout=5.0)\n"
    "partial = ready.with_name(ready.name + '.partial')\n"
    "partial.write_text(lease.token, encoding='utf-8')\n"
    "os.replace(partial, ready)\n"
    "deadline = time.monotonic() + 60.0\n"
    "while not go.exists() and time.monotonic() < deadline:\n"
    "    time.sleep(0.01)\n"
    "print('released' if lease.release() else 'lost', flush=True)\n"
)

_NS_CONTENDER_SCRIPT = (
    "import json, subprocess, sys\n"
    "from pathlib import Path\n"
    "lock, boot, mid = Path(sys.argv[1]), sys.argv[2], sys.argv[3]\n"
    "trust_bind_boot = len(sys.argv) > 4 and sys.argv[4] == '1'\n"
    "for value, target in ((boot, '/proc/sys/kernel/random/boot_id'), (mid, '/etc/machine-id')):\n"
    "    if value != '-':\n"
    "        view = lock.parent / f'{lock.name}.view-{Path(target).name}'\n"
    "        view.write_text(value + '\\n', encoding='ascii')\n"
    "        try:\n"
    "            subprocess.run(['mount', '--bind', str(view), target], check=True,\n"
    "                           capture_output=True)\n"
    "        except (OSError, subprocess.CalledProcessError) as exc:\n"
    "            print(repr(exc), file=sys.stderr)\n"
    "            sys.exit(77)\n"
    "import time\n"
    "import xflock._liveness as _liveness\n"
    "if trust_bind_boot:\n"
    "    _liveness._linux_boot_id_is_authentic = lambda _path: True\n"
    "    _liveness._get_current_boot_time_utc = lambda: time.time() + 120.0\n"
    "from xflock import LockTimeoutError, acquire_xflock\n"
    "try:\n"
    "    acquire_xflock(lock, timeout=1.0, poll_interval=0.02).release()\n"
    "    result = 'acquired'\n"
    "except LockTimeoutError:\n"
    "    result = 'timeout'\n"
    "print(json.dumps({'result': result, 'boot_id': _liveness._local_boot_id(),\n"
    "                  'pidns': _liveness._local_pidns(), 'machine_id': _liveness._local_machine_id()}))\n"
)

_NS_DRIVER_SCRIPT = (
    "import json, os, socket, subprocess, sys, time\n"
    "from pathlib import Path\n"
    "work, holder_src, contender_src = Path(sys.argv[1]), sys.argv[2], sys.argv[3]\n"
    "def setup_failed(why):\n"
    "    print(why, file=sys.stderr)\n"
    "    sys.exit(77)\n"
    "try:\n"
    "    socket.sethostname('xflock-ns-worker')\n"
    "    baked = work / 'baked-machine-id'\n"
    "    baked.write_text('0123456789abcdef0123456789abcdef\\n', encoding='ascii')\n"
    "    subprocess.run(['mount', '--bind', str(baked), '/etc/machine-id'], check=True,\n"
    "                   capture_output=True)\n"
    "except (OSError, subprocess.CalledProcessError) as exc:\n"
    "    setup_failed(repr(exc))\n"
    "import xflock._liveness as _liveness\n"
    "from xflock import release_xflock\n"
    "out = {'pidns': _liveness._local_pidns(), 'boot_id': _liveness._local_boot_id()}\n"
    "for name in sys.argv[4:]:\n"
    "    lock, ready, go = (work / f'{name}{ext}' for ext in ('.lock', '.ready', '.go'))\n"
    "    holder = subprocess.Popen([sys.executable, '-c', holder_src, str(lock), str(ready),\n"
    "                               str(go)], stdout=subprocess.PIPE, text=True)\n"
    "    deadline = time.monotonic() + 30.0\n"
    "    while not ready.exists() and holder.poll() is None and time.monotonic() < deadline:\n"
    "        time.sleep(0.01)\n"
    "    token = ready.read_text(encoding='utf-8')\n"
    "    _record = json.loads((lock / 'held' / f'owner-{token}.json').read_text(encoding='utf-8'))\n"
    "    live = name.startswith('live')\n"
    "    if not live:\n"
    "        holder.kill()\n"
    "        holder.wait()\n"
    "    boot = '11111111-2222-4333-8444-555555555555' if ('reboot' in name or 'bind-boot' in name) else '-'\n"
    "    trust_bind = '1' if 'reboot' in name else '0'\n"
    "    mid = 'fedcba9876543210fedcba9876543210' if 'other-machine' in name else '-'\n"
    "    c = subprocess.run(['unshare', '--mount', sys.executable, '-c',\n"
    "                        contender_src, str(lock), boot, mid, trust_bind],\n"
    "                       capture_output=True, text=True, timeout=60.0)\n"
    "    if c.returncode == 77 or c.stderr.startswith('unshare:'):\n"
    "        setup_failed(c.stderr)\n"
    "    entry = {'contender': json.loads(c.stdout) if c.returncode == 0 else c.stderr}\n"
    "    if live:\n"
    "        go.write_text('', encoding='utf-8')\n"
    "        entry['holder'] = holder.communicate(timeout=60.0)[0].strip()\n"
    "    else:\n"
    "        entry['operator_release'] = release_xflock(lock, token=token)\n"
    "    out[name] = entry\n"
    "print(json.dumps(out), flush=True)\n"
)


_REQUIRE_NAMESPACES_ENV = "XFLOCK_REQUIRE_NAMESPACE_TESTS"


def _skip_namespace_test(reason: str) -> NoReturn:
    """
    Skip a real-namespace test, or fail it where the environment asks for these tests to
    run (CI sets `XFLOCK_REQUIRE_NAMESPACE_TESTS=1` on its Linux jobs, review N3).
    """
    if os.environ.get(_REQUIRE_NAMESPACES_ENV):
        pytest.fail(f"{_REQUIRE_NAMESPACES_ENV} is set, but {reason}")
    pytest.skip(reason)


def _run_namespace_scenarios(
    work: Path, *, fresh_pidns: bool, scenarios: list[str]
) -> dict[str, Any]:
    """Run the namespace driver under `unshare`, skipping where namespaces are not permitted."""
    if shutil.which("unshare") is None or shutil.which("mount") is None:
        _skip_namespace_test("needs util-linux unshare and mount")
    cmd = ["unshare", "--mount", "--uts"]
    if os.geteuid() != 0:
        cmd.append("--map-root-user")
    if fresh_pidns:
        cmd += ["--pid", "--fork", "--mount-proc"]
    probe = subprocess.run([*cmd, "true"], capture_output=True, text=True, timeout=60.0)
    if probe.returncode != 0:
        _skip_namespace_test(f"namespaces not permitted here: {probe.stderr.strip()}")
    work.mkdir()
    proc = subprocess.run(
        [
            *cmd,
            sys.executable,
            "-c",
            _NS_DRIVER_SCRIPT,
            str(work),
            _NS_HOLDER_SCRIPT,
            _NS_CONTENDER_SCRIPT,
            *scenarios,
        ],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=240.0,
    )
    if proc.returncode == 77:
        _skip_namespace_test(f"namespace setup not permitted here: {proc.stderr.strip()[-300:]}")
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    return cast("dict[str, Any]", json.loads(proc.stdout))


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux PID namespaces")
def test_container_never_proves_an_earlier_boot_from_its_pid_namespace(tmp_path: Path) -> None:
    """
    Review M1, reproduced with real namespaces: containers built from one image share a host
    name and a machine id, and a fresh PID namespace's number can repeat on another host.
    A contender that sees the holder's PID-namespace number with another boot id must not
    take the lock of a live holder, nor reclaim a dead one's.
    """
    out = _run_namespace_scenarios(
        tmp_path / "container",
        fresh_pidns=True,
        scenarios=["live-reboot", "dead-reboot", "dead-other-machine"],
    )
    assert out["pidns"] != _liveness._INITIAL_PIDNS, out
    live = out["live-reboot"]
    # The contender shares the holder's PID-namespace number, host name, and machine id,
    # and differs only in its boot id: what a second host from the same image looks like.
    assert live["contender"]["pidns"] == out["pidns"], out
    assert live["contender"]["boot_id"] != out["boot_id"], out
    assert live["contender"]["result"] == "timeout", out
    assert live["holder"] == "released", out
    # After a real reboot a container cannot tell either: an operator releases the lock.
    assert out["dead-reboot"]["contender"]["result"] == "timeout", out
    assert out["dead-reboot"]["operator_release"] is True, out
    # Processes that share a PID namespace but read different machine ids (a pod that
    # shares its PID namespace) cannot reclaim each other's dead locks: fail closed.
    other = out["dead-other-machine"]
    assert other["contender"]["machine_id"] != live["contender"]["machine_id"], out
    assert other["contender"]["result"] == "timeout", out
    assert other["operator_release"] is True, out


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux PID namespaces")
def test_initial_pid_namespace_still_reclaims_an_earlier_boot_owner(tmp_path: Path) -> None:
    """In the initial PID namespace the same driver reclaims a dead owner of an earlier boot."""
    if _liveness._local_pidns() != _liveness._INITIAL_PIDNS:
        _skip_namespace_test("the test process does not run in the initial PID namespace")
    if not _fs._is_verified_local_filesystem(tmp_path):
        pytest.skip("earlier-boot reclaim fails closed off verified local filesystems (Q3)")
    out = _run_namespace_scenarios(
        tmp_path / "host",
        fresh_pidns=False,
        scenarios=["dead-reboot", "live-same-boot", "dead-bind-boot"],
    )
    assert out["pidns"] == _liveness._INITIAL_PIDNS, out
    assert out["dead-reboot"]["contender"]["result"] == "acquired", out
    assert out["dead-reboot"]["operator_release"] is False, out
    assert out["live-same-boot"]["contender"]["result"] == "timeout", out
    assert out["live-same-boot"]["holder"] == "released", out
    # A real bind mount over /proc/sys/kernel/random/boot_id (unmocked) fails closed even in
    # the initial PID namespace: _local_boot_id() returns None and the dead lock is not reclaimed.
    assert out["dead-bind-boot"]["contender"]["boot_id"] is None, out
    assert out["dead-bind-boot"]["contender"]["result"] == "timeout", out
    assert out["dead-bind-boot"]["operator_release"] is True, out


def test_same_named_machine_never_takes_a_live_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second machine with this host name (another boot and machine id) waits."""
    lock_path = tmp_path / "twin.lock"
    holder = acquire_xflock(lock_path)

    def other_boot() -> str:
        return "11111111-2222-3333-4444-555555555555"

    def other_machine() -> str:
        return "f" * 32

    monkeypatch.setattr(_liveness, "_local_boot_id", other_boot)
    monkeypatch.setattr(_liveness, "_local_machine_id", other_machine)
    _liveness._clear_identity_cache()
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.2)
    monkeypatch.undo()
    assert holder.release() is True
    assert _entries(tmp_path) == []


def test_windows_scopes_pid_probes_by_machine_id_not_by_boot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows has no exact boot id: a known, equal machine id scopes the PID."""
    probed: list[object] = []

    def record_probe(pid: int, _start: int | None) -> str:
        probed.append(pid)
        return "dead"

    def machine_a() -> str:
        return "a" * 32

    def no_machine_id() -> None:
        return None

    def no_pidns() -> None:
        return None

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(_liveness, "_local_machine_id", machine_a)
    monkeypatch.setattr(_liveness, "_local_pidns", no_pidns)
    monkeypatch.setattr(_liveness, "_pid_identity", record_probe)
    owner: dict[str, object] = {
        "pid": 1234,
        "host": platform.node(),
        "machine_id": "a" * 32,
        "boot_id": None,
        "pidns": None,
        "timens": None,
        "start": 5000,
    }
    assert _liveness._probe_owner_liveness(owner) is False
    assert probed == [1234]
    # Another machine with this host name, or an unknown machine id: unknown, no probe.
    assert _liveness._probe_owner_liveness({**owner, "machine_id": "b" * 32}) is None
    assert _liveness._probe_owner_liveness({**owner, "machine_id": None}) is None
    monkeypatch.setattr(_liveness, "_local_machine_id", no_machine_id)
    assert _liveness._probe_owner_liveness({**owner, "machine_id": None}) is None
    assert probed == [1234]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows liveness rule")
def test_windows_reclaims_a_dead_owner_without_a_boot_id(tmp_path: Path) -> None:
    """The machine id and the PID decide, because a Windows record has no boot id."""
    assert _liveness._local_machine_id() is not None
    assert _liveness._local_boot_id() is None
    lock_path = tmp_path / "winboot.lock"
    _write_owner_record(lock_path, _dead_owner_record(_tok("win-other-boot")))
    lease = acquire_xflock(lock_path, timeout=0.0)
    assert lease.release() is True
    # A live PID with no recorded start time is never reclaimed.
    record = _dead_owner_record(_tok("win-live"), pid=os.getpid(), start=None)
    _write_owner_record(lock_path, record)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    assert _operator_release(lock_path) is True


def _independent_platform_machine_id() -> bytes | None:
    """
    The platform identifier read the way an administrator would, without `locking`, to
    pin the exact form a second implementation must reproduce.
    """
    if sys.platform == "darwin":
        out = subprocess.run(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True,
            text=True,
            check=True,
            timeout=60.0,
        ).stdout
        found = re.search(r'"IOPlatformUUID" = "([^"]+)"', out)
        return found.group(1).encode("ascii") if found else None
    if sys.platform == "win32":
        out = subprocess.run(
            [
                "reg",
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
                "/reg:64",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=60.0,
        ).stdout
        found = re.search(r"MachineGuid\s+REG_SZ\s+(\S+)", out)
        return found.group(1).encode("utf-8") if found else None
    if sys.platform.startswith("linux"):
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                value = Path(path).read_text(encoding="ascii").strip()
            except (OSError, UnicodeDecodeError):
                continue
            if re.fullmatch(r"[0-9a-f]{32}", value) and value != "0" * 32:
                return value.encode("ascii")
    return None


def test_machine_id_is_a_keyed_hash_of_the_platform_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`owner.machine_id` is the pinned HMAC derivation, never the raw machine id."""
    # The derivation the reference specifies, pinned for other implementations.
    assert _liveness._hash_machine_id(b"0123456789abcdef0123456789abcdef") == (
        "d37febb2c74b26b885fd490fa98c892c"
    )
    assert _liveness._hash_machine_id(b"B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B") == (
        "06358b6c00942a1718357409d607daa1"
    )

    # Linux: an uninitialized /etc/machine-id falls back to the D-Bus copy; none is null.
    etc_id = tmp_path / "etc-machine-id"
    dbus_id = tmp_path / "dbus-machine-id"
    etc_id.write_text("uninitialized\n", encoding="ascii")
    dbus_id.write_text("0123456789abcdef0123456789abcdef\n", encoding="ascii")
    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "linux")
        m.setattr(_liveness, "_LINUX_MACHINE_ID_PATHS", (str(etc_id), str(dbus_id)))
        assert _liveness._platform_machine_id() == b"0123456789abcdef0123456789abcdef"
        etc_id.write_text("0" * 32 + "\n", encoding="ascii")
        dbus_id.unlink()
        assert _liveness._platform_machine_id() is None

    raw = _liveness._platform_machine_id()
    if sys.platform in {"darwin", "win32"}:
        assert raw is not None
    # The form is pinned against an independent reader: an uppercase hyphenated UUID from
    # `ioreg` on macOS, the `MachineGuid` string from `reg query` on Windows, and the
    # stripped `/etc/machine-id` (else the D-Bus copy) on Linux.
    assert raw == _independent_platform_machine_id()
    if sys.platform == "darwin":
        assert raw is not None
        assert re.fullmatch(rb"[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}", raw)
    if raw is None:
        assert _liveness._local_machine_id() is None
        return
    lock_path = tmp_path / "mid.lock"
    with xflock(lock_path) as lease:
        text = _owner_file(lock_path, lease.token).read_text(encoding="utf-8")
    assert raw.decode("utf-8").lower() not in text.lower()
    assert json.loads(text)["machine_id"] == _liveness._hash_machine_id(raw)


def test_windows_machine_guid_that_is_not_unicode_text_is_unavailable() -> None:
    """A corrupt `MachineGuid` with an unpaired surrogate gives no machine ID, not an exception."""
    normalize = _protocol._normalize_windows_machine_id
    assert normalize(" 1a2b-3c\x00") == b"1a2b-3c"
    for unavailable in ("", "\x00", "1a2b\ud800", "\udc00", "\udc00\ud800"):
        assert normalize(unavailable) is None, ascii(unavailable)


def test_record_is_durable_before_the_commit_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Default `fsync=True` flushes record (and dir on POSIX) before commit; `fsync=False` opts out."""
    lock_path = tmp_path / "durable.lock"
    events: list[str] = []
    real_flush = _fs._fsync_if_supported
    real_rename = os.rename

    def spy_flush(fd: int) -> None:
        events.append("flush-dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "flush-file")
        real_flush(fd)

    def spy_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path):
            events.append("commit")
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr(_fs, "_fsync_if_supported", spy_flush)
    monkeypatch.setattr(os, "rename", spy_rename)
    # Default fsync=True flushes owner file (and stage dir on POSIX) strictly before commit.
    with xflock(lock_path):
        pass
    expected = (
        ["flush-file", "commit"]
        if sys.platform == "win32"
        else ["flush-file", "flush-dir", "commit"]
    )
    assert events == expected

    # Explicit opt-out fsync=False performs zero fsync calls before commit.
    events.clear()
    with xflock(lock_path, fsync=False):
        pass
    assert events == ["commit"]

    # Under fsync=True, a filesystem without flush support still locks; a failed flush fails acquire.
    def unsupported_fsync(_fd: int) -> None:
        raise OSError(errno.EINVAL, "fsync not supported")

    def failing_flush(_fd: int) -> None:
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(_fs, "_fsync_if_supported", real_flush)
    if sys.platform != "win32":
        monkeypatch.setattr(os, "fsync", unsupported_fsync)
        with xflock(lock_path, fsync=True):
            pass
    monkeypatch.setattr(_fs, "_fsync_if_supported", failing_flush)
    with pytest.raises(OSError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0, fsync=True)
    assert exc_info.value.errno == errno.EIO
    assert _entries(tmp_path) == []


def _raising_fsync(code: int) -> Callable[[int], None]:
    def fsync(_fd: int) -> None:
        raise OSError(code, os.strerror(code))

    return fsync


def test_flush_ignores_only_filesystems_that_cannot_flush(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Only errors that mean "flushing is not supported" are ignored. On Windows `os.fsync()`
    is the C runtime's `_commit()`, which turns every `FlushFileBuffers` failure into
    `EBADF`, so the flush calls `FlushFileBuffers` and lets its Win32 error decide.
    """
    fd = os.open(tmp_path / "record", os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        monkeypatch.setattr(sys, "platform", "linux")
        for code in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
            monkeypatch.setattr(os, "fsync", _raising_fsync(code))
            _fs._fsync_if_supported(fd)
        for code in (errno.EIO, errno.EBADF):
            monkeypatch.setattr(os, "fsync", _raising_fsync(code))
            with pytest.raises(OSError) as exc_info:
                _fs._fsync_if_supported(fd)
            assert exc_info.value.errno == code

        # Windows: `os.fsync()` now raises what `_commit()` raises for every failed flush.
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(os, "fsync", _raising_fsync(errno.EBADF))
        win_handle = 0x0000_0001_0000_0042
        flushed: list[int] = []
        flush_error = [0]
        last_error = [0]

        def flush_file_buffers(handle: int) -> int:
            flushed.append(handle)
            last_error[0] = flush_error[0]
            return 0 if flush_error[0] else 1

        def set_last_error(code: int) -> None:
            last_error[0] = code

        fake_k32 = SimpleNamespace(FlushFileBuffers=flush_file_buffers)
        monkeypatch.setattr(_fs, "_win_kernel32", lambda: fake_k32)
        monkeypatch.setattr(ctypes, "set_last_error", set_last_error, raising=False)
        monkeypatch.setattr(ctypes, "get_last_error", lambda: last_error[0], raising=False)

        def get_osfhandle(_fd: int) -> int:
            return win_handle

        monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(get_osfhandle=get_osfhandle))
        _fs._fsync_if_supported(fd)
        assert flushed == [win_handle]
        # ERROR_INVALID_FUNCTION and ERROR_NOT_SUPPORTED: the volume does not flush.
        for code in (1, 50):
            flush_error[0] = code
            _fs._fsync_if_supported(fd)
        # ERROR_ACCESS_DENIED and ERROR_IO_DEVICE: a real failure fails the acquisition.
        for code in (5, 1117):
            flush_error[0] = code
            with pytest.raises(OSError, match="FlushFileBuffers failed") as exc_info:
                _fs._fsync_if_supported(fd)
            if os.name == "nt":
                assert exc_info.value.winerror == code
        # Without `msvcrt` (or `ctypes`), `os.fsync()` decides, and any failure fails.
        monkeypatch.setitem(sys.modules, "msvcrt", None)
        with pytest.raises(OSError) as exc_info:
            _fs._fsync_if_supported(fd)
        assert exc_info.value.errno == errno.EBADF
    finally:
        os.close(fd)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows FlushFileBuffers")
def test_windows_flushes_a_real_file_through_flush_file_buffers(tmp_path: Path) -> None:
    fd = os.open(tmp_path / "record", os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        os.write(fd, b"{}")
        assert _fs._win_flush_file_buffers(fd) is True
    finally:
        os.close(fd)


def test_failed_acquisition_that_may_hold_the_lock_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """When the cleanup cannot undo a possible commit, the error names the token to release."""
    lock_path = tmp_path / "note.lock"
    real_rename = os.rename

    def commit_then_interrupt(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        real_rename(src, dst, *args, **kwargs)
        if Path(dst) == _held(lock_path):
            raise KeyboardInterrupt

    def failing_release(*_args: object, **_kwargs: object) -> bool:
        raise OSError(errno.EIO, "I/O error on release")

    monkeypatch.setattr(os, "rename", commit_then_interrupt)
    monkeypatch.setattr(ml, "_retire_lock", failing_release)
    monkeypatch.setattr(ml, "_ROLLBACK_POLL_S", 0.0)
    with (
        caplog.at_level(logging.WARNING, logger="xflock.locking"),
        pytest.raises(KeyboardInterrupt) as exc_info,
    ):
        acquire_xflock(lock_path, timeout=0.0)
    token = json.loads(_only_owner_file(lock_path).read_text(encoding="utf-8"))["token"]
    notes = getattr(exc_info.value, "__notes__", [])
    assert any(token in note and "release_xflock(" in note for note in notes)
    assert any(token in rec.getMessage() for rec in caplog.records)
    monkeypatch.undo()
    assert release_xflock(lock_path, token=token) is True
    assert _entries(tmp_path) == []


def test_regular_file_at_lock_path_fails_without_release_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rename onto a non-directory cannot have committed, so no cleanup release runs."""
    lock_path = tmp_path / "file.lock"
    lock_path.write_text("not a lock", encoding="utf-8")
    calls: list[object] = []
    real_release = ml._retire_lock

    def counting_release(*args: Any, **kwargs: Any) -> bool:
        calls.append(args)
        return real_release(*args, **kwargs)

    monkeypatch.setattr(ml, "_retire_lock", counting_release)
    with pytest.raises(NotADirectoryError):
        acquire_xflock(lock_path, timeout=0.0)
    assert calls == []
    assert lock_path.read_text(encoding="utf-8") == "not a lock"
    assert _entries(tmp_path) == [lock_path]


def test_early_release_inside_the_with_block_ends_it_cleanly(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """`release()` inside `with xflock()` ends the critical section; the exit skips it."""
    lock_path = tmp_path / "early.lock"
    with xflock(lock_path) as lease:
        assert lease.released is False
        assert lease.release() is True
        assert lease.released is True
        assert not _held(lock_path).exists()
        assert lease.release() is False
    assert _entries(tmp_path) == []

    with (
        caplog.at_level(logging.WARNING, logger="xflock.locking"),
        pytest.raises(ValueError, match="body"),
        xflock(lock_path) as lease,
    ):
        assert lease.release() is True
        raise ValueError("body")
    assert not caplog.records
    assert _entries(tmp_path) == []


def test_public_function_signatures_and_trimmed_exports() -> None:
    """
    Public signatures reflect the `xflock f02` protocol: token-bound `release_xflock(lock_path, token)`,
    default `fsync=True` on `acquire_xflock`/`xflock`, `cancel_event`, `on_foreign_entries`,
    `clean_xflock`, `format_release_command`, and protocol constants live on `xflock.locking`
    rather than top-level `xflock`.
    """
    assert list(inspect.signature(release_xflock).parameters) == [
        "lock_path",
        "token",
    ]
    expected_acquire_params = [
        "lock_path",
        "timeout",
        "poll_interval",
        "reclaim_dead",
        "make_parents",
        "fsync",
        "private",
        "cancel_event",
        "on_contention",
    ]
    expected_xflock_params = [
        "lock_path",
        "timeout",
        "poll_interval",
        "reclaim_dead",
        "make_parents",
        "fsync",
        "private",
        "on_foreign_entries",
        "cancel_event",
        "on_contention",
    ]
    assert list(inspect.signature(acquire_xflock).parameters) == expected_acquire_params
    assert list(inspect.signature(xflock).parameters) == expected_xflock_params
    assert list(inspect.signature(clean_xflock).parameters) == ["lock_path"]
    assert list(inspect.signature(xflock_pkg.format_release_command).parameters) == [
        "lock_path",
        "token",
    ]
    assert inspect.signature(acquire_xflock).parameters["fsync"].default is True
    assert inspect.signature(xflock).parameters["fsync"].default is True
    for absent in (
        "LOCK_QUARANTINE_RETENTION_S",
        "LOCK_INFO_FILE_NAME",
        "LOCK_INSTANCE_ID_ENV",
        "LOCK_OWNER_FILE_PREFIX",
        "DEFAULT_LOCK_TIMEOUT_S",
        "DEFAULT_LOCK_POLL_INTERVAL_S",
    ):
        assert not hasattr(xflock_pkg, absent)
    assert not hasattr(ml, "LOCK_INFO_FILE_NAME")
    assert not hasattr(ml, "LOCK_INSTANCE_ID_ENV")
    assert ml.LOCK_OWNER_FILE_PREFIX == "owner-"


#
# ---- Astra regression probes & xflock f01 adversarial guards ----


_ASTRA_FORK_COLLISION_SCRIPT = """
import json, os, sys
from pathlib import Path
import xflock.locking as ml

root = Path(sys.argv[1])
results = []
for mode in ("direct", "context_normal", "context_exception"):
    for collide in (False, True):
        path = root / f"{mode}_{int(collide)}.lock"
        cm = None
        if mode == "direct":
            lease = ml.acquire_xflock(path, timeout=0, reclaim_dead=False)
        else:
            cm = ml.xflock(path, timeout=0, reclaim_dead=False)
            lease = cm.__enter__()
        parent_pid = os.getpid()
        read_fd, write_fd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(read_fd)
            if collide:
                os.getpid = lambda pid=parent_pid: pid
            try:
                if mode == "direct":
                    outcome = {"result": lease.release()}
                elif mode == "context_normal":
                    assert cm is not None
                    outcome = {"result": cm.__exit__(None, None, None)}
                else:
                    assert cm is not None
                    err = RuntimeError("body error")
                    outcome = {"result": cm.__exit__(RuntimeError, err, None)}
            except Exception as exc:
                outcome = {"error": type(exc).__name__}
            os.write(write_fd, json.dumps(outcome).encode())
            os.close(write_fd)
            os._exit(0)
        os.close(write_fd)
        outcome = json.loads(os.read(read_fd, 4096))
        os.close(read_fd)
        _, status = os.waitpid(child, 0)
        assert os.waitstatus_to_exitcode(status) == 0
        still_held = (path / "held" / f"owner-{lease.token}.json").is_file()
        successor_blocked = False
        try:
            ml.acquire_xflock(path, timeout=0, reclaim_dead=False).release()
        except ml.LockTimeoutError:
            successor_blocked = True
        if cm is not None:
            cm.__exit__(None, None, None)
        else:
            assert lease.release() is True
        results.append({
            "mode": mode,
            "collide": collide,
            "outcome": outcome,
            "still_held": still_held,
            "successor_blocked": successor_blocked,
        })
print(json.dumps(results), flush=True)
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
def test_astra_fork_pid_collision_never_releases_parents_lock(tmp_path: Path) -> None:
    """
    Astra P1 (`fork` probe): a forked child whose numeric PID collides with its parent
    (e.g., PID 1 in a nested Linux PID namespace) never releases the parent's lock in
    direct, normal `with`, or exceptional `with` exit.
    """
    work = tmp_path / "fork_probe"
    work.mkdir()
    proc = subprocess.run(
        [sys.executable, "-c", _ASTRA_FORK_COLLISION_SCRIPT, str(work)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=60.0,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    results = cast("list[dict[str, Any]]", json.loads(proc.stdout))
    assert len(results) == 6
    for row in results:
        assert row["still_held"] is True, row
        assert row["successor_blocked"] is True, row
        if row["mode"] == "direct":
            assert row["outcome"] == {"error": "LockWrongProcessError"}, row
        else:
            assert "error" not in row["outcome"], row
    assert _entries(work) == []


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux nested PID namespaces")
def test_astra_fork_real_nested_pidns_pid1_collision(tmp_path: Path) -> None:
    """Real kernel PID-1 collision via nested `unshare --pid --fork` preserves parent's lock."""
    if shutil.which("unshare") is None:
        _skip_namespace_test("needs util-linux unshare")
    base_cmd = ["unshare", "--pid", "--fork"]
    if os.geteuid() != 0:
        base_cmd.insert(1, "--map-root-user")
    probe = subprocess.run([*base_cmd, "true"], capture_output=True, text=True, timeout=30.0)
    if probe.returncode != 0:
        _skip_namespace_test(f"nested PID namespaces not permitted: {probe.stderr.strip()}")
    script = (
        "import ctypes, os, sys\n"
        "from pathlib import Path\n"
        "import xflock.locking as ml\n"
        "CLONE_NEWPID = 0x20000000\n"
        "lock = Path(sys.argv[1])\n"
        "assert os.getpid() == 1\n"
        "lease = ml.acquire_xflock(lock, timeout=0, reclaim_dead=False)\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "if libc.unshare(CLONE_NEWPID) != 0:\n"
        "    sys.exit(77)\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    assert os.getpid() == 1\n"
        "    try:\n"
        "        lease.release()\n"
        "        os._exit(5)\n"
        "    except ml.LockWrongProcessError:\n"
        "        os._exit(0)\n"
        "_, st = os.waitpid(pid, 0)\n"
        "assert os.waitstatus_to_exitcode(st) == 0\n"
        "assert (lock / 'held' / f'owner-{lease.token}.json').is_file()\n"
        "assert lease.release() is True\n"
    )
    lock_path = tmp_path / "nested_pid1.lock"
    proc = subprocess.run(
        [*base_cmd, sys.executable, "-c", script, str(lock_path)],
        env=_subproc_env(),
        capture_output=True,
        text=True,
        timeout=60.0,
    )
    if proc.returncode == 77:
        _skip_namespace_test("nested CLONE_NEWPID unshare not permitted")
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert _entries(tmp_path) == []


def test_astra_stale_name_delayed_operator_never_displaces_successor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Astra P2 (`stale_name` probe): a delayed operator holding a stale observation of dead
    token `T` cannot displace live successor `S`, even when `S` occupies the same lock path.
    """
    case_dir = tmp_path / "stale_name"
    case_dir.mkdir()
    lock_path = case_dir / "state.lock"
    token_t = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import os, sys, xflock; h = xflock.acquire_xflock(sys.argv[1]); "
            "print(h.token, flush=True); os._exit(0)",
            str(lock_path),
        ],
        env=_subproc_env(),
        text=True,
        timeout=30.0,
    ).strip()
    assert _owner_file(lock_path, token_t).is_file()

    # Preserve a snapshot directory holding old owner-T.json to simulate stale cached lookups.
    stale_snapshot = case_dir / "stale_cache_snapshot"
    stale_snapshot.mkdir()
    old_owner_name = f"{LOCK_OWNER_FILE_PREFIX}{token_t}.json"
    held_dir = _held(lock_path)
    old_owner_path = held_dir / old_owner_name
    stale_owner_path = stale_snapshot / old_owner_name
    stale_owner_path.write_bytes(_owner_file(lock_path, token_t).read_bytes())

    real_lstat = os.lstat
    real_listdir = os.listdir
    real_read = _fs._read_regular_file
    real_rename = os.rename
    successors: list[XfLock] = []
    stale_reads: list[str] = []
    serve_stale = [False]
    interleaved = [False]

    def op_a_retires_and_s_acquires() -> None:
        out = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys, xflock; print(xflock.release_xflock(sys.argv[1], token=sys.argv[2]))",
                str(lock_path),
                token_t,
            ],
            env=_subproc_env(),
            text=True,
            timeout=30.0,
        ).strip()
        assert out == "True"
        assert not held_dir.exists()
        successors.append(acquire_xflock(lock_path, timeout=0.0, reclaim_dead=False))
        assert _owner_file(lock_path, successors[0].token).is_file()

    def stale_lstat(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> os.stat_result:
        if serve_stale[0] and dir_fd is None:
            p = Path(path)
            if p == held_dir:
                stale_reads.append("lstat")
                return real_lstat(stale_snapshot)
            if p == old_owner_path:
                stale_reads.append("lstat_owner")
                return real_lstat(stale_owner_path)
        if dir_fd is None:
            return real_lstat(path)
        return real_lstat(path, dir_fd=dir_fd)

    def stale_listdir(path: Any = ".") -> list[str]:
        if serve_stale[0] and not isinstance(path, int) and Path(path) == held_dir:
            stale_reads.append("listdir")
            return real_listdir(stale_snapshot)
        return real_listdir(path)

    def stale_read(
        path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
    ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
        if serve_stale[0] and path == old_owner_path:
            stale_reads.append("read")
            return real_read(stale_owner_path, max_bytes)
        return real_read(path, max_bytes)

    def delayed_b_rename(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if not interleaved[0] and Path(dst).name.startswith("retire-"):
            interleaved[0] = True
            serve_stale[0] = False
            # Point B's retire rename at the REAL live held directory occupied by S!
            return real_rename(held_dir / old_owner_name, dst)
        if src_dir_fd is None and dst_dir_fd is None:
            return real_rename(src, dst)
        return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    op_a_retires_and_s_acquires()
    serve_stale[0] = True
    monkeypatch.setattr("os.lstat", stale_lstat)
    monkeypatch.setattr("os.listdir", stale_listdir)
    monkeypatch.setattr(_fs, "_read_regular_file", stale_read)
    monkeypatch.setattr("os.rename", delayed_b_rename)
    try:
        assert release_xflock(lock_path, token=token_t) is False
    finally:
        monkeypatch.undo()

    assert interleaved == [True], "operator B rename did not fire"
    assert stale_reads, "operator B should have inspected stale lookups"
    assert _owner_file(lock_path, successors[0].token).is_file()
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0, reclaim_dead=False)
    assert exc_info.value.holder_token == successors[0].token
    assert successors[0].release() is True
    shutil.rmtree(stale_snapshot)
    assert _entries(case_dir) == []


def test_astra_token_retirement_through_an_alias_excludes_successor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Astra P3 (`alias` probe): even under a simulated filesystem alias mapping `q -> p`,
    token-named owner-file retirement never displaces successor `S`.
    """
    # Simulate an OS alias mapping `q` (a valid distinct name) -> `p` on the fallback path.
    p = tmp_path / "state.lock"
    q = tmp_path / "STATE.LOCK"
    token_t = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import os, sys, xflock; h = xflock.acquire_xflock(sys.argv[1]); "
            "print(h.token, flush=True); os._exit(0)",
            str(p),
        ],
        env=_subproc_env(),
        text=True,
        timeout=30.0,
    ).strip()

    real_rename = os.rename
    real_lstat = os.lstat
    real_stat = os.stat
    real_listdir = os.listdir
    real_utime = os.utime
    real_open = os.open
    real_io_open = io.open
    real_path_open = Path.open
    real_win_read = _fs._win_read_regular_file
    live_successors: list[XfLock] = []
    intercepted = [False]

    def norm(x: Any) -> Any:
        if isinstance(x, (str, Path)):
            px = Path(x)
            if px == q:
                return p
            try:
                rel = px.relative_to(q)
            except ValueError:
                return x
            return p / rel
        return x

    def move(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if (
            not intercepted[0]
            and Path(src).parent == _held(q)
            and Path(dst).name.startswith("retire-")
        ):
            intercepted[0] = True
            # Another operator retires T via canonical path p and successor S acquires p.
            assert release_xflock(p, token=token_t) is True
            live_successors.append(acquire_xflock(p, timeout=0.0, reclaim_dead=False))
        return real_rename(norm(src), norm(dst), *args, **kwargs)

    def _proxy(fn: Callable[..., Any]) -> Callable[..., Any]:
        def wrapped(path: Any = ".", *args: Any, **kwargs: Any) -> Any:
            return fn(norm(path), *args, **kwargs)

        return wrapped

    monkeypatch.setattr("os.lstat", _proxy(real_lstat))
    monkeypatch.setattr("os.stat", _proxy(real_stat))
    monkeypatch.setattr("os.listdir", _proxy(real_listdir))
    monkeypatch.setattr("os.utime", _proxy(real_utime))
    monkeypatch.setattr("os.open", _proxy(real_open))
    monkeypatch.setattr("io.open", _proxy(real_io_open))
    monkeypatch.setattr(Path, "open", _proxy(real_path_open))
    monkeypatch.setattr(_fs, "_win_read_regular_file", _proxy(real_win_read))
    monkeypatch.setattr("os.rename", move)
    try:
        # Delayed release via alias `q` for old token T returns False and spares S!
        assert release_xflock(q, token=token_t) is False
    finally:
        monkeypatch.undo()

    assert intercepted == [True]
    assert len(live_successors) == 1
    assert _owner_file(p, live_successors[0].token).is_file()
    with pytest.raises(LockTimeoutError):
        acquire_xflock(p, timeout=0.0, reclaim_dead=False)
    assert live_successors[0].release() is True
    assert _entries(tmp_path) == []


def test_astra_handoff_all_four_cases_fixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Astra P4, P6, P8 (`handoff` probe): all 4 handoff defects are fixed:
    1. `flush_dir_open`: EIO on stage dir open under `fsync=True` propagates (never swallowed).
    2. `prune_interrupt_one_eio`: KeyboardInterrupt in post-commit prune + 1 transient EIO
       retries in outer rollback, leaving zero stranded lock.
    3. `interrupt_at_return`: KeyboardInterrupt right at `_finish_acquisition` return still
       triggers outer rollback (and attaches `__notes__` if rollback exhausts retries).
    4. `early_signal_release`: real SIGUSR1 handler releasing during `with` exit completes
       cleanly with no spurious `LockLostError`.
    """
    # 1. flush_dir_open (P6)
    if _fs._O_DIRECTORY:
        lock1 = tmp_path / "flush_dir_open.lock"
        real_open = os.open
        fired = [False]

        def fail_stage_dir_open(
            path: os.PathLike[str] | str,
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            if (
                not fired[0]
                and isinstance(path, Path)
                and path.name.startswith("stage-")
                and flags & _fs._O_DIRECTORY
            ):
                fired[0] = True
                raise OSError(errno.EIO, "simulated stage directory open EIO")
            return real_open(path, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr("os.open", fail_stage_dir_open)
        with pytest.raises(OSError) as exc_info:
            acquire_xflock(lock1, timeout=0.0, fsync=True)
        monkeypatch.setattr("os.open", real_open)
        assert exc_info.value.errno == errno.EIO
        assert fired == [True]
        assert not _held(lock1).exists()

    # 2. prune_interrupt_one_eio (P4)
    lock2 = tmp_path / "prune_interrupt_one_eio.lock"
    real_release = ml._release_checked
    release_calls = [0]

    def fail_once_then_succeed(*args: Any, **kwargs: Any) -> bool:
        release_calls[0] += 1
        if release_calls[0] == 1:
            raise OSError(errno.EIO, "transient release failure")
        return cast(bool, real_release(*args, **kwargs))

    def interrupt_prune(*_args: Any, **_kwargs: Any) -> bool:
        raise KeyboardInterrupt

    monkeypatch.setattr(ml, "_prune_expired_sidecars", interrupt_prune)
    monkeypatch.setattr(ml, "_release_checked", fail_once_then_succeed)
    monkeypatch.setattr(ml, "_ROLLBACK_POLL_S", 0.0)
    with pytest.raises(KeyboardInterrupt):
        acquire_xflock(lock2, timeout=0.5)
    monkeypatch.undo()
    assert release_calls == [2]
    assert not _held(lock2).exists()

    # 3a. interrupt_at_return (P4): outer rollback releases cleanly when return is interrupted.
    lock3 = tmp_path / "interrupt_at_return.lock"
    traced = [False]

    def interrupt_on_return(frame: FrameType, event: str, _arg: object) -> Any:
        if frame.f_code.co_name == "_finish_acquisition" and event == "return" and not traced[0]:
            traced[0] = True
            raise KeyboardInterrupt
        return interrupt_on_return

    sys.settrace(interrupt_on_return)
    try:
        with pytest.raises(KeyboardInterrupt):
            acquire_xflock(lock3, timeout=0.0)
    finally:
        sys.settrace(None)
    assert traced == [True]
    assert not _held(lock3).exists()

    # 3b. interrupt_at_return + persistent rollback failure -> attaches token note!
    lock3b = tmp_path / "interrupt_at_return_note.lock"
    traced[0] = False

    def always_fail_release(*_args: Any, **_kwargs: Any) -> bool:
        raise OSError(errno.EIO, "persistent rollback failure")

    monkeypatch.setattr(ml, "_release_checked", always_fail_release)
    monkeypatch.setattr(ml, "_ROLLBACK_POLL_S", 0.0)
    sys.settrace(interrupt_on_return)
    try:
        with pytest.raises(KeyboardInterrupt) as ki_info:
            acquire_xflock(lock3b, timeout=0.0)
    finally:
        sys.settrace(None)
        monkeypatch.undo()
    assert traced == [True]
    tok3b = json.loads(_only_owner_file(lock3b).read_text(encoding="utf-8"))["token"]
    notes = getattr(ki_info.value, "__notes__", [])
    assert any(tok3b in note and "release_xflock(" in note for note in notes)
    assert release_xflock(lock3b, token=tok3b) is True

    # 4. early_signal_release (P8): SIGUSR1 during `with` exit does NOT raise LockLostError!
    if sys.platform != "win32":
        lock4 = tmp_path / "early_signal_release.lock"
        script = (
            "import os, signal, sys\n"
            "import xflock._fs as _fs\n"
            "from xflock import xflock\n"
            "events = []\n"
            "real_touch = _fs._touch_owner_file_best_effort\n"
            "fired = []\n"
            "def send_sig(*args, **kwargs):\n"
            "    if not fired:\n"
            "        fired.append(True)\n"
            "        events.append('sigusr1')\n"
            "        os.kill(os.getpid(), signal.SIGUSR1)\n"
            "    return real_touch(*args, **kwargs)\n"
            "with xflock(sys.argv[1], timeout=0) as lease:\n"
            "    signal.signal(signal.SIGUSR1, lambda *_: events.append(lease.release()))\n"
            "    _fs._touch_owner_file_best_effort = send_sig\n"
            "print('ok', events, lease.released, flush=True)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script, str(lock4)],
            env=_subproc_env(),
            capture_output=True,
            text=True,
            timeout=60.0,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        assert proc.stdout.strip() == "ok ['sigusr1', True] True"
    assert _entries(tmp_path) == []


def test_astra_two_operators_strictly_at_most_one_wins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Astra P7 (`two_operators` probe): two concurrent operators racing to release the same
    token result in strictly one returning `True` and the other returning `False`.
    """
    lock_path = tmp_path / "shared.lock"
    token = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import os, sys, xflock; h = xflock.acquire_xflock(sys.argv[1]); "
            "print(h.token, flush=True); os._exit(0)",
            str(lock_path),
        ],
        env=_subproc_env(),
        text=True,
        timeout=30.0,
    ).strip()

    real_rename = os.rename
    other_result: list[str] = []
    paused_hit_enoent = [False]

    def pause_before_retire(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if not other_result and Path(dst).name.startswith("retire-"):
            ret = subprocess.check_output(
                [
                    sys.executable,
                    "-c",
                    "import sys, xflock; print(xflock.release_xflock(sys.argv[1], token=sys.argv[2]))",
                    str(lock_path),
                    token,
                ],
                env=_subproc_env(),
                text=True,
                timeout=30.0,
            ).strip()
            other_result.append(ret)
            try:
                real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
            except FileNotFoundError:
                paused_hit_enoent[0] = True
                raise
            return
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", pause_before_retire)
    paused_result = release_xflock(lock_path, token=token)
    monkeypatch.undo()

    assert other_result == ["True"]
    assert paused_hit_enoent == [True]
    assert paused_result is False
    assert _entries(tmp_path) == []


def test_guard_2_detach_first_clean_dir_on_expired_stage_pruning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Guard #2: third-party pruning of an expired `stage-<token>/` renames it to `clean-<id>/`
    BEFORE unlinking `owner-<token>.json`, so a paused acquirer can never commit an empty stage.
    """
    lock_path = tmp_path / "detach.lock"
    locktmp = _locktmp(lock_path)
    locktmp.mkdir()
    (locktmp / ".xflock-f02").write_bytes(b"")
    tok = _protocol._new_lock_token()
    stage_dir = locktmp / f"stage-{tok}"
    rec = _write_flat_record(stage_dir, _dead_owner_record(tok))
    old = time.time() - 10_000
    os.utime(rec, (old, old))
    os.utime(stage_dir, (old, old))

    events: list[str] = []
    real_rename = os.rename
    real_unlink = os.unlink

    def spy_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(src).name == f"stage-{tok}" and Path(dst).name.startswith("clean-"):
            events.append("detach-to-clean")
        real_rename(src, dst, *args, **kwargs)

    def spy_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path).name == f"{LOCK_OWNER_FILE_PREFIX}{tok}.json":
            events.append("unlink-owner")
        real_unlink(path, *args, **kwargs)

    monkeypatch.setattr("os.rename", spy_rename)
    monkeypatch.setattr("os.unlink", spy_unlink)
    assert ml._prune_expired_sidecars(lock_path) is True
    monkeypatch.undo()
    assert events == ["detach-to-clean", "unlink-owner"]
    assert _entries(tmp_path) == []


def test_guard_3_owner_file_mode_0664_and_retire_receipt_max_mtime_ctime_aging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Guard #3: `owner-<token>.json` is created mode `0o664` (umask-masked), touched best-effort
    before retire rename, and `retire-*.json` pruning uses `max(st_mtime, st_ctime)` on POSIX
    so a long-held lock's backdated mtime is not prematurely pruned during lost-reply recovery.
    """
    lock_path = tmp_path / "fresh.lock"
    if sys.platform != "win32":
        old_umask = os.umask(0o002)
        try:
            lease = acquire_xflock(lock_path)
            mode = stat.S_IMODE(os.lstat(_owner_file(lock_path, lease.token)).st_mode)
            assert mode == 0o664
        finally:
            os.umask(old_umask)
        touched = [0]
        real_touch = _fs._touch_owner_file_best_effort

        def spy_touch(path: Path, owner_name: str) -> None:
            touched[0] += 1
            real_touch(path, owner_name)

        monkeypatch.setattr(_fs, "_touch_owner_file_best_effort", spy_touch)
        assert lease.release() is True
        monkeypatch.undo()
        assert touched == [1]

    # Backdated mtime + fresh ctime on POSIX -> NOT pruned while ctime is fresh!
    locktmp = _locktmp(lock_path)
    locktmp.mkdir(exist_ok=True)
    (locktmp / ".xflock-f02").write_bytes(b"")
    tok = _protocol._new_lock_token()
    retire_file = locktmp / f"retire-{_protocol._new_lock_token()}.json"
    retire_file.write_text(json.dumps(_dead_owner_record(tok)), encoding="utf-8")
    ancient = time.time() - 86_400.0
    os.utime(retire_file, (ancient, ancient))
    st = os.lstat(retire_file)
    now = time.time()
    if sys.platform != "win32":
        assert ml._retire_receipt_age_s(st, now) < 60.0
        assert ml._prune_expired_sidecars(lock_path, now_s=now) is False
        assert retire_file.is_file()
        # Once `max(st_mtime, st_ctime)` is older than the retention, it IS pruned!
        future = max(st.st_mtime, st.st_ctime) + _protocol._SIDECAR_RETENTION_S + 1.0
        assert ml._prune_expired_sidecars(lock_path, now_s=future) is True
        assert not retire_file.exists()
    else:
        assert ml._retire_receipt_age_s(st, now) > 80_000.0
        assert ml._prune_expired_sidecars(lock_path, now_s=now) is True
        assert not retire_file.exists()
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("retire_errno", [errno.ENOENT, errno.ESTALE, errno.EINVAL])
def test_guard_4_lost_nfs_rename_reply_on_commit_empty_same_inode_and_retire_errnos(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retire_errno: int
) -> None:
    """
    Guard #4:
    - Commit lost-reply when same-inode `<lock>` is already empty (operator retired it)
      returns `None` so acquisition restages cleanly.
    - Retire lost-reply raising ENOENT / ESTALE / macOS EINVAL verifies `retire-<id>.json`
      and completes cleanup cleanly, returning `True`.
    - The same errors after another process released the lock return `False`.
    """
    # Part 1: Commit lost-reply + operator retires before reconcile -> empty same-inode -> restages!
    if retire_errno == errno.ENOENT:
        lock_a = tmp_path / "commit_retired.lock"
        real_rename = os.rename
        dropped = [False]

        def commit_then_retire_and_drop(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
            real_rename(src, dst, *args, **kwargs)
            if Path(dst) == _held(lock_a) and not dropped[0]:
                dropped[0] = True
                # Simulate operator removing owner file while leaving same-inode `<lock>/held` empty.
                _only_owner_file(lock_a).unlink()
                raise FileNotFoundError(errno.ENOENT, "simulated lost NFSv3 RENAME reply")

        monkeypatch.setattr("os.rename", commit_then_retire_and_drop)
        lease_a = acquire_xflock(lock_a, timeout=5.0)
        monkeypatch.setattr("os.rename", real_rename)
        assert dropped == [True]
        assert _owner_file(lock_a, lease_a.token).is_file()
        assert lease_a.release() is True

    # Part 2: Retire lost-reply across ENOENT, ESTALE, and macOS EINVAL.
    lock_b = tmp_path / f"retire_lost_{retire_errno}.lock"
    lease_b = acquire_xflock(lock_b)
    real_rename = os.rename
    dropped_retire = [False]

    def retire_then_drop(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        real_rename(src, dst, *args, **kwargs)
        if Path(dst).name.startswith("retire-") and not dropped_retire[0]:
            dropped_retire[0] = True
            raise OSError(retire_errno, f"simulated lost retire reply ({retire_errno})")

    monkeypatch.setattr("os.rename", retire_then_drop)
    assert lease_b.release() is True
    monkeypatch.setattr("os.rename", real_rename)
    assert dropped_retire == [True]
    assert not _held(lock_b).exists()
    assert _in_sidecar(lock_b) == []

    # Part 3: Another process released the lock first. macOS answers EINVAL when both renames run
    # at the same time.
    lock_c = tmp_path / f"retire_race_{retire_errno}.lock"
    lease_c = acquire_xflock(lock_c)

    def other_process_retires_first(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(src).parent == _held(lock_c) and _held(lock_c).exists():
            Path(src).unlink()
            _held(lock_c).rmdir()
            raise OSError(retire_errno, f"simulated retire race ({retire_errno})")
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", other_process_retires_first)
    assert release_xflock(lock_c, token=lease_c.token) is False
    monkeypatch.setattr("os.rename", real_rename)
    assert not _held(lock_c).exists()


def test_guard_5_platform_agnostic_empty_lock_recovery_and_windows_delete_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Guard #5 + Audit A:
    - Platform-agnostic empty `<lock>/held` recovery via `os.rmdir` works when `os.rename` refuses
      empty destinations (NTFS/SMB), even with `timeout=0.0`.
    - An unremovable empty `<lock>/held` reports `holder_state == "contended"`.
    - Windows `PermissionError` (`STATUS_DELETE_PENDING`) retries boundedly during inspection
      and publish.
    """
    # 1. Empty <lock>/held + os.rename refusing empty dir -> rmdir + retry succeeds at timeout=0!
    lock_a = tmp_path / "smb_empty.lock"
    lock_a.mkdir()
    (lock_a / ".xflock-f02").write_bytes(b"")
    _held(lock_a).mkdir()
    real_rename = os.rename
    refused_empty = [0]

    def refuse_rename_onto_empty(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if (
            Path(dst) == _held(lock_a)
            and _held(lock_a).is_dir()
            and not list(_held(lock_a).iterdir())
        ):
            refused_empty[0] += 1
            raise FileExistsError(errno.EEXIST, "SMB/NTFS refuses rename over empty dir")
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", refuse_rename_onto_empty)
    lease = acquire_xflock(lock_a, timeout=0.0)
    monkeypatch.setattr("os.rename", real_rename)
    assert refused_empty == [1]
    assert lease.release() is True

    # 2. Persistent unremovable empty <lock>/held -> LockTimeoutError with holder_state="contended".
    lock_b = tmp_path / "stuck_empty.lock"
    lock_b.mkdir()
    (lock_b / ".xflock-f02").write_bytes(b"")
    _held(lock_b).mkdir()

    def block_rmdir(*_args: Any, **_kwargs: Any) -> bool:
        return False

    def refuse_lock_b(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_b):
            raise FileExistsError(errno.EEXIST, "refused")
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr(ml, "_try_rmdir_empty_lock", block_rmdir)
    monkeypatch.setattr("os.rename", refuse_lock_b)
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_b, timeout=0.0)
    monkeypatch.undo()
    assert exc_info.value.holder_state == "contended"
    _held(lock_b).rmdir()
    assert clean_xflock(lock_b) is True

    # 3. Windows STATUS_DELETE_PENDING bounded retry in _inspect_lock_path.
    lock_c = tmp_path / "win_dp.lock"
    lock_c.mkdir()
    (lock_c / ".xflock-f02").write_bytes(b"")
    held_c = _held(lock_c)

    def inspect_denied(
        call: str, denials: float, *, deleted_at: int | None = None, raise_on_error: bool = False
    ) -> tuple[str, int, int]:
        """
        Inspect an empty `<lock>/held` while the first `denials` runs of `os.<call>` on it are denied.
        The deletion ends before run `deleted_at`. Returns the kind, and the runs and sleeps.
        """
        held_c.mkdir(exist_ok=True)
        runs = sleeps = 0
        now = time.monotonic()
        real_call = getattr(os, call)

        def advance(seconds: float) -> None:
            nonlocal now, sleeps
            now += seconds
            sleeps += 1

        def denied(path: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal runs
            if Path(path) == held_c:
                if runs == deleted_at:
                    held_c.rmdir()
                runs += 1
                if runs <= denials:
                    raise PermissionError(errno.EACCES, "STATUS_DELETE_PENDING")
            return real_call(path, *args, **kwargs)

        with monkeypatch.context() as patched:
            patched.setattr(os, call, denied)
            patched.setattr(ml.time, "monotonic", lambda: now)
            patched.setattr(ml.time, "sleep", advance)
            insp = ml._inspect_lock_path(lock_c, raise_on_error=raise_on_error)
        return insp.kind, runs, sleeps

    forever = float("inf")
    if sys.platform != "win32":
        # Elsewhere a denial does not end by itself.
        for call in ("lstat", "listdir"):
            assert inspect_denied(call, forever) == ("io_error", 1, 0)
    monkeypatch.setattr(sys, "platform", "win32")
    for call in ("lstat", "listdir"):
        # A short denial hides neither the directory nor, after the deletion, that it is gone.
        kind, _, slept = inspect_denied(call, 2, raise_on_error=True)
        assert (kind, slept) == ("empty", 2)
        assert inspect_denied(call, 2, deleted_at=1, raise_on_error=True)[0] == "absent"
        # A lasting one ends after a fixed number of runs, and does not say that the lock is free.
        kind, runs, slept = inspect_denied(call, forever)
        assert kind == "io_error" and 2 < runs < 20 and slept == runs - 1
        with pytest.raises(PermissionError):
            inspect_denied(call, forever, raise_on_error=True)
    held_c.rmdir()

    # Windows also refuses to publish over that lock, although it shows no lock.
    def acquire_denied(denials: float, *, timeout: float) -> tuple[XfLock | None, int]:
        """
        Acquire while the first `denials` publish renames are denied. Returns their number too.
        Only sleeping takes time, so a slow machine makes no fewer attempts.
        """
        publishes = 0
        now = time.monotonic()

        def advance(seconds: float) -> None:
            nonlocal now
            now += seconds

        def deny_publish(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
            nonlocal publishes
            if Path(dst) == held_c:
                publishes += 1
                if publishes <= denials:
                    raise PermissionError(errno.EACCES, "STATUS_DELETE_PENDING")
            real_rename(src, dst, *args, **kwargs)

        with monkeypatch.context() as patched:
            patched.setattr(os, "rename", deny_publish)
            patched.setattr(ml.time, "monotonic", lambda: now)
            patched.setattr(ml.time, "sleep", advance)
            try:
                return acquire_xflock(lock_c, timeout=timeout), publishes
            except LockTimeoutError:
                return None, publishes

    held, publishes = acquire_denied(3, timeout=5.0)
    assert held is not None and publishes == 4
    assert held.release() is True
    held, publishes = acquire_denied(forever, timeout=0.2)
    assert held is None and 1 < publishes < 50

    # Direct Windows os.rename PermissionError onto a regular file raises NotADirectoryError at once.
    reg_file = tmp_path / "win_reg.lock"
    reg_file.write_text("file", encoding="utf-8")

    def win_perm_on_file(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(reg_file):
            raise PermissionError(errno.EACCES, "Win32 ERROR_ACCESS_DENIED")
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", win_perm_on_file)
    with pytest.raises(NotADirectoryError):
        acquire_xflock(reg_file, timeout=5.0)
    monkeypatch.undo()
    reg_file.unlink()
    assert _entries(tmp_path) == []


def test_guard_6_in_flight_inspection_transition_and_mismatches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Guard #6:
    - If `owner-<tok>.json` vanishes between `listdir` and `open` while `<lock>/held` is live,
      inspection re-lists to `"empty"` (or `"absent"`), NEVER `"unexpected"`.
    - Stale READDIR cache still listing the vanished entry triggers safe `os.rmdir(<lock>/held)`.
    - A filename-token mismatch and a multi-entry directory are `"unexpected"`.
    """
    # 1. In-flight transition: owner file retired right between listdir and open -> "empty".
    lock_a = tmp_path / "inflight.lock"
    lease_a = acquire_xflock(lock_a)
    owner_name_a = f"{LOCK_OWNER_FILE_PREFIX}{lease_a.token}.json"
    real_open = os.open
    removed = [False]

    def retire_between_listdir_and_open(
        path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if not removed[0] and Path(path) == _held(lock_a) / owner_name_a:
            removed[0] = True
            _owner_file(lock_a, lease_a.token).unlink()
        return real_open(path, flags, mode, dir_fd=dir_fd)

    if sys.platform != "win32":
        monkeypatch.setattr("os.open", retire_between_listdir_and_open)
        insp_a = ml._inspect_lock_path(lock_a)
        monkeypatch.setattr("os.open", real_open)
        assert removed == [True]
        assert insp_a.kind == "empty"
    else:
        _owner_file(lock_a, lease_a.token).unlink()
        assert ml._inspect_lock_path(lock_a).kind == "empty"
    _held(lock_a).rmdir()

    # 2. Stale READDIR cache always returns gone entry while held dir is actually empty -> rmdir -> "absent".
    lock_b = tmp_path / "stale_readdir.lock"
    lock_b.mkdir()
    (lock_b / ".xflock-f02").write_bytes(b"")
    _held(lock_b).mkdir()
    ghost = f"{LOCK_OWNER_FILE_PREFIX}{_protocol._new_lock_token()}.json"
    real_listdir = os.listdir

    def ghost_listdir(*_args: Any, **_kwargs: Any) -> list[str]:
        return [ghost]

    monkeypatch.setattr("os.listdir", ghost_listdir)
    insp_b = ml._inspect_lock_path(lock_b)
    monkeypatch.setattr("os.listdir", real_listdir)
    assert insp_b.kind == "absent"
    assert not _held(lock_b).exists()

    # 3. Filename-token mismatch -> "unexpected".
    lock_c = tmp_path / "tok_mismatch.lock"
    tok_file = _protocol._new_lock_token()
    tok_body = _protocol._new_lock_token()
    _write_owner_record(
        lock_c,
        _dead_owner_record(tok_body),
        filename=f"{LOCK_OWNER_FILE_PREFIX}{tok_file}.json",
    )
    insp_c = ml._inspect_lock_path(lock_c)
    assert insp_c.kind == "unexpected" and "unreadable" in insp_c.detail
    shutil.rmtree(lock_c)

    # 4. Two entries in held directory -> "unexpected".
    lock_e = tmp_path / "two_entries.lock"
    _write_owner_record(lock_e, _dead_owner_record())
    (_held(lock_e) / "extra.txt").write_text("junk", encoding="utf-8")
    insp_e = ml._inspect_lock_path(lock_e)
    assert insp_e.kind == "unexpected" and "2 entries" in insp_e.detail
    shutil.rmtree(lock_e)
    assert _entries(tmp_path) == []


def test_guard_7_release_on_an_empty_lock_returns_false_not_oserror(tmp_path: Path) -> None:
    """
    Guard #7: `XfLock.release()` on an empty `<lock>/held` returns `False` (and `xflock()` raises
    `LockLostError`), NOT `OSError`.
    """
    lock_a = tmp_path / "empty.lock"
    lease_a = acquire_xflock(lock_a)
    _owner_file(lock_a, lease_a.token).unlink()
    assert lease_a.release() is False
    _held(lock_a).rmdir()

    lock_b = tmp_path / "empty_ctx.lock"
    with pytest.raises(LockLostError):
        with xflock(lock_b) as lease_b:
            _owner_file(lock_b, lease_b.token).unlink()
    _held(lock_b).rmdir()
    assert _entries(tmp_path) == []


def test_guard_8_release_ordering_no_open_dir_fds_and_nfs_silly_rename_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Guard #8: Unified path-based release keeps zero open directory fds across `os.rmdir(<lock>/held)`,
    orders `rmdir(<lock>/held)` -> `unlink(retire-...)`, does not remove `<lock>/`, and never
    touches NFS `.nfs*` silly-rename files inside it.
    """
    lock_path = tmp_path / "fd_order.lock"
    held = _held(lock_path)
    lease = acquire_xflock(lock_path)

    events: list[str] = []
    tracked_dir_fds: set[int] = set()
    real_open = os.open
    real_close = os.close
    real_rmdir = os.rmdir
    real_unlink = os.unlink

    def spy_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if Path(path) in {lock_path, held}:
            tracked_dir_fds.add(fd)
        return fd

    def spy_close(fd: int) -> None:
        tracked_dir_fds.discard(fd)
        real_close(fd)

    def spy_rmdir(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) == held:
            assert not tracked_dir_fds, "no directory fd may be open during rmdir(<lock>/held)"
            events.append("rmdir-lock")
        assert Path(path) != lock_path
        real_rmdir(path, *args, **kwargs)

    def spy_unlink(path: Any, *args: Any, dir_fd: int | None = None, **kwargs: Any) -> None:
        if Path(path).name.startswith("retire-"):
            events.append("unlink-retire")
        real_unlink(path, *args, dir_fd=dir_fd, **kwargs)

    monkeypatch.setattr("os.open", spy_open)
    monkeypatch.setattr("os.close", spy_close)
    monkeypatch.setattr("os.rmdir", spy_rmdir)
    monkeypatch.setattr("os.unlink", spy_unlink)
    assert lease.release() is True
    monkeypatch.undo()

    assert events == ["rmdir-lock", "unlink-retire"]

    # NFS silly-rename file inside <lock>/ is ignored even when aged.
    nfs_file = lock_path / ".nfs000000000123456700000001"
    nfs_file.write_bytes(b"nfs-open-unlinked")
    old = time.time() - 10_000
    os.utime(nfs_file, (old, old))
    assert ml._prune_expired_sidecars(lock_path) is False
    assert nfs_file.is_file()
    nfs_file.unlink()
    assert _entries(tmp_path) == []


def test_audit_a_timeout_zero_no_disk_probe_and_macos_gethostuuid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Audit A fixes:
    - `timeout=0.0` against a contended lock performs zero `_probe_fs_now` disk probes.
    - macOS `libc.gethostuuid` has explicit `argtypes` and `restype`.
    """
    # 1. Zero disk probes on timeout=0.0
    lock_path = tmp_path / "no_probe.lock"
    holder = acquire_xflock(lock_path)
    probe_calls = [0]

    def fail_probe(*_args: Any, **_kwargs: Any) -> float:
        probe_calls[0] += 1
        raise AssertionError("_probe_fs_now must not be called on timeout")

    monkeypatch.setattr(ml, "_probe_fs_now", fail_probe)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=0.0)
    monkeypatch.undo()
    assert probe_calls == [0]
    assert holder.release() is True

    # 2. macOS libc.gethostuuid explicit argtypes/restype
    if sys.platform == "darwin":
        libc = _fs._macos_libc()
        assert libc is not None
        assert len(libc.gethostuuid.argtypes) == 2
        assert libc.gethostuuid.restype is ctypes.c_int

    assert _entries(tmp_path) == []


#
# ---- Stack #23 Review Findings Regressions (H1, H2, M1, M2, L1) ----


def test_early_release_after_external_lock_loss_still_reports_lock_lost_on_exit(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """
    H1: if a lock is lost externally inside `with xflock()` and `lease.release()` runs
    early (or from a signal handler) returning `False`, normal `with` exit still raises
    `LockLostError`, and exceptional exit logs the lost-lock warning while propagating the
    body exception.
    """
    lock_path = tmp_path / "early_lost.lock"

    # 1. Normal exit after external loss + early release() returning False -> LockLostError.
    with pytest.raises(LockLostError) as exc_info:
        with xflock(lock_path) as lease:
            assert release_xflock(lock_path, token=lease.token) is True
            assert lease.release() is False
            assert lease.released is False
            # Subsequent duplicate release() also returns False and keeps released == False.
            assert lease.release() is False
            assert lease.released is False
    assert exc_info.value.lock_path == lock_path
    assert _entries(tmp_path) == []

    # 2. Exceptional exit after external loss + early release() returning False -> logs warning
    #    and propagates body exception.
    caplog.clear()
    with (
        caplog.at_level(logging.WARNING, logger="xflock.locking"),
        pytest.raises(RuntimeError, match="body boom"),
        xflock(lock_path) as lease,
    ):
        assert release_xflock(lock_path, token=lease.token) is True
        assert lease.release() is False
        assert lease.released is False
        raise RuntimeError("body boom")
    assert any("no longer held by this acquisition" in r.getMessage() for r in caplog.records)
    assert _entries(tmp_path) == []


def test_retire_lock_caps_retry_window_at_win_retry_s_and_yields_to_poll_interval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    H2: `_retire_lock()` caps its retry deadline at `_WIN_RETRY_S` so persistent
    `PermissionError` during dead-owner reclaim yields back to the contention loop's
    `poll_interval` instead of busy-spinning at 100 Hz for the entire `timeout`.
    """
    lock_path = tmp_path / "capped_retire.lock"
    dead_token = _protocol._new_lock_token()
    _write_owner_record(lock_path, _dead_owner_record(dead_token))

    now = [1000.0]
    sleeps: list[float] = []
    retire_renames = [0]
    real_rename = os.rename

    def fake_monotonic() -> float:
        return now[0]

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += max(0.0, dt)

    def deny_retire_rename(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst).name.startswith("retire-"):
            retire_renames[0] += 1
            raise PermissionError(errno.EACCES, "simulated persistent retire denial", str(src))
        if src_dir_fd is None and dst_dir_fd is None:
            return real_rename(src, dst)
        return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def fixed_jitter() -> float:
        return 1.0

    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    monkeypatch.setattr(time, "sleep", fake_sleep)
    monkeypatch.setattr(ml, "_poll_jitter", fixed_jitter)
    monkeypatch.setattr("os.rename", deny_retire_rename)

    # 1. Direct `_retire_lock()` call with a far-future retry_deadline stops at _WIN_RETRY_S.
    t0 = now[0]
    with pytest.raises(PermissionError, match="simulated persistent retire denial"):
        ml._retire_lock(lock_path, token=dead_token, retry_deadline=t0 + 20.0)
    elapsed_direct = now[0] - t0
    assert elapsed_direct == pytest.approx(_fs._WIN_RETRY_S, abs=_fs._WIN_RETRY_POLL_S + 1e-6)
    assert retire_renames[0] <= int(_fs._WIN_RETRY_S / _fs._WIN_RETRY_POLL_S) + 5

    # 2. Contention loop with timeout > _WIN_RETRY_S and poll_interval > _WIN_RETRY_S yields
    #    back to `poll_interval` instead of busy-spinning for the full timeout.
    sleeps.clear()
    retire_renames[0] = 0
    with pytest.raises(LockTimeoutError):
        acquire_xflock(lock_path, timeout=5.0, poll_interval=2.0, reclaim_dead=True)
    # Outer loop must have slept for the 2.0s poll_interval (not 0.01s for 5.0s = 500 attempts).
    assert any(dt >= 1.5 for dt in sleeps), f"expected outer poll_interval sleep, got {sleeps[:10]}"
    assert retire_renames[0] < 300, f"expected bounded retire attempts, got {retire_renames[0]}"

    monkeypatch.undo()
    assert release_xflock(lock_path, token=dead_token) is True
    assert _entries(tmp_path) == []


def test_inspect_recovers_from_stale_readdir_estale_and_raises_on_live_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    M2.1 & M2.2: `_inspect_lock_path()` recovers from stale NFS READDIR `ESTALE` on an
    actually-empty directory even when `raise_on_error=True`, while still raising `ESTALE`
    on a live unreadable record.
    """
    lock_path = tmp_path / "stale_readdir.lock"
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")
    held_sr = _held(lock_path)
    held_sr.mkdir()
    ghost_owner = f"{LOCK_OWNER_FILE_PREFIX}{_protocol._new_lock_token()}.json"

    real_read = _fs._read_regular_file
    real_listdir = os.listdir

    def stale_read(
        path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
    ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
        if path == held_sr / ghost_owner:
            raise OSError(errno.ESTALE, "Stale file handle", str(path))
        return real_read(path, max_bytes)

    def stale_listdir(path: Any = ".") -> list[str]:
        if not isinstance(path, int) and Path(path) == held_sr:
            return [ghost_owner]
        return real_listdir(path)

    monkeypatch.setattr(_fs, "_read_regular_file", stale_read)
    monkeypatch.setattr("os.listdir", stale_listdir)
    try:
        insp = ml._inspect_lock_path(lock_path, raise_on_error=True)
    finally:
        monkeypatch.undo()

    assert insp.kind == "absent"
    assert not held_sr.exists()

    # 2. Live non-empty directory whose owner file raises ESTALE still raises ESTALE
    #    (and leaves the live lock untouched on disk).
    live_lock = tmp_path / "live_estale.lock"
    lease = acquire_xflock(live_lock)
    live_owner_path = _owner_file(live_lock, lease.token)

    def estale_live_read(
        path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
    ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
        if path == live_owner_path:
            raise OSError(errno.ESTALE, "Stale file handle on live record", str(path))
        return real_read(path, max_bytes)

    monkeypatch.setattr(_fs, "_read_regular_file", estale_live_read)
    try:
        with pytest.raises(OSError) as exc_info:
            ml._inspect_lock_path(live_lock, raise_on_error=True)
    finally:
        monkeypatch.undo()
    assert exc_info.value.errno == errno.ESTALE
    assert live_owner_path.is_file()
    assert lease.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("fault_point", ["lstat", "open", "win_read"])
def test_inspect_win_retries_transient_permission_error_on_owner_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault_point: str
) -> None:
    """
    M2.3: `_inspect_lock_path()` retries transient Windows `PermissionError` (sharing
    violation / `STATUS_DELETE_PENDING`) on owner-record reads (`_win_read_regular_file`,
    plus fallback `os.lstat` and `Path.open`) instead of reporting `"unexpected"`.
    """
    lock_path = tmp_path / f"win_perm_{fault_point}.lock"
    lease = acquire_xflock(lock_path)
    owner_path = _owner_file(lock_path, lease.token)

    real_lstat = os.lstat
    real_path_open: Callable[..., Any] = Path.open
    real_win_read = _fs._win_read_regular_file
    failures_left = [2]

    def flaky_lstat(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> os.stat_result:
        if (
            fault_point == "lstat"
            and dir_fd is None
            and Path(path) == owner_path
            and failures_left[0] > 0
        ):
            failures_left[0] -= 1
            raise PermissionError(errno.EACCES, "simulated WinError 32 on rec lstat", str(path))
        if dir_fd is None:
            return real_lstat(path)
        return real_lstat(path, dir_fd=dir_fd)

    def flaky_path_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        if fault_point == "open" and self == owner_path and failures_left[0] > 0:
            failures_left[0] -= 1
            raise PermissionError(errno.EACCES, "simulated WinError 32 on rec open", str(self))
        return real_path_open(self, *args, **kwargs)

    def flaky_win_read(
        path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
    ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
        if fault_point == "win_read" and path == owner_path and failures_left[0] > 0:
            failures_left[0] -= 1
            raise PermissionError(errno.EACCES, "simulated WinError 32 on CreateFileW", str(path))
        return real_win_read(path, max_bytes)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(_fs, "_WIN_RETRY_POLL_S", 0.0)
    if fault_point in {"lstat", "open"}:
        monkeypatch.setattr(_fs, "_win_kernel32", lambda: None)
    monkeypatch.setattr("os.lstat", flaky_lstat)
    monkeypatch.setattr(Path, "open", flaky_path_open)
    monkeypatch.setattr(_fs, "_win_read_regular_file", flaky_win_read)
    try:
        insp = ml._inspect_lock_path(lock_path, raise_on_error=False)
    finally:
        monkeypatch.undo()

    assert failures_left == [0]
    assert insp.kind == "valid"
    assert insp.token == lease.token
    assert lease.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX EBUSY semantics")
def test_commit_posix_ebusy_onto_consecutive_absent_retries_with_backoff_until_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    L1: POSIX `EBUSY` on `os.rename(stage_dir, lock_path)` onto consecutive `"absent"`
    sleeps with backoff up to `deadline` rather than re-raising immediately.
    """
    lock_path = tmp_path / "ebusy_absent.lock"
    real_rename = os.rename
    attempts = [0]
    sleeps: list[float] = []
    now = [500.0]

    def fake_monotonic() -> float:
        return now[0]

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += max(0.0, dt)

    # 1. Transient EBUSY (3 failures onto absent, then succeeds on 4th attempt): acquires cleanly!
    def transient_ebusy(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst) == _held(lock_path) and attempts[0] < 3:
            attempts[0] += 1
            raise OSError(errno.EBUSY, "Device or resource busy", str(dst))
        if src_dir_fd is None and dst_dir_fd is None:
            return real_rename(src, dst)
        return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def fixed_jitter() -> float:
        return 1.0

    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    monkeypatch.setattr(time, "sleep", fake_sleep)
    monkeypatch.setattr(ml, "_poll_jitter", fixed_jitter)
    monkeypatch.setattr("os.rename", transient_ebusy)
    try:
        lease = acquire_xflock(lock_path, timeout=0.5, poll_interval=0.05)
    finally:
        monkeypatch.undo()
    assert attempts == [3]
    # 1st EBUSY retries immediately; 2nd and 3rd sleep poll_interval before succeeding.
    assert len(sleeps) == 2 and all(dt == pytest.approx(0.05) for dt in sleeps)
    assert lease.release() is True

    # 2. Persistent EBUSY onto absent sleeps until deadline and raises LockTimeoutError.
    sleeps.clear()
    attempts[0] = 0

    def persistent_ebusy(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst) == _held(lock_path):
            attempts[0] += 1
            raise OSError(errno.EBUSY, "Device or resource busy", str(dst))
        if src_dir_fd is None and dst_dir_fd is None:
            return real_rename(src, dst)
        return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    monkeypatch.setattr(time, "sleep", fake_sleep)
    monkeypatch.setattr(ml, "_poll_jitter", fixed_jitter)
    monkeypatch.setattr("os.rename", persistent_ebusy)
    try:
        with pytest.raises(LockTimeoutError) as exc_info:
            acquire_xflock(lock_path, timeout=0.2, poll_interval=0.05)
    finally:
        monkeypatch.undo()
    assert exc_info.value.holder_state == "contended"
    assert attempts[0] >= 4
    assert sleeps
    assert _entries(tmp_path) == []


def test_linux_boot_id_authenticity_rejects_bind_mounts_and_unreadable_mountinfo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    strif-zmyw: `_linux_boot_id_is_authentic()` rejects bind-mounted `/proc/sys/kernel/random/boot_id`
    (both foreign `st_dev` and procfs-on-procfs mountinfo entries), rejects symlinks and
    unreadable `/proc/self/mountinfo`, and permits unrelated OCI read-only `/proc/sys` mounts.
    """
    boot_path = _liveness._LINUX_BOOT_ID_PATH
    real_lstat = os.lstat
    real_stat = os.stat
    real_read_text = Path.read_text

    boot_dev = [22]
    proc_dev = [22]
    boot_mode = [stat.S_IFREG | 0o444]
    mountinfo_val: list[str | BaseException] = [
        "23 1 0:22 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
        "24 23 0:22 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw\n"
    ]

    def fake_lstat(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> Any:
        if dir_fd is None and Path(path) == boot_path:
            return SimpleNamespace(st_dev=boot_dev[0], st_mode=boot_mode[0])
        if dir_fd is None:
            return real_lstat(path)
        return real_lstat(path, dir_fd=dir_fd)

    def fake_stat(path: os.PathLike[str] | str, *, dir_fd: int | None = None, **kwargs: Any) -> Any:
        if dir_fd is None and Path(path) == _liveness._LINUX_PROC_PATH:
            return SimpleNamespace(st_dev=proc_dev[0], st_mode=stat.S_IFDIR | 0o555)
        if dir_fd is None:
            return real_stat(path, **kwargs)
        return real_stat(path, dir_fd=dir_fd, **kwargs)

    def fake_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == _fs._LINUX_MOUNTINFO_PATH:
            val = mountinfo_val[0]
            if isinstance(val, BaseException):
                raise val
            return val
        if self == boot_path:
            return "11111111-2222-4333-8444-555555555555\n"
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("os.lstat", fake_lstat)
    monkeypatch.setattr("os.stat", fake_stat)
    monkeypatch.setattr(Path, "read_text", fake_read_text)
    _liveness._local_boot_id.cache_clear()
    try:
        # 1. Authentic procfs boot_id (including OCI read-only /proc/sys mount) succeeds.
        assert _liveness._linux_boot_id_is_authentic(boot_path) is True
        assert _liveness._local_boot_id() == "11111111-2222-4333-8444-555555555555"

        # 2. Foreign st_dev (e.g. ext4/tmpfs bind mount) fails closed -> None.
        boot_dev[0] = 99
        _liveness._local_boot_id.cache_clear()
        assert _liveness._linux_boot_id_is_authentic(boot_path) is False
        assert _liveness._local_boot_id() is None
        boot_dev[0] = 22

        # 3. Same st_dev (procfs-on-procfs bind mount) caught via /proc/self/mountinfo.
        mountinfo_val[0] = (
            "23 1 0:22 / /proc rw,relatime - proc proc rw\n"
            "55 23 0:22 /sys/kernel/random/uuid /proc/sys/kernel/random/boot_id ro - proc proc rw\n"
        )
        _liveness._local_boot_id.cache_clear()
        assert _liveness._linux_boot_id_is_authentic(boot_path) is False
        assert _liveness._local_boot_id() is None

        # 4. Octal-escaped mountinfo entry matching boot_id path also fails closed.
        mountinfo_val[0] = (
            "55 23 0:22 /uuid /proc/sys/kernel/random/boot\\137id ro - proc proc rw\n"
        )
        _liveness._local_boot_id.cache_clear()
        assert _liveness._linux_boot_id_is_authentic(boot_path) is False
        assert _liveness._local_boot_id() is None

        # 5. Unreadable /proc/self/mountinfo fails closed -> None.
        mountinfo_val[0] = PermissionError(errno.EACCES, "denied", "/proc/self/mountinfo")
        _liveness._local_boot_id.cache_clear()
        assert _liveness._linux_boot_id_is_authentic(boot_path) is False
        assert _liveness._local_boot_id() is None

        # 6. Symlink at boot_id fails closed -> None.
        mountinfo_val[0] = "23 1 0:22 / /proc rw - proc proc rw\n"
        boot_mode[0] = stat.S_IFLNK | 0o777
        _liveness._local_boot_id.cache_clear()
        assert _liveness._linux_boot_id_is_authentic(boot_path) is False
        assert _liveness._local_boot_id() is None
    finally:
        _liveness._local_boot_id.cache_clear()


def test_procfs_status_and_stat_split_strictly_on_newline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    strif-zmyw: `_nstgid_names_only()` and `_linux_boot_time_s()` split strictly on `'\\n'`,
    never `.splitlines()`, so embedded `\\r` / `\\x0b` / `\\u2028` in task names cannot spoof fields.
    """
    for sep in ("\r", "\x0b", "\x0c", "\x1c", "\u2028", "\u2029"):
        spoofed_outer = f"Name:\tfoo{sep}NStgid:\t1\nNStgid:\t4242\t1\n"
        assert _liveness._nstgid_names_only(spoofed_outer, 1) is False, repr(sep)
        spoofed_missing = f"Name:\tfoo{sep}NStgid:\t1\nState:\tR\n"
        assert _liveness._nstgid_names_only(spoofed_missing, 1) is None, repr(sep)

    real_read_text = Path.read_text

    def fake_stat_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.as_posix() == "/proc/stat":
            return "cpu 0 0\rbtime 1\nbtime 1700001234\n"
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fake_stat_text)
    assert _liveness._linux_boot_time_s() == 1700001234


def test_linux_timens_distinguishes_enoent_from_eacces_and_prefers_thread_self(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    strif-zmyw: `_local_timens()` reads `/proc/thread-self/ns/time` (fallback `/proc/self/ns/time`
    only on `FileNotFoundError`), returns `_TIMENS_UNSUPPORTED` on `ENOENT` (kernel < 5.6),
    and returns `None` on `EACCES`/error so `_probe_owner_liveness()` fails closed.
    """
    readlink_calls: list[str] = []
    responses: dict[str, str | BaseException] = {}

    def fake_readlink(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> str:
        del dir_fd
        key = os.fspath(path)
        readlink_calls.append(key)
        val = responses[key]
        if isinstance(val, BaseException):
            raise val
        return val

    probed: list[object] = []

    def record_probe(pid: int, _start: int | None) -> str:
        probed.append(pid)
        return "dead"

    def fake_pidns() -> str:
        return _liveness._INITIAL_PIDNS

    def fake_info(_pid: int) -> tuple[bool, None]:
        return True, None

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("os.readlink", fake_readlink)
    monkeypatch.setattr(_liveness, "_local_host", lambda: "worker-01.example")
    monkeypatch.setattr(_liveness, "_local_machine_id", lambda: "a" * 32)
    monkeypatch.setattr(_liveness, "_local_boot_id", lambda: _BOOT_ID)
    monkeypatch.setattr(_liveness, "_local_pidns", fake_pidns)
    monkeypatch.setattr(_liveness, "_procfs_is_own_pidns", lambda: True)
    monkeypatch.setattr(_liveness, "_platform_pid_info", fake_info)
    monkeypatch.setattr(_liveness, "_pid_identity", record_probe)

    base_owner: dict[str, object] = {
        "pid": 4242,
        "host": "worker-01.example",
        "machine_id": "a" * 32,
        "boot_id": _BOOT_ID,
        "pidns": _liveness._INITIAL_PIDNS,
        "timens": None,
        "start": None,
    }

    # (a) EACCES on /proc/thread-self/ns/time does NOT fall back and fails closed even for timens=None.
    responses.clear()
    responses["/proc/thread-self/ns/time"] = PermissionError(errno.EACCES, "denied")
    responses["/proc/self/ns/time"] = "time:[4026531834]"
    readlink_calls.clear()
    assert _liveness._local_timens() is None
    assert readlink_calls == ["/proc/thread-self/ns/time"]
    assert _liveness._probe_owner_liveness({**base_owner, "timens": None}) is None
    assert _liveness._probe_owner_liveness({**base_owner, "timens": "time:[4026531834]"}) is None
    assert _liveness._build_owner_identity()["timens"] is None
    assert probed == []

    # (b) ENOENT on both paths (kernel < 5.6) returns _TIMENS_UNSUPPORTED, emits None in JSON,
    #     and matches owner["timens"] is None (while rejecting non-null timens).
    _liveness._clear_identity_cache()
    responses["/proc/thread-self/ns/time"] = FileNotFoundError(errno.ENOENT, "missing")
    responses["/proc/self/ns/time"] = FileNotFoundError(errno.ENOENT, "missing")
    readlink_calls.clear()
    assert _liveness._local_timens() == _liveness._TIMENS_UNSUPPORTED
    assert readlink_calls == ["/proc/thread-self/ns/time", "/proc/self/ns/time"]
    assert _liveness._build_owner_identity()["timens"] is None
    assert _liveness._probe_owner_liveness({**base_owner, "timens": "time:[4026531834]"}) is None
    assert _liveness._probe_owner_liveness({**base_owner, "timens": None}) is False
    assert probed == [4242]

    # (c) ENOENT on thread-self falls back to /proc/self/ns/time; real "time:[...]" matches
    #     identical timens and fails closed on mismatch or None.
    probed.clear()
    _liveness._clear_identity_cache()
    responses["/proc/thread-self/ns/time"] = FileNotFoundError(errno.ENOENT, "missing")
    responses["/proc/self/ns/time"] = "time:[4026531834]"
    assert _liveness._local_timens() == "time:[4026531834]"
    assert _liveness._build_owner_identity()["timens"] == "time:[4026531834]"
    assert _liveness._probe_owner_liveness({**base_owner, "timens": None}) is None
    assert _liveness._probe_owner_liveness({**base_owner, "timens": "time:[9999999999]"}) is None
    assert _liveness._probe_owner_liveness({**base_owner, "timens": "time:[4026531834]"}) is False
    assert probed == [4242]


def test_win_read_regular_file_kernel32_handle_verification_and_error_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    strif-ic5k: `_win_read_regular_file()` opens via `CreateFileW` with
    `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` and `FILE_FLAG_OPEN_REPARSE_POINT`,
    verifies attributes and size via `GetFileInformationByHandle`, reads bounded chunks via
    `ReadFile`, maps Win32 error codes accurately, and always closes handles.
    """
    sample_path = tmp_path / "owner-sample.json"
    invalid_handle = ctypes.c_void_p(-1).value
    live_handle = 0x0000_0001_0000_0077
    last_error_box = [0]
    create_calls: list[tuple[Any, ...]] = []
    closed_handles: list[int] = []

    state: dict[str, Any] = {
        "open_err": 0,
        "info_ok": True,
        "info_err": 0,
        "attrs": 0x80,  # FILE_ATTRIBUTE_NORMAL
        "size": 0,
        "chunks": [],
        "read_err": 0,
    }

    def _noop_zero(*_args: Any) -> int:
        return 0

    def _noop_one(*_args: Any) -> int:
        return 1

    @final
    class _FakeFn:
        def __init__(self, impl: Callable[..., Any]) -> None:
            self.argtypes: Any = None
            self.restype: Any = None
            self._impl = impl

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    @final
    class _FakeKernel32:
        def __init__(self) -> None:
            self.OpenProcess = _FakeFn(_noop_zero)
            self.WaitForSingleObject = _FakeFn(_noop_zero)
            self.GetExitCodeProcess = _FakeFn(_noop_zero)
            self.GetProcessTimes = _FakeFn(_noop_zero)
            self.CreateFileW = _FakeFn(self._create_file)
            self.GetFileInformationByHandle = _FakeFn(self._get_file_info)
            self.ReadFile = _FakeFn(self._read_file)
            self.CloseHandle = _FakeFn(self._close_handle)
            self.FlushFileBuffers = _FakeFn(_noop_one)

        def _create_file(self, *args: Any) -> Any:
            create_calls.append(args)
            if state["open_err"]:
                last_error_box[0] = state["open_err"]
                return invalid_handle
            return live_handle

        def _get_file_info(self, handle: int, info_ptr: Any) -> int:
            assert handle == live_handle
            if not state["info_ok"]:
                last_error_box[0] = state["info_err"]
                return 0
            ct_any: Any = ctypes
            info_cls: Any = _fs._win_by_handle_file_info_cls()
            info: Any = ct_any.cast(info_ptr, ct_any.POINTER(info_cls)).contents
            info.dwFileAttributes = state["attrs"]
            size = int(state["size"])
            info.nFileSizeHigh = (size >> 32) & 0xFFFF_FFFF
            info.nFileSizeLow = size & 0xFFFF_FFFF
            return 1

        def _read_file(self, handle: int, buf: Any, to_read: int, nread_ptr: Any, _ovl: Any) -> int:
            assert handle == live_handle
            if state["read_err"]:
                last_error_box[0] = state["read_err"]
                return 0
            chunks: list[bytes] = state["chunks"]
            nread = ctypes.cast(nread_ptr, ctypes.POINTER(ctypes.c_uint32)).contents
            if not chunks:
                nread.value = 0
                return 1
            chunk = chunks.pop(0)
            if len(chunk) > to_read:
                chunks.insert(0, chunk[to_read:])
                chunk = chunk[:to_read]
            ctypes.memmove(buf, chunk, len(chunk))
            nread.value = len(chunk)
            return 1

        def _close_handle(self, handle: int) -> int:
            closed_handles.append(handle)
            return 1

    fake_k32 = _FakeKernel32()

    def _fake_windll(_name: str, *, use_last_error: bool = False) -> _FakeKernel32:
        del use_last_error
        return fake_k32

    def _fake_set_last_error(code: int) -> None:
        last_error_box[0] = code

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", _fake_windll, raising=False)
    monkeypatch.setattr(ctypes, "set_last_error", _fake_set_last_error, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: last_error_box[0], raising=False)
    _fs._win_kernel32.cache_clear()
    try:
        # 1. Success across multiple ReadFile chunks + exact flags + CloseHandle.
        state["size"] = 11
        state["chunks"] = [b'{"ok":', b"true}"]
        status, data = _fs._win_read_regular_file(sample_path, max_bytes=64)
        assert (status, data) == ("ok", b'{"ok":true}')
        assert closed_handles == [live_handle]
        assert len(create_calls) == 1
        _p, access, share, _sa, disp, flags, _tmpl = create_calls[0]
        assert access == _fs._WIN_GENERIC_READ
        assert share == _fs._WIN_FILE_SHARE_ALL
        assert disp == _fs._WIN_OPEN_EXISTING
        assert flags & _fs._WIN_FILE_FLAG_OPEN_REPARSE_POINT

        # 2. Reparse point rejected immediately on handle inspection + CloseHandle.
        state["attrs"] = _fs._FILE_ATTRIBUTE_REPARSE_POINT
        assert _fs._win_read_regular_file(sample_path, max_bytes=64) == ("invalid", None)
        assert closed_handles[-1] == live_handle

        # 3. Directory rejected immediately on handle inspection + CloseHandle.
        state["attrs"] = _fs._WIN_FILE_ATTRIBUTE_DIRECTORY
        assert _fs._win_read_regular_file(sample_path, max_bytes=64) == ("invalid", None)
        assert closed_handles[-1] == live_handle

        # 4. Oversized file via 64-bit nFileSizeHigh/nFileSizeLow rejected.
        state["attrs"] = 0x80
        state["size"] = (1 << 32) + 5
        assert _fs._win_read_regular_file(sample_path, max_bytes=64) == ("oversized", None)
        assert closed_handles[-1] == live_handle

        # 5. Oversized file growing during ReadFile rejected even when reported size <= max_bytes.
        state["size"] = 8
        state["chunks"] = [b"x" * 10, b"y" * 10]
        assert _fs._win_read_regular_file(sample_path, max_bytes=15) == ("oversized", None)
        assert closed_handles[-1] == live_handle

        # 6. Win32 error mapping: FILE_NOT_FOUND / PATH_NOT_FOUND -> FileNotFoundError.
        for err in (_fs._WIN_ERROR_FILE_NOT_FOUND, _fs._WIN_ERROR_PATH_NOT_FOUND):
            state["open_err"] = err
            with pytest.raises(FileNotFoundError):
                _fs._win_read_regular_file(sample_path, max_bytes=64)

        # 7. Win32 error mapping: ACCESS_DENIED / SHARING_VIOLATION -> PermissionError.
        for err in (_fs._WIN_ERROR_ACCESS_DENIED, _fs._WIN_ERROR_SHARING_VIOLATION):
            state["open_err"] = err
            with pytest.raises(PermissionError):
                _fs._win_read_regular_file(sample_path, max_bytes=64)

        # 8. Other Win32 errors -> OSError, and ReadFile failure still closes handle.
        state["open_err"] = 23  # ERROR_CRC
        with pytest.raises(OSError):
            _fs._win_read_regular_file(sample_path, max_bytes=64)

        state["open_err"] = 0
        state["size"] = 4
        state["read_err"] = 23
        before_close = len(closed_handles)
        with pytest.raises(OSError):
            _fs._win_read_regular_file(sample_path, max_bytes=64)
        assert len(closed_handles) == before_close + 1
    finally:
        _fs._win_kernel32.cache_clear()


def test_win_wait_for_single_object_detects_exit_code_259_and_handles_synchronize_denial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    strif-ic5k: `_platform_pid_info()` on Windows requests `QUERY_LIMITED | SYNCHRONIZE` first
    and checks `WaitForSingleObject(handle, 0) == WAIT_OBJECT_0` so a dead process whose exit
    code is literally `259` (`STILL_ACTIVE`) is detected as dead, while `ERROR_ACCESS_DENIED`
    on `SYNCHRONIZE` gracefully falls back to `PROCESS_QUERY_LIMITED_INFORMATION`.
    """
    win_handle = 0x0000_0001_0000_0088
    last_error_box = [0]
    open_accesses: list[int] = []
    wait_calls: list[int] = []
    closed_handles: list[int] = []

    mode: dict[str, Any] = {
        "deny_sync": False,
        "deny_query": False,
        "wait_result": _liveness._WIN_WAIT_OBJECT_0,
        "exit_code": _liveness._WIN_STILL_ACTIVE,  # literal 259!
    }

    def _noop_zero(*_args: Any) -> int:
        return 0

    def _noop_one(*_args: Any) -> int:
        return 1

    @final
    class _FakeFn:
        def __init__(self, impl: Callable[..., Any]) -> None:
            self.argtypes: Any = None
            self.restype: Any = None
            self._impl = impl

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    @final
    class _FakeKernel32:
        def __init__(self) -> None:
            self.OpenProcess = _FakeFn(self._open_process)
            self.WaitForSingleObject = _FakeFn(self._wait)
            self.GetExitCodeProcess = _FakeFn(self._get_exit_code)
            self.GetProcessTimes = _FakeFn(self._get_process_times)
            self.CreateFileW = _FakeFn(_noop_zero)
            self.GetFileInformationByHandle = _FakeFn(_noop_zero)
            self.ReadFile = _FakeFn(_noop_zero)
            self.CloseHandle = _FakeFn(self._close)
            self.FlushFileBuffers = _FakeFn(_noop_one)

        def _open_process(self, access: int, _inherit: int, _pid: int) -> int:
            open_accesses.append(access)
            if (access & _liveness._WIN_SYNCHRONIZE) and mode["deny_sync"]:
                last_error_box[0] = _fs._WIN_ERROR_ACCESS_DENIED
                return 0
            if mode["deny_query"]:
                last_error_box[0] = _fs._WIN_ERROR_ACCESS_DENIED
                return 0
            return win_handle

        def _wait(self, handle: int, timeout_ms: int) -> int:
            assert handle == win_handle and timeout_ms == 0
            wait_calls.append(handle)
            return int(mode["wait_result"])

        def _get_exit_code(self, handle: int, code_ptr: Any) -> int:
            assert handle == win_handle
            ctypes.cast(code_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = int(
                mode["exit_code"]
            )
            return 1

        def _get_process_times(self, handle: int, c_ptr: Any, _e: Any, _k: Any, _u: Any) -> int:
            assert handle == win_handle
            ft_val = int((1700000000.5 + 11644473600.0) * 10_000_000)
            ctypes.cast(c_ptr, ctypes.POINTER(ctypes.c_uint64)).contents.value = ft_val
            return 1

        def _close(self, handle: int) -> int:
            closed_handles.append(handle)
            return 1

    fake_k32 = _FakeKernel32()

    def _fake_windll(_name: str, *, use_last_error: bool = False) -> _FakeKernel32:
        del use_last_error
        return fake_k32

    def _fake_set_last_error(code: int) -> None:
        last_error_box[0] = code

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", _fake_windll, raising=False)
    monkeypatch.setattr(ctypes, "set_last_error", _fake_set_last_error, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: last_error_box[0], raising=False)
    _fs._win_kernel32.cache_clear()
    try:
        # 1. Exited process with literal exit code 259 (STILL_ACTIVE) is proven dead via WAIT_OBJECT_0.
        assert _liveness._platform_pid_info(4242) == (False, None)
        assert open_accesses == [
            _liveness._WIN_PROCESS_QUERY_LIMITED_INFORMATION | _liveness._WIN_SYNCHRONIZE
        ]
        assert wait_calls == [win_handle]
        assert closed_handles == [win_handle]

        # 2. ACCESS_DENIED on SYNCHRONIZE falls back to PROCESS_QUERY_LIMITED_INFORMATION without
        #    calling WaitForSingleObject and still extracts GetProcessTimes cleanly.
        open_accesses.clear()
        wait_calls.clear()
        mode["deny_sync"] = True
        assert _liveness._platform_pid_info(4242) == (True, 1_700_000_000_500)
        assert open_accesses == [
            _liveness._WIN_PROCESS_QUERY_LIMITED_INFORMATION | _liveness._WIN_SYNCHRONIZE,
            _liveness._WIN_PROCESS_QUERY_LIMITED_INFORMATION,
        ]
        assert wait_calls == []
        assert closed_handles[-1] == win_handle

        # 3. ACCESS_DENIED on both -> fail closed as alive.
        open_accesses.clear()
        mode["deny_query"] = True
        assert _liveness._platform_pid_info(4242) == (True, None)
        assert len(open_accesses) == 2
    finally:
        _fs._win_kernel32.cache_clear()


@pytest.mark.parametrize(
    "cause",
    [
        None,
        "ctypes is unavailable",
        "kernel32 could not be loaded",
        "kernel32 does not have this function",
    ],
)
def test_windows_retire_rename_falls_back_only_when_the_exclusive_call_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    cause: str | None,
) -> None:
    """
    #9 B5: the exclusive rename is used whenever Win32 offers it, also when `os.rename` was
    replaced. Without it, retirement still works through `os.rename` and warns once, with the
    cause (#9 C9).
    """
    exclusive_calls: list[int] = []
    plain_calls: list[tuple[Path, Path]] = []

    def set_file_information(_handle: object, info_class: int, *_args: object) -> int:
        exclusive_calls.append(info_class)
        return 1

    def plain_rename(src: Path, dst: Path) -> None:
        plain_calls.append((src, dst))

    def returns_7(*_args: object) -> int:
        return 7

    kernel32 = SimpleNamespace(CreateFileW=returns_7, CloseHandle=returns_7)
    if cause != "kernel32 does not have this function":
        kernel32.SetFileInformationByHandle = set_file_information
    if cause == "ctypes is unavailable":
        monkeypatch.setattr(_fs, "_import_ctypes", lambda: None)
    no_kernel32 = cause in ("ctypes is unavailable", "kernel32 could not be loaded")
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(_fs, "_win_kernel32", lambda: None if no_kernel32 else kernel32)
    monkeypatch.setattr(ctypes, "set_last_error", returns_7, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", returns_7, raising=False)
    monkeypatch.setattr(os, "rename", plain_rename)

    src, dst = tmp_path / "owner.json", tmp_path / "retire.json"
    with caplog.at_level(logging.WARNING, logger="xflock"):
        _REAL_RETIRE_RENAME(src, dst)
        _REAL_RETIRE_RENAME(src, dst)

    if cause is None:
        assert exclusive_calls == [_fs._WIN_FILE_RENAME_INFO_CLASS] * 2
        assert plain_calls == []
        assert caplog.messages == []
    else:
        assert plain_calls == [(src, dst)] * 2
        assert len(caplog.messages) == 1
        assert f"SetFileInformationByHandle ({cause})" in caplog.messages[0]


@pytest.mark.skipif(sys.platform != "win32", reason="requires real Win32 CreateFileW")
def test_win_read_regular_file_live_on_windows(tmp_path: Path) -> None:
    """Exercise real Win32 CreateFileW + GetFileInformationByHandle + ReadFile on Windows."""
    reg = tmp_path / "owner.json"
    reg.write_bytes(b'{"hello":"win32"}')
    assert _fs._win_read_regular_file(reg, max_bytes=64) == ("ok", b'{"hello":"win32"}')
    assert _fs._win_read_regular_file(reg, max_bytes=4) == ("oversized", None)

    subdir = tmp_path / "a_dir"
    subdir.mkdir()
    assert _fs._win_read_regular_file(subdir, max_bytes=64) == ("invalid", None)

    with pytest.raises(FileNotFoundError):
        _fs._win_read_regular_file(tmp_path / "missing.json", max_bytes=64)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX umask and mode bits")
def test_lock_and_locktmp_dirs_are_never_world_writable_under_umask_000(tmp_path: Path) -> None:
    """strif-165v: `0o775` dir creation keeps `<lock>` and `<lock>/held` non-world-writable even at umask 0."""
    lock_path = tmp_path / "umask_zero.lock"
    old_umask = os.umask(0)
    try:
        container = ml._ensure_container_dir(lock_path)
        assert not (os.lstat(container).st_mode & stat.S_IWOTH)
        lease = acquire_xflock(lock_path, timeout=0.0)
        try:
            assert not (os.lstat(_held(lock_path)).st_mode & stat.S_IWOTH)
        finally:
            assert lease.release() is True
    finally:
        os.umask(old_umask)
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX O_NOFOLLOW")
def test_bsd_nofollow_emlink_treated_as_symlink_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """strif-165v: FreeBSD `EMLINK` (and NetBSD `EFTYPE`) from `O_NOFOLLOW` are treated like `ELOOP`."""
    lock_path = tmp_path / "bsd_emlink.lock"
    lease = acquire_xflock(lock_path)
    owner_path = _owner_file(lock_path, lease.token)
    real_open = os.open

    def emlink_on_target(target: Path) -> Any:
        def wrapped(
            path: os.PathLike[str] | str,
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            if Path(path) == target:
                raise OSError(errno.EMLINK, "simulated FreeBSD O_NOFOLLOW symlink", os.fspath(path))
            if dir_fd is None:
                return real_open(path, flags, mode)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        return wrapped

    # 1. `_read_regular_file` treats EMLINK on owner file as non-fatal `"invalid"`, so
    #    `_inspect_lock_path(..., raise_on_error=True)` classifies it as `"unexpected"`.
    monkeypatch.setattr("os.open", emlink_on_target(owner_path))
    assert _fs._read_regular_file(owner_path) == ("invalid", None)
    insp = ml._inspect_lock_path(lock_path, raise_on_error=True)
    assert insp.kind == "unexpected"

    # 2. `_inspect_lock_path` treats EMLINK from `os.lstat` as `not_a_dir`.
    real_lstat = os.lstat

    def emlink_lstat(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> os.stat_result:
        if Path(path) == lock_path:
            raise OSError(errno.EMLINK, "simulated EMLINK", os.fspath(path))
        return real_lstat(path) if dir_fd is None else real_lstat(path, dir_fd=dir_fd)

    monkeypatch.setattr("os.lstat", emlink_lstat)
    assert ml._inspect_lock_path(lock_path, raise_on_error=True).kind == "not_a_dir"
    assert _fs._touch_dir_nofollow(lock_path) is False

    monkeypatch.undo()
    assert lease.release() is True
    assert _entries(tmp_path) == []


def test_timing_rejects_bool_and_timeout_max_and_does_not_mutate_global_random(
    tmp_path: Path,
) -> None:
    """
    strif-165v: `_validate_timing()` rejects `bool` and values `> threading.TIMEOUT_MAX`,
    and contended backoff jitter never advances global `random.getstate()`.
    """
    lock_path = tmp_path / "timing_prng.lock"
    for bad_timeout, bad_poll in (
        (True, 0.05),
        (False, 0.05),
        (0.1, True),
        (0.1, False),
        (threading.TIMEOUT_MAX + 1.0, 0.05),
        (0.1, threading.TIMEOUT_MAX + 1.0),
    ):
        with pytest.raises(ValueError):
            acquire_xflock(lock_path, timeout=bad_timeout, poll_interval=bad_poll)

    # Contended acquisition sleeps with jitter without mutating global `random` state.
    holder = acquire_xflock(lock_path)
    try:
        random.seed(123456)
        state_before = random.getstate()
        with pytest.raises(LockTimeoutError):
            acquire_xflock(lock_path, timeout=0.04, poll_interval=0.005)
        assert random.getstate() == state_before
    finally:
        assert holder.release() is True
    assert _entries(tmp_path) == []


def test_prune_expired_sidecars_caps_work_per_acquire_and_drains_across_passes(
    tmp_path: Path,
) -> None:
    """strif-165v: `_prune_expired_sidecars()` caps per-call work to 64 expired entries."""
    lock_path = tmp_path / "prune_cap.lock"
    locktmp = _locktmp(lock_path)
    locktmp.mkdir()
    now_s = time.time() + 10_000.0
    total = 80
    for i in range(total):
        tok = f"20260101T000000Z-{i:06d}-cap{i:03d}"
        if i % 2 == 0:
            stage = locktmp / f"stage-{tok}"
            stage.mkdir()
            (stage / f"{LOCK_OWNER_FILE_PREFIX}{tok}.json").write_bytes(b"")
        else:
            (locktmp / f"retire-{tok}.json").write_bytes(b"")

    assert len(list(locktmp.iterdir())) == total
    # Pass 1 processes at most 64 expired candidates, leaving 16 for the next acquire.
    assert ml._prune_expired_sidecars(lock_path, now_s=now_s) is True
    remaining = len(list(locktmp.iterdir()))
    assert remaining == total - ml._MAX_PRUNE_CANDIDATES_PER_ACQUIRE

    # Pass 2 drains the remaining 16.
    assert ml._prune_expired_sidecars(lock_path, now_s=now_s) is True
    assert list(locktmp.iterdir()) == []


def test_prune_reads_a_bounded_number_of_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A huge `.locktmp/` of names that xflock ignores does not slow down every acquire."""
    lock_path = tmp_path / "x.lock"
    locktmp = _locktmp(lock_path)
    locktmp.mkdir()
    limit = ml._MAX_PRUNE_CANDIDATES_PER_ACQUIRE * ml._MAX_PRUNE_SCAN_MULTIPLIER
    names_read = [0]

    def ignored_entries() -> Iterator[SimpleNamespace]:
        for i in range(2 * limit):
            names_read[0] += 1
            yield SimpleNamespace(name=f".nfs{i:08x}")

    def scandir(path: Any) -> contextlib.AbstractContextManager[Iterator[SimpleNamespace]]:
        assert path == locktmp
        return contextlib.nullcontext(ignored_entries())

    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", scandir)
        assert ml._prune_expired_sidecars(lock_path, now_s=time.time()) is False
    assert names_read == [limit]


def test_serialize_in_process_release_resets_after_native_c_fork(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """strif-165v: `_serialize_in_process_release()` resets `_RELEASE_LOCKS` if PID changed via C fork."""
    lock_path = tmp_path / "native_fork.lock"
    stale_key = "stale-from-parent"
    stale_lock = threading.RLock()
    ml._RELEASE_LOCKS[stale_key] = (stale_lock, 1)
    monkeypatch.setattr(ml, "_release_locks_pid", os.getpid() + 1)
    try:
        with ml._serialize_in_process_release(lock_path):
            assert stale_key not in ml._RELEASE_LOCKS
            assert ml._release_locks_pid == os.getpid()
        assert ml._RELEASE_LOCKS == {}
    finally:
        ml._RELEASE_LOCKS.pop(stale_key, None)


#
# ---- Review Q1, Q3, Q5, Q6 Regression Tests ----


def test_q3_cloned_vm_earlier_boot_requires_local_fs_and_token_before_boot_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Review Q3: Earlier-boot reclaim requires BOTH a verified local non-shared filesystem AND a
    token timestamp strictly before `my_boot_time - 60s`, preventing cloned VMs with a baked
    machine ID from taking each other's live locks.
    """
    # 1. Token timestamp parsing.
    parsed = _protocol._parse_token_timestamp_utc("20200102T030405Z-500000-abc123")
    assert parsed is not None
    assert abs(parsed - 1577934245.5) < 1e-6
    assert _protocol._parse_token_timestamp_utc("not-a-token") is None
    assert _protocol._parse_token_timestamp_utc("20200230T000000Z-000000-badcal") is None

    # 2. Live host boot-time helper returns a plausible Unix timestamp < now on Linux and macOS.
    # Windows has no boot ID in its records, so no rule there needs the boot time.
    live_boot = _liveness._get_current_boot_time_utc()
    if sys.platform == "win32":
        assert live_boot is None
    else:
        assert live_boot is not None and 0 < live_boot <= time.time() + 1.0

    # 3. Platform local-FS verifier unit checks (Linux statfs + mountinfo, macOS statfs, Windows).
    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "linux")
        magic_box = [0xEF53]  # EXT4_SUPER_MAGIC
        mountinfo_box: list[str | None] = [
            "29 1 254:0 / /my\\040work rw,relatime shared:1 - ext4 /dev/vda1 rw\n"
        ]

        def fake_linux_statfs(_path: bytes, buf: Any) -> int:
            ctypes.c_ulong.from_buffer(buf).value = magic_box[0]
            return 0

        fake_linux_libc = SimpleNamespace(statfs=fake_linux_statfs, statfs64=fake_linux_statfs)

        def _fake_cdll(*_args: Any, **_kwargs: Any) -> SimpleNamespace:
            return fake_linux_libc

        m.setattr(ctypes, "CDLL", _fake_cdll)
        m.setattr(_fs, "_read_proc_mountinfo", lambda: mountinfo_box[0])

        def fake_mount_id(_path: Path) -> str:
            return "29"

        m.setattr(_fs, "_linux_mount_id", fake_mount_id)
        assert _fs._is_verified_local_filesystem(tmp_path) is True
        magic_box[0] = 0x01021994  # TMPFS_MAGIC
        mountinfo_box[0] = "29 1 254:0 / /tmp rw,nosuid - tmpfs tmpfs rw\n"
        assert _fs._is_verified_local_filesystem(tmp_path) is True
        for non_local_magic in (0x6969, 0xFF534D42, 0x65735546, 0x794C7630, 0x01021997):
            # NFS, SMB2, FUSE/virtiofs, overlayfs, 9p -> all fail closed!
            magic_box[0] = non_local_magic
            mountinfo_box[0] = "29 1 254:0 / / rw - ext4 /dev/vda1 rw\n"
            assert _fs._is_verified_local_filesystem(tmp_path) is False

        # strif-urp7 regression: passthrough filesystems (e.g. QEMU v9fs/9p) forward host
        # `statfs` magic (0xEF53 ext4), so `/proc/self/mountinfo` fstype must also be local.
        magic_box[0] = 0xEF53
        for non_local_fstype in (
            "9p",
            "virtiofs",
            "fuse.sshfs",
            "fuse.bindfs",
            "nfs4",
            "cifs",
            "overlay",
            "shiftfs",
        ):
            mountinfo_box[0] = (
                f"29 1 254:0 / /mnt/share rw,relatime shared:4 - {non_local_fstype} share rw\n"
            )
            assert _fs._is_verified_local_filesystem(tmp_path) is False

        # Missing/unreadable mountinfo, unmatched mount ID, or malformed line fail closed.
        mountinfo_box[0] = None
        assert _fs._is_verified_local_filesystem(tmp_path) is False
        mountinfo_box[0] = "30 1 254:0 / / rw - ext4 /dev/vda1 rw\n"
        assert _fs._is_verified_local_filesystem(tmp_path) is False
        mountinfo_box[0] = "29 1 254:0 / / rw no_separator ext4 /dev/vda1 rw\n"
        assert _fs._is_verified_local_filesystem(tmp_path) is False

        # btrfs: mountinfo lists the superblock's device, never a subvolume's own `st_dev`.
        magic_box[0] = 0x9123683E
        mountinfo_box[0] = "29 1 0:99999 / / rw - btrfs /dev/vda1 rw,subvol=/\n"
        assert _fs._is_verified_local_filesystem(tmp_path) is True

    if sys.platform.startswith("linux"):
        assert _fs._linux_mount_fstype(tmp_path)

    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "darwin")
        flags_box = [_fs._MACOS_MNT_LOCAL]
        fstype_box = [b"apfs"]

        def fake_macos_statfs(_path: bytes, buf: Any) -> int:
            struct.pack_into("@I", buf, _fs._MACOS_STATFS64_FLAGS_OFFSET, flags_box[0])
            ft = fstype_box[0].ljust(_fs._MACOS_STATFS64_FSTYPE_LEN, b"\x00")
            buf[
                _fs._MACOS_STATFS64_FSTYPE_OFFSET : _fs._MACOS_STATFS64_FSTYPE_OFFSET
                + _fs._MACOS_STATFS64_FSTYPE_LEN
            ] = ft
            return 0

        fake_mac_libc = SimpleNamespace(statfs64=fake_macos_statfs)
        m.setattr(_fs, "_macos_libc", lambda: fake_mac_libc)
        assert _fs._is_verified_local_filesystem(tmp_path) is True
        flags_box[0] = 0  # not MNT_LOCAL
        assert _fs._is_verified_local_filesystem(tmp_path) is False
        flags_box[0] = _fs._MACOS_MNT_LOCAL
        fstype_box[0] = b"smbfs"
        assert _fs._is_verified_local_filesystem(tmp_path) is False
        fstype_box[0] = b"macfuse"
        assert _fs._is_verified_local_filesystem(tmp_path) is False

    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "win32")
        assert _fs._is_verified_local_filesystem(Path(r"C:\work\a.lock")) is False

    # 4. End-to-end acquisition matrix: cloned VM vs non-local FS vs genuine earlier boot + 60s edge.
    lock_path = tmp_path / "q3_clone.lock"
    boot_time = 1_700_000_000.0
    local_fs_box = [True]

    def _no_pidns() -> None:
        return None

    def _check_local_fs(_path: Path) -> bool:
        return local_fs_box[0]

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(_liveness, "_local_host", lambda: "clone-vm.example")
    monkeypatch.setattr(_liveness, "_local_machine_id", lambda: "a" * 32)
    monkeypatch.setattr(_liveness, "_local_boot_id", lambda: _BOOT_ID)
    monkeypatch.setattr(_liveness, "_local_pidns", _no_pidns)
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _check_local_fs)
    monkeypatch.setattr(_liveness, "_get_current_boot_time_utc", lambda: boot_time)

    def _tok_at(unix_s: float, tag: str) -> str:
        from datetime import UTC, datetime

        dt = datetime.fromtimestamp(unix_s, tz=UTC)
        return f"{dt:%Y%m%dT%H%M%SZ}-{dt.microsecond:06d}-{tag}"

    owner_diff_boot: dict[str, object] = {
        "host": "clone-vm.example",
        "pid": os.getpid(),
        "machine_id": "a" * 32,
        "boot_id": _EARLIER_BOOT_ID,
        "pidns": None,
        "timens": None,
        "start": None,
    }

    # (a) Cloned VM: different boot_id + recent token (within 60s or after boot) on local FS -> unknown!
    for label, ts in (("afterboot", boot_time + 10.0), ("margin59", boot_time - 59.0)):
        tok = _tok_at(ts, label)
        _write_owner_record(
            lock_path,
            _dead_owner_record(tok, **owner_diff_boot),
        )
        assert (
            _liveness._probe_owner_liveness(owner_diff_boot, lock_path=lock_path, token=tok) is None
        )
        with pytest.raises(LockTimeoutError) as exc_info:
            acquire_xflock(lock_path, timeout=0.0)
        assert exc_info.value.holder_state == "unknown"
        assert release_xflock(lock_path, token=tok) is True

    # (b) Non-local FS: different boot_id + old token (< boot_time - 60s) -> unknown (NOT reclaimed)!
    local_fs_box[0] = False
    old_tok = _tok_at(boot_time - 61.0, "oldnonlocal")
    _write_owner_record(
        lock_path,
        _dead_owner_record(old_tok, **owner_diff_boot),
    )
    assert (
        _liveness._probe_owner_liveness(owner_diff_boot, lock_path=lock_path, token=old_tok) is None
    )
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.0)
    assert exc_info.value.holder_state == "unknown"

    # (c) Verified local FS + old token (< boot_time - 60s) -> proven dead & reclaimed!
    local_fs_box[0] = True
    assert (
        _liveness._probe_owner_liveness(owner_diff_boot, lock_path=lock_path, token=old_tok)
        is False
    )
    lease = acquire_xflock(lock_path, timeout=0.0)
    assert lease.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize(
    "foreign_name",
    [".DS_Store", "Thumbs.db", ".nfs000000000001", "foreign.tmp"],
)
def test_q5_release_retires_owner_despite_foreign_sibling_entries(
    tmp_path: Path, foreign_name: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    Review Q5: Foreign entries inside `<lock>/` must never prevent retiring `owner-<token>.json`.
    Release retires the token record, marks the handle released, cleans `.locktmp/`, and raises
    `ForeignEntriesLeftoverError` naming the remaining foreign entry so transient junk self-heals.
    """
    # 1. Split XfLock.release() retires owner file and marks handle released despite foreign entry.
    lock_a = tmp_path / f"split_{foreign_name.lstrip('.')}.lock"
    lease = acquire_xflock(lock_a, timeout=0.5)
    foreign_path = _held(lock_a) / foreign_name
    foreign_path.write_bytes(b"junk")

    with pytest.raises(ForeignEntriesLeftoverError) as exc_info:
        lease.release()
    assert foreign_name in str(exc_info.value)
    assert "retired" in str(exc_info.value)
    assert exc_info.value.lock_path == lock_a
    assert exc_info.value.entries == (foreign_name,)
    assert lease.released is True
    assert not _owner_file(lock_a, lease.token).exists()
    assert _in_sidecar(lock_a) == []
    # Second release call returns False (already released) rather than re-failing.
    assert lease.release() is False

    # Once the foreign entry vanishes (e.g. transient .nfs*), empty <lock>/held self-heals on acquire.
    foreign_path.unlink()
    reacquired = acquire_xflock(lock_a, timeout=0.5)
    assert reacquired.release() is True

    # 2. Operator release_xflock(token=...) also retires owner file despite foreign sibling.
    lock_b = tmp_path / f"op_{foreign_name.lstrip('.')}.lock"
    held = acquire_xflock(lock_b, timeout=0.5)
    op_foreign = _held(lock_b) / foreign_name
    op_foreign.write_bytes(b"junk")

    with pytest.raises(ForeignEntriesLeftoverError) as op_exc:
        release_xflock(lock_b, token=held.token)
    assert op_exc.value.entries == (foreign_name,)
    assert not _owner_file(lock_b, held.token).exists()
    assert _in_sidecar(lock_b) == []
    op_foreign.unlink()
    _held(lock_b).rmdir()

    # 3. Context manager normal exit retires owner file, marks released, and raises OSError.
    lock_c = tmp_path / f"ctx_{foreign_name.lstrip('.')}.lock"
    seen_lease: list[XfLock] = []
    with pytest.raises(ForeignEntriesLeftoverError) as ctx_exc:
        with xflock(lock_c, timeout=0.5) as ctx_lease:
            seen_lease.append(ctx_lease)
            (_held(lock_c) / foreign_name).write_bytes(b"junk")
    assert ctx_exc.value.entries == (foreign_name,)
    # The lock is released, so nothing tells the caller to release it by token.
    assert str(lock_c) in str(ctx_exc.value) and seen_lease[0].token in str(ctx_exc.value)
    assert getattr(ctx_exc.value, "__notes__", []) == []
    assert seen_lease[0].released is True
    assert not _owner_file(lock_c, seen_lease[0].token).exists()
    (_held(lock_c) / foreign_name).unlink()
    _held(lock_c).rmdir()

    # 4. If the block raised, its exception carries a note that says the lock is released and
    #    what is left, without telling the caller to release it.
    lock_d = tmp_path / f"body_{foreign_name.lstrip('.')}.lock"
    with (
        caplog.at_level(logging.WARNING, logger="xflock.locking"),
        pytest.raises(ValueError, match="boom") as body_exc,
        xflock(lock_d, timeout=0.5) as body_lease,
    ):
        (_held(lock_d) / foreign_name).write_bytes(b"junk")
        raise ValueError("boom")
    assert body_lease.released is True
    (note,) = getattr(body_exc.value, "__notes__", [])
    assert note.startswith(f"released lock {lock_d} ") and repr(foreign_name) in note
    assert "failed to release" not in note and "release_xflock(" not in note
    assert [record.getMessage() for record in caplog.records] == [note]
    (_held(lock_d) / foreign_name).unlink()
    _held(lock_d).rmdir()
    assert _entries(tmp_path) == []


def test_q5_release_handles_appledouble_sibling_entry(tmp_path: Path) -> None:
    """
    Review Q5: AppleDouble `._*` siblings never block retiring `owner-<token>.json`. On macOS,
    `rmdir()` removes orphaned `._*` entries automatically (self-healing to `True`); on other
    filesystems, release retires the owner record, marks the handle released, and raises
    `ForeignEntriesLeftoverError`.
    """
    lock_path = tmp_path / "appledouble.lock"
    lease = acquire_xflock(lock_path, timeout=0.5)
    ad_path = _held(lock_path) / "._owner"
    ad_path.write_bytes(b"appledouble")

    try:
        released = lease.release()
    except ForeignEntriesLeftoverError as exc:
        assert "._owner" in str(exc)
        assert exc.token == lease.token
        assert "._owner" in exc.entries
        assert lease.released is True
        assert not _owner_file(lock_path, lease.token).exists()
        ad_path.unlink()
        _held(lock_path).rmdir()
    else:
        assert released is True
        assert lease.released is True
        assert not _held(lock_path).exists()
    assert _entries(tmp_path) == []


def test_q5_release_returns_true_when_successor_acquires_before_rmdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If `rmdir(<lock>/held)` hits ENOTEMPTY because a successor already acquired, release returns True."""
    lock_path = tmp_path / "q5_successor.lock"
    lease = acquire_xflock(lock_path, timeout=0.5)
    real_rmdir = os.rmdir
    successor_tok = _protocol._new_lock_token()

    def rmdir_after_successor(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path) == _held(lock_path) and not any(_held(lock_path).iterdir()):
            _write_owner_record(lock_path, _dead_owner_record(successor_tok))
        real_rmdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "rmdir", rmdir_after_successor)
    assert lease.release() is True
    assert lease.released is True
    monkeypatch.setattr(os, "rmdir", real_rmdir)
    assert _owner_file(lock_path, successor_tok).is_file()
    assert release_xflock(lock_path, token=successor_tok) is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize(
    "fail_errno", [e for e in (errno.ENOSPC, getattr(errno, "EDQUOT", None)) if e is not None]
)
def test_release_on_a_full_disk_unlinks_the_record_in_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_errno: int
) -> None:
    """
    On a full disk, XFS and btrfs refuse the retire rename but not an unlink. Release, operator
    release, and reclaim of a dead holder's lock then unlink the record in `<lock>/held`.
    """
    lock_path = tmp_path / "x.lock"
    real_rename = os.rename

    def full_disk(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            raise OSError(fail_errno, os.strerror(fail_errno), str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    # The Windows retire rename does not call `os.rename`.
    monkeypatch.setattr(_fs, "_rename_file_exclusive_on_win32", full_disk)

    held = acquire_xflock(lock_path)
    assert held.release() is True
    assert _entries(tmp_path) == []

    held = acquire_xflock(lock_path)
    assert release_xflock(lock_path, token=held.token) is True
    assert _entries(tmp_path) == []

    _write_owner_record(lock_path, _dead_owner_record(_protocol._new_lock_token()))
    with xflock(lock_path, timeout=0.5):
        pass
    assert _entries(tmp_path) == []

    held = acquire_xflock(lock_path)
    (_held(lock_path) / "notes.txt").write_bytes(b"foreign")
    with pytest.raises(ForeignEntriesLeftoverError, match=r"notes\.txt"):
        held.release()
    assert held.released is True
    assert [p.name for p in _held(lock_path).iterdir()] == ["notes.txt"]


def test_q6_rename_enospc_into_existing_locktmp_falls_back_and_body_exception_gets_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Review Q6: ENOSPC on retire rename into `<lock>/` falls back to direct
    unlink; if release still fails after a body exception, `__notes__` carries the token hint.
    """
    lock_path = tmp_path / "q6_rename_enospc.lock"
    locktmp = _locktmp(lock_path)
    real_rename = os.rename

    # 1. Existing container + ENOSPC on retire rename -> falls back to direct unlink!
    lease = acquire_xflock(lock_path, timeout=0.5)
    locktmp.mkdir(exist_ok=True)

    def enospc_on_retire(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            raise OSError(errno.ENOSPC, "No space left on device")
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", enospc_on_retire)
    assert lease.release() is True
    assert not _held(lock_path).exists()
    assert _in_sidecar(lock_path) == []
    monkeypatch.setattr("os.rename", real_rename)

    # 2. Body exception + unrecoverable release failure -> body exception propagates with __notes__.
    seen_token = [""]

    def eio_on_retire(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst).name.startswith("retire-"):
            raise OSError(errno.EIO, "I/O failure during release")
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", eio_on_retire)
    with pytest.raises(ValueError, match="body failed") as exc_info:
        with xflock(lock_path, timeout=0.5) as held:
            seen_token[0] = held.token
            raise ValueError("body failed")
    monkeypatch.setattr("os.rename", real_rename)

    notes = getattr(exc_info.value, "__notes__", [])
    assert len(notes) == 1
    assert str(lock_path) in notes[0]
    assert seen_token[0] in notes[0]
    assert f"release_xflock({str(lock_path)!r}, token={seen_token[0]!r})" in notes[0]
    assert release_xflock(lock_path, token=seen_token[0]) is True
    assert _entries(tmp_path) == []


#
# ---- Review Q7, Q10, Q11 Regression Tests ----


def test_q7_release_succeeds_across_remount_or_changed_dev_ino(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Review Q7: `XfLock.release()` and `xflock()` exit must NOT fail with `LockLostError`
    when `(st_dev, st_ino)` of `<lock>` changes during the hold (automount/NFS remount,
    FAT/exFAT/SMB `noserverino`) while `owner-<token>.json` stays intact.
    """
    # 1. Split handle: replace held directory inode underneath while keeping owner-<token>.json intact.
    lock_a = tmp_path / "remount_split.lock"
    lease = acquire_xflock(lock_a, timeout=0.5)
    orig_stat = os.lstat(_held(lock_a))
    owner_bytes = _owner_file(lock_a, lease.token).read_bytes()

    recreated = tmp_path / "recreated_inode"
    recreated.mkdir()
    (recreated / f"{LOCK_OWNER_FILE_PREFIX}{lease.token}.json").write_bytes(owner_bytes)
    shutil.rmtree(_held(lock_a))
    recreated.rename(_held(lock_a))
    assert (os.lstat(_held(lock_a)).st_dev, os.lstat(_held(lock_a)).st_ino) != (
        orig_stat.st_dev,
        orig_stat.st_ino,
    )

    assert lease.release() is True
    assert lease.released is True
    assert not _held(lock_a).exists()

    # 2. Context manager exit with mocked remounted st_dev/st_ino succeeds without LockLostError.
    lock_b = tmp_path / "remount_ctx.lock"
    real_lstat = os.lstat
    shift_dev_ino = [False]

    def shifted_lstat(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> Any:
        st = real_lstat(path) if dir_fd is None else real_lstat(path, dir_fd=dir_fd)
        if shift_dev_ino[0] and Path(path) in {lock_b, _held(lock_b)}:
            return SimpleNamespace(
                st_mode=st.st_mode,
                st_dev=st.st_dev + 99,
                st_ino=st.st_ino + 12345,
                st_mtime=st.st_mtime,
                st_ctime=st.st_ctime,
                st_size=st.st_size,
                st_uid=st.st_uid,
                st_gid=st.st_gid,
            )
        return st

    monkeypatch.setattr("os.lstat", shifted_lstat)
    with xflock(lock_b, timeout=0.5) as ctx_lease:
        shift_dev_ino[0] = True
    monkeypatch.setattr("os.lstat", real_lstat)
    assert ctx_lease.released is True
    assert not _held(lock_b).exists()
    assert _entries(tmp_path) == []


def test_q10_xflock_public_surface_is_minimal(tmp_path: Path) -> None:
    """
    Review Q10: `XfLock` publicly exposes ONLY `lock_path`, `token`, `released`, and `release()`.
    `dev`, `ino`, and `pid` are not public fields or public constructor parameters.
    """
    public_fields = [f.name for f in dataclasses.fields(XfLock) if not f.name.startswith("_")]
    assert public_fields == ["lock_path", "token"]
    init_public_params = [
        name for name in inspect.signature(XfLock).parameters if not name.startswith("_")
    ]
    assert init_public_params == ["lock_path", "token"]

    lock_path = tmp_path / "q10.lock"
    lease = acquire_xflock(lock_path, timeout=0.5)
    try:
        assert lease.lock_path == lock_path
        assert isinstance(lease.token, str) and _protocol._is_valid_token(lease.token)
        assert lease.released is False
        assert not hasattr(lease, "dev")
        assert not hasattr(lease, "ino")
        assert not hasattr(lease, "pid")
        assert "dev=" not in repr(lease) and "ino=" not in repr(lease) and "pid=" not in repr(lease)
    finally:
        assert lease.release() is True
    assert lease.released is True
    assert _entries(tmp_path) == []


def test_q12_failed_empty_dir_rmdir_sleeps_instead_of_spinning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Review Q12: When an empty `<lock>/held` directory cannot be replaced by rename nor removed by
    `rmdir` (e.g. `EBUSY` mount point or Windows open handle), the contention loop sleeps with
    jitter rather than spinning at 100% CPU.
    """
    lock_path = tmp_path / "busy_empty.lock"
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")
    _held(lock_path).mkdir()

    real_rename = os.rename
    real_rmdir = os.rmdir
    rename_attempts = [0]
    rmdir_attempts = [0]

    def eexist_on_empty_lock(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst) == _held(lock_path):
            rename_attempts[0] += 1
            raise OSError(errno.ENOTEMPTY, "simulated unreplaceable empty mount point", str(dst))
        if src_dir_fd is None and dst_dir_fd is None:
            real_rename(src, dst)
        else:
            real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def ebusy_on_empty_lock(path: os.PathLike[str] | str, *, dir_fd: int | None = None) -> None:
        if Path(path) == _held(lock_path):
            rmdir_attempts[0] += 1
            raise OSError(errno.EBUSY, "Device or resource busy", str(path))
        if dir_fd is None:
            real_rmdir(path)
        else:
            real_rmdir(path, dir_fd=dir_fd)

    monkeypatch.setattr("os.rename", eexist_on_empty_lock)
    monkeypatch.setattr("os.rmdir", ebusy_on_empty_lock)

    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(lock_path, timeout=0.08, poll_interval=0.02)
    assert exc_info.value.holder_state == "contended"
    # With poll_interval=0.02 (jitter 0.01-0.03s) over 0.08s, attempts stay small (~3-10), never spinning.
    assert 1 <= rename_attempts[0] <= 15
    assert 1 <= rmdir_attempts[0] <= 15

    # When rmdir succeeds on an empty `<lock>`, immediate retry still succeeds even at timeout=0.0.
    monkeypatch.setattr("os.rmdir", real_rmdir)
    monkeypatch.setattr("os.rename", real_rename)
    lease = acquire_xflock(lock_path, timeout=0.0)
    assert lease.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize(
    ("err_no", "err_msg"),
    [
        (errno.EMFILE, "Too many open files"),
        (errno.EIO, "Input/output error"),
    ],
)
def test_q13_inspection_io_error_reports_unknown_not_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err_no: int, err_msg: str
) -> None:
    """
    Review Q13: Operational `OSError`s (`EMFILE`, `EIO`, etc.) during lock inspection produce
    `kind="io_error"` and `LockTimeoutError(holder_state="unknown")`, never `holder_state="invalid"`
    with advice to delete a live lock.
    """
    lock_path = tmp_path / f"io_err_{err_no}.lock"
    holder = acquire_xflock(lock_path, timeout=0.5)
    try:
        owner_file = _owner_file(lock_path, holder.token)
        real_read = _fs._read_regular_file
        real_listdir = os.listdir

        def fail_read(
            path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES
        ) -> tuple[Literal["ok", "invalid", "oversized"], bytes | None]:
            if path == owner_file:
                raise OSError(err_no, err_msg, str(path))
            return real_read(path, max_bytes)

        monkeypatch.setattr(_fs, "_read_regular_file", fail_read)
        insp_read = ml._inspect_lock_path(lock_path)
        assert insp_read.kind == "io_error"
        assert err_msg in insp_read.detail
        with pytest.raises(LockTimeoutError) as exc_read:
            acquire_xflock(lock_path, timeout=0.0)
        assert exc_read.value.holder_state == "unknown"
        assert exc_read.value.holder_token is None
        msg_read = str(exc_read.value)
        assert err_msg in msg_read
        assert "not a valid" not in msg_read
        assert "stop every process" not in msg_read

        monkeypatch.setattr(_fs, "_read_regular_file", real_read)

        def fail_listdir(path: Any = ".") -> list[str]:
            if not isinstance(path, int) and Path(path) == _held(lock_path):
                raise OSError(err_no, err_msg, str(path))
            return real_listdir(path)

        monkeypatch.setattr("os.listdir", fail_listdir)
        insp_dir = ml._inspect_lock_path(lock_path)
        assert insp_dir.kind == "io_error"
        with pytest.raises(LockTimeoutError) as exc_dir:
            acquire_xflock(lock_path, timeout=0.0)
        assert exc_dir.value.holder_state == "unknown"
        assert exc_dir.value.holder_token is None
        assert err_msg in str(exc_dir.value)
        assert "not a valid" not in str(exc_dir.value)
        monkeypatch.setattr("os.listdir", real_listdir)
    finally:
        assert holder.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.parametrize("err_no", [errno.EEXIST, errno.ENOTEMPTY])
def test_q14_lost_reply_eexist_or_enotempty_completes_own_handoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    err_no: int,
) -> None:
    """
    Review Q14: If publish `os.rename(stage, lock_path)` actually committed on disk but raised
    `EEXIST` or `ENOTEMPTY`, `_handle_contention` detects our own token and completes the
    handoff even at `timeout=0.0` instead of timing out and stranding our lock.
    """
    lock_path = tmp_path / "lost_reply_eexist.lock"
    real_rename = os.rename
    injected = [False]

    def commit_then_raise(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if src_dir_fd is None and dst_dir_fd is None:
            real_rename(src, dst)
        else:
            real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if Path(dst) == _held(lock_path) and not injected[0]:
            injected[0] = True
            if err_no == errno.EEXIST:
                raise FileExistsError(errno.EEXIST, "File exists", str(dst))
            raise OSError(errno.ENOTEMPTY, "Directory not empty", str(dst))

    monkeypatch.setattr("os.rename", commit_then_raise)
    lease = acquire_xflock(lock_path, timeout=0.0)
    try:
        assert injected == [True]
        assert _owner_file(lock_path, lease.token).is_file()
    finally:
        monkeypatch.setattr("os.rename", real_rename)
        assert lease.release() is True
    assert _entries(tmp_path) == []


def test_q15_prune_throttled_per_interval_skipped_on_timeout_zero_and_avoids_hol_starvation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Review Q15:
    1. `timeout == 0` skips sidecar pruning completely.
    2. `timeout > 0` throttles pruning to at most once per quarter of the retention per path/process.
    3. The sidecar scan advances past >64 unprunable expired entries without starving
       later prunable expired entries.
    """
    lock_path = tmp_path / "throttled.lock"
    prune_calls = [0]
    real_prune = ml._prune_expired_sidecars

    def spy_prune(
        path: Path,
        *,
        now_s: float | None = None,
        exclude_names: frozenset[str] = ml._EMPTY_NAMES,
        max_entries: int | None = ml._MAX_PRUNE_CANDIDATES_PER_ACQUIRE,
        file_mode: int = ml._OWNER_FILE_MODE,
    ) -> bool:
        prune_calls[0] += 1
        return real_prune(
            path,
            now_s=now_s,
            exclude_names=exclude_names,
            max_entries=max_entries,
            file_mode=file_mode,
        )

    monkeypatch.setattr(ml, "_prune_expired_sidecars", spy_prune)

    # 1. `timeout == 0` never invokes pruning.
    lease0 = acquire_xflock(lock_path, timeout=0.0)
    assert lease0.release() is True
    assert prune_calls == [0]

    # 2. `timeout > 0` prunes once, not again within a quarter of the retention, and again after it.
    fake_mono = [1000.0]
    monkeypatch.setattr(ml.time, "monotonic", lambda: fake_mono[0])

    lease1 = acquire_xflock(lock_path, timeout=0.5)
    assert lease1.release() is True
    assert prune_calls == [1]

    fake_mono[0] += 890.0
    lease2 = acquire_xflock(lock_path, timeout=0.5)
    assert lease2.release() is True
    assert prune_calls == [1]

    fake_mono[0] += 20.0
    lease3 = acquire_xflock(lock_path, timeout=0.5)
    assert lease3.release() is True
    assert prune_calls == [2]

    # 3. Unprunable expired entries (>64) at head of `.locktmp/` never starve valid expired entries.
    monkeypatch.undo()
    hol_lock = tmp_path / "hol.lock"
    locktmp = _locktmp(hol_lock)
    locktmp.mkdir()
    unprunable_count = ml._MAX_PRUNE_CANDIDATES_PER_ACQUIRE + 6
    prunable_count = 10
    for i in range(unprunable_count):
        tok = f"20260101T000000Z-{i:06d}-holbad{i:03d}"
        stage = locktmp / f"stage-{tok}"
        stage.mkdir()
        # Foreign file inside stage-* makes `_prune_verified_sidecar_dir()` refuse to delete it.
        (stage / "foreign-keep.txt").write_text("keep", encoding="utf-8")
    for i in range(prunable_count):
        tok = f"20260101T000000Z-{i:06d}-holok{i:03d}"
        stage = locktmp / f"stage-{tok}"
        stage.mkdir()
        (stage / f"{LOCK_OWNER_FILE_PREFIX}{tok}.json").write_bytes(b"")

    assert ml._prune_expired_sidecars(hol_lock, now_s=time.time() + 10_000.0) is True
    remaining_names = sorted(p.name for p in locktmp.iterdir())
    assert len(remaining_names) == unprunable_count
    assert all("holbad" in n for n in remaining_names)


def test_q16_process_identity_cached_per_fork_generation() -> None:
    """
    Review Q16: the constant per-process identity is cached per `(_fork_generation,
    os.getpid())` across acquisitions and liveness polls, and invalidated on
    `_after_fork_in_child()`.
    """
    _liveness._clear_identity_cache()
    assert _liveness._self_identity_cache is None
    rec1 = _liveness._build_owner_identity()
    snap1 = _liveness._self_identity_cache
    assert snap1 is not None
    rec2 = _liveness._build_owner_identity()
    assert rec1 == rec2
    assert _liveness._self_identity_cache is snap1
    # Probing owner liveness reuses the exact same cached identity object.
    assert _liveness._probe_owner_liveness(rec1) is True
    assert _liveness._self_identity_cache is snap1
    # Simulated fork clears cache and rotates fork generation so the child recomputes.
    ml._after_fork_in_child()
    assert _liveness._self_identity_cache is None
    rec3 = _liveness._build_owner_identity()
    snap3 = _liveness._self_identity_cache
    assert snap3 is not None and snap3 is not snap1
    assert rec3["pid"] == os.getpid()


def test_linux_smb_transient_eio_retried_only_on_smb_mounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Linux `cifs_rename2` maps transient SMB2 `STATUS_SHARING_VIOLATION` / `STATUS_DELETE_PENDING`
    collisions to `EIO`. Verify `_retire_lock()` retries transient `EIO` on SMB mounts while
    still propagating `EIO` immediately on local filesystems.
    """
    lock_path = tmp_path / "smb_eio.lock"
    lease = acquire_xflock(lock_path, timeout=0.5)
    real_rename = os.rename
    eio_hits = [0]

    def fail_retire_eio_twice(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if (
            Path(src).parent == _held(lock_path)
            and Path(dst).name.startswith("retire-")
            and eio_hits[0] < 2
        ):
            eio_hits[0] += 1
            raise OSError(errno.EIO, "Input/output error")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", fail_retire_eio_twice)

    def _smb_mount(_p: Path) -> bool:
        return True

    _simulate_linux_smb(monkeypatch, _smb_mount)

    assert lease.release() is True
    assert eio_hits == [2]
    assert not _held(lock_path).exists()

    # Persistent EIO (a handle that the server never gives up): release raises and can be
    # retried. It must not unlink the record in place, which could block `<lock>/held` for good.
    persistent_lock = tmp_path / "smb_persistent_eio.lock"
    persistent_lease = acquire_xflock(persistent_lock, timeout=0.5)
    persistent_hits = [0]

    def fail_retire_eio_always(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(src).parent == _held(persistent_lock) and Path(dst).name.startswith("retire-"):
            persistent_hits[0] += 1
            raise OSError(errno.EIO, "Input/output error")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", fail_retire_eio_always)
    with monkeypatch.context() as m:
        m.setattr(ml, "_SMB_LEAKED_HANDLE_WAIT_S", 0.1)
        with pytest.raises(OSError) as persistent_exc:
            persistent_lease.release()
    assert persistent_exc.value.errno == errno.EIO
    assert persistent_hits[0] > 1
    assert _owner_file(persistent_lock, persistent_lease.token).exists()
    monkeypatch.setattr("os.rename", real_rename)
    assert persistent_lease.release() is True
    assert not _held(persistent_lock).exists()
    assert _in_sidecar(persistent_lock) == []

    # On non-SMB mounts, EIO must still propagate immediately without retrying.
    local_lock = tmp_path / "local_eio.lock"
    local_lease = acquire_xflock(local_lock, timeout=0.5)
    local_hits = [0]

    def fail_local_eio(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(src).parent == _held(local_lock) and Path(dst).name.startswith("retire-"):
            local_hits[0] += 1
            raise OSError(errno.EIO, "Input/output error")
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", fail_local_eio)

    def _non_smb_mount(_p: Path) -> bool:
        return False

    _simulate_linux_smb(monkeypatch, _non_smb_mount)
    with pytest.raises(OSError) as exc_info:
        local_lease.release()
    assert exc_info.value.errno == errno.EIO
    assert local_hits == [1]
    monkeypatch.setattr("os.rename", real_rename)
    assert release_xflock(local_lock, token=local_lease.token) is True


def test_smb_synthetic_inode_change_and_enotdir_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Live Linux CIFS/SMB 3.0 regressions:
    1. Mid-inspection synthetic `st_ino` change (`cifs_autodisable_serverino` / `noserverino`)
       must not cause `_inspect_lock_path` to return `"absent"` or `release()` to raise
       `LockLostError`.
    2. Transient `NotADirectoryError` (`ENOTDIR`) on Linux SMB `os.rename(stage, lock)` when
       `<lock>` is a real directory or absent retries as contention while real regular files
       still raise `NotADirectoryError`.
    """
    _simulate_linux_smb(monkeypatch)

    # 1. Mid-inspection st_ino change (like CIFS autodisabling serverino between lstat calls).
    lock_ino = tmp_path / "ino_shift.lock"
    real_lstat = os.lstat
    lstat_calls = [0]

    with xflock(lock_ino, timeout=1.0) as lease:

        def shifting_lstat(
            p: os.PathLike[str] | str, *, dir_fd: int | None = None
        ) -> os.stat_result:
            st = real_lstat(p, dir_fd=dir_fd)
            if Path(p) in {lock_ino, _held(lock_ino)}:
                lstat_calls[0] += 1
                vals = list(st)
                vals[1] = st.st_ino + lstat_calls[0] * 1000
                extra: dict[str, Any] = {}
                for attr in ("st_file_attributes", "st_reparse_tag"):
                    if hasattr(st, attr):
                        extra[attr] = getattr(st, attr)
                return os.stat_result(vals, extra) if extra else os.stat_result(vals)
            return st

        monkeypatch.setattr("os.lstat", shifting_lstat)
        insp = ml._inspect_lock_path(lock_ino, raise_on_error=True, tokens=(lease.token,))
        assert insp.kind == "valid"
        assert insp.token == lease.token
        # Context exit release() must succeed cleanly without LockLostError.
    monkeypatch.setattr("os.lstat", real_lstat)
    assert not _held(lock_ino).exists()

    # 2. Transient Linux SMB ENOTDIR on os.rename(stage, held) when held is absent/directory.
    lock_enotdir = tmp_path / "smb_enotdir.lock"
    real_rename = os.rename
    enotdir_hits = [0]

    def fail_enotdir_once(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst) == _held(lock_enotdir) and enotdir_hits[0] == 0:
            enotdir_hits[0] += 1
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", str(src), None, str(dst))
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.rename", fail_enotdir_once)
    with xflock(lock_enotdir, timeout=1.0):
        assert enotdir_hits == [1]

    # A real regular file at the lock path on SMB still raises NotADirectoryError after a recheck.
    monkeypatch.setattr(_fs, "_SMB_NOT_A_DIR_RECHECK_S", 0.2)
    monkeypatch.setattr("os.rename", real_rename)
    reg_file = tmp_path / "real_file.lock"
    reg_file.write_text("not a dir", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        acquire_xflock(reg_file, timeout=1.0)


def test_linux_smb_transient_non_directory_lstat_is_rechecked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Live Linux SMB 3.0 `SIGKILL` stress regression: a contended `os.rename(stage, lock)` raised
    `ENOTDIR` and the follow-up inspection briefly saw a non-directory at `<lock>`, so `acquire`
    raised `NotADirectoryError` although no regular file ever existed there. A non-directory
    reading on SMB must persist across rechecks before acquire trusts it; a real regular file
    still raises, and other filesystems still fail on the first reading.
    """
    lock_path = tmp_path / "smb_non_dir.lock"
    reg_file = tmp_path / "regular"
    reg_file.write_text("x", encoding="utf-8")
    real_lstat = os.lstat
    real_rename = os.rename
    stale_reads = [0]
    enotdir_hits = [0]
    on_smb = [True]

    def _smb_mount(_p: Path) -> bool:
        return on_smb[0]

    def stale_lstat(p: os.PathLike[str] | str, *, dir_fd: int | None = None) -> os.stat_result:
        if Path(p) == _held(lock_path) and stale_reads[0] > 0:
            stale_reads[0] -= 1
            return real_lstat(reg_file)
        return real_lstat(p, dir_fd=dir_fd)

    def fail_enotdir_once(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(dst) == _held(lock_path) and enotdir_hits[0] == 0:
            enotdir_hits[0] += 1
            stale_reads[0] = 2
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", str(src), None, str(dst))
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    _simulate_linux_smb(monkeypatch, _smb_mount)
    monkeypatch.setattr("os.lstat", stale_lstat)
    monkeypatch.setattr("os.rename", fail_enotdir_once)
    with xflock(lock_path, timeout=5.0):
        assert enotdir_hits == [1]
        assert stale_reads == [0]
    assert not _held(lock_path).exists()

    # A real regular file on SMB is still refused.
    with pytest.raises(NotADirectoryError):
        acquire_xflock(reg_file, timeout=5.0)

    # Off SMB, the first ENOTDIR is authoritative.
    on_smb[0] = False
    enotdir_hits[0] = 0
    with pytest.raises(NotADirectoryError):
        acquire_xflock(lock_path, timeout=5.0)
    assert enotdir_hits == [1]


def _always_true(_path: Path) -> bool:
    return True


def _never_local(_path: Path) -> bool:
    return False


def _simulate_linux_smb(
    monkeypatch: pytest.MonkeyPatch, on_smb: Callable[[Path], bool] = _always_true
) -> None:
    """Make xflock take the answer of `on_smb` for whether a path is on a Linux SMB mount."""

    def may_look_into(path: Path) -> bool:
        return not on_smb(path)

    monkeypatch.setattr(_fs, "_is_linux_smb_filesystem", on_smb)
    monkeypatch.setattr(_fs, "_may_look_into", may_look_into)


def test_refresh_does_not_list_or_touch_a_local_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only network drives show stale entries. Listing a large local directory is slow."""
    calls: list[str] = []

    def record(name: str) -> Callable[..., list[str]]:
        def call(*_args: Any, **_kwargs: Any) -> list[str]:
            calls.append(name)
            return []

        return call

    monkeypatch.setattr("os.listdir", record("listdir"))
    monkeypatch.setattr("os.utime", record("utime"))
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _always_true)
    _fs._revalidate_parent_dir(tmp_path)
    _fs._drop_stale_dir_cache(tmp_path, tmp_path / "child")
    assert calls == []
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _never_local)
    _fs._revalidate_parent_dir(tmp_path)
    assert "listdir" in calls


def test_linux_statfs_type_is_read_at_the_width_of_the_machine() -> None:
    """s390x has a 32-bit `f_type` followed by `f_bsize`; elsewhere `f_type` is a native word."""
    ext4, smb2, bsize = 0xEF53, 0xFE534D42, 4096
    decode = _fs._decode_linux_statfs_type
    for magic in (ext4, smb2):
        s390x = struct.pack(">IIQQ", magic, bsize, 1, 1)
        assert decode(s390x, machine="s390x", byteorder="big", word_size=8) == magic
        ppc64 = struct.pack(">QQQ", magic, bsize, 1)
        assert decode(ppc64, machine="ppc64", byteorder="big", word_size=8) == magic
        x86_64 = struct.pack("<QQQ", magic, bsize, 1)
        assert decode(x86_64, machine="x86_64", byteorder="little", word_size=8) == magic
        i686 = struct.pack("<IIQ", magic, bsize, 1)
        assert decode(i686, machine="i686", byteorder="little", word_size=4) == magic
    # A signed 32-bit `f_type` with the high bit set is sign-extended in a 64-bit word.
    extended = struct.pack("<q", smb2 - (1 << 32))
    assert decode(extended, machine="x86_64", byteorder="little", word_size=8) == smb2


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux mountinfo")
def test_mountinfo_carriage_return_cannot_forge_a_mount(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kernel does not escape `\\r` in mount paths, so it must not start a new line."""
    forged = b"7 1 0:7 /evil\r42 1 0:9 / /x rw - ext4 forged rw\n"
    real = b"42 1 0:9 / /mnt rw,relatime shared:1 - 9p host rw\n"
    real_read_bytes = Path.read_bytes

    def fake_read_bytes(self: Path) -> bytes:
        if str(self) == "/proc/self/mountinfo":
            return forged + real
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", fake_read_bytes)

    def fake_mount_id(_path: Path) -> str:
        return "42"

    monkeypatch.setattr(_fs, "_linux_mount_id", fake_mount_id)
    assert _fs._linux_mount_fstype(tmp_path) == "9p"


def test_acquire_refuses_a_fuse_mount(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A FUSE mount is refused at the start of an acquire, before it makes a parent directory there.
    A release does not look at it.
    """
    held = acquire_xflock(tmp_path / "held.lock", timeout=0)
    mount = [tmp_path]

    def statfs_magic(path: Path) -> int | None:
        return 0x65735546 if path.is_relative_to(mount[0]) else None

    monkeypatch.setattr(_fs, "_linux_statfs_magic", statfs_magic)
    for lock_path in (tmp_path / "x.lock", tmp_path / "a" / "b" / "x.lock"):
        with pytest.raises(OSError, match="FUSE mount") as refused:
            acquire_xflock(lock_path, timeout=0, make_parents=True)
        assert refused.value.errno == errno.ENOTSUP
        assert refused.value.filename == str(tmp_path)
    assert _entries(tmp_path) == [tmp_path / "held.lock"]
    # A parent directory that turns out to be on a FUSE mount once it is made is refused too.
    mount[0] = tmp_path / "c"
    with pytest.raises(OSError, match="FUSE mount"):
        acquire_xflock(tmp_path / "c" / "x.lock", timeout=0, make_parents=True)
    assert _entries(tmp_path) == [tmp_path / "c", tmp_path / "held.lock"]
    assert list((tmp_path / "c").iterdir()) == []
    assert held.release() is True


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux statfs")
def test_linux_statfs_is_repeated_after_eintr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A signal in `statfs`, which FUSE allows, must not make a FUSE mount look like another one."""
    expected = _fs._linux_statfs_magic(tmp_path)
    assert expected is not None
    real_statfs = ctypes.CDLL(None, use_errno=True).statfs
    real_statfs.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    calls: list[bytes] = []

    def statfs(path: bytes, buf: Any) -> int:
        calls.append(path)
        if len(calls) == 1:
            ctypes.set_errno(errno.EINTR)
            return -1
        return int(real_statfs(path, buf))

    class Ctypes:
        def __getattr__(self, name: str) -> Any:
            return getattr(ctypes, name)

        def CDLL(self, *_args: Any, **_kwargs: Any) -> Any:  # noqa: N802
            return SimpleNamespace(statfs=statfs, statfs64=statfs)

    monkeypatch.setattr(_fs, "_import_ctypes", Ctypes)
    assert _fs._linux_statfs_magic(tmp_path) == expected
    assert calls == [os.fsencode(tmp_path)] * 2


@pytest.mark.parametrize("refusal", [errno.ENOTDIR, errno.ENOTEMPTY])
def test_linux_smb_acquire_waits_out_a_cached_non_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusal: int
) -> None:
    """
    An SMB client can cache a wrong file type for `<lock>` for a second. `acquire` must not
    raise `NotADirectoryError` for it, but must for a real regular file. If the timeout ends
    before the two can be told apart, it is a timeout.
    """
    lock_path = tmp_path / "cached.lock"
    reg_file = tmp_path / "regular"
    reg_file.write_text("x", encoding="utf-8")
    real_lstat = os.lstat
    real_rename = os.rename
    stale_until = [0.0]
    stale_duration = [0.3]

    def stale_lstat(p: Any, *, dir_fd: int | None = None) -> os.stat_result:
        if Path(p) == _held(lock_path) and time.monotonic() < stale_until[0]:
            return real_lstat(reg_file)
        return real_lstat(p, dir_fd=dir_fd)

    def refuse_once(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path) and stale_until[0] == 0.0:
            stale_until[0] = time.monotonic() + stale_duration[0]
            raise OSError(refusal, os.strerror(refusal), str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    _simulate_linux_smb(monkeypatch)
    monkeypatch.setattr("os.lstat", stale_lstat)
    monkeypatch.setattr("os.rename", refuse_once)
    with xflock(lock_path, timeout=5.0):
        assert time.monotonic() >= stale_until[0] > 0.0

    stale_duration[0] = 5.0
    for timeout in (0.0, 0.2):
        stale_until[0] = 0.0
        began = time.monotonic()
        with pytest.raises(LockTimeoutError, match="SMB mount can say so wrongly") as caught:
            acquire_xflock(lock_path, timeout=timeout)
        assert caught.value.holder_state == "unknown"
        assert time.monotonic() - began < timeout + 1.0, "the recheck ignored the timeout"
        assert not getattr(caught.value, "__notes__", [])
    stale_duration[0] = 0.3
    stale_until[0] = 0.0
    assert acquire_xflock(lock_path, timeout=5.0).release() is True

    monkeypatch.setattr(_fs, "_SMB_NOT_A_DIR_RECHECK_S", 0.2)
    with pytest.raises(NotADirectoryError):
        acquire_xflock(reg_file, timeout=5.0)
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(NotADirectoryError):
        acquire_xflock(link, timeout=0.0)


def test_linux_smb_locktmp_that_looks_like_a_file_is_rechecked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same wrong answer about `<lock>` container, for acquire and for release."""
    lock_path = tmp_path / "x.lock"
    reg_file = tmp_path / "regular"
    reg_file.write_text("x", encoding="utf-8")
    real_lstat = os.lstat
    wrong_until = 0.0

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        is_wrong = Path(path) == lock_path and time.monotonic() < wrong_until
        return real_lstat(reg_file if is_wrong else path, *args, **kwargs)

    _simulate_linux_smb(monkeypatch)
    monkeypatch.setattr(os, "lstat", lstat)
    lock_path.mkdir()
    (lock_path / ".xflock-f02").write_bytes(b"")
    wrong_until = time.monotonic() + 0.3
    held = acquire_xflock(lock_path, timeout=5.0)
    assert time.monotonic() >= wrong_until
    wrong_until = time.monotonic() + 0.3
    assert held.release() is True
    assert time.monotonic() >= wrong_until

    wrong_until = float("inf")
    for timeout in (0.0, 0.2):
        began = time.monotonic()
        with pytest.raises(LockTimeoutError, match="SMB mount can say so wrongly"):
            acquire_xflock(lock_path, timeout=timeout)
        assert time.monotonic() - began < timeout + 1.0, "the recheck ignored the timeout"
    assert _fs._SMB_NOT_A_DIR_RECHECK_S == 4.0
    monkeypatch.setattr(_fs, "_SMB_NOT_A_DIR_RECHECK_S", 0.2)
    with pytest.raises(NotADirectoryError, match="lock path"):
        acquire_xflock(lock_path, timeout=5.0)


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB is simulated on POSIX only")
def test_linux_smb_acquire_waits_out_a_refused_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Samba refuses the publish of a free lock while another process has the previous `<lock>/held` open.
    That can last longer than any fixed time, so only the caller's deadline ends the wait.
    """
    lock_path = tmp_path / "refused.lock"
    real_rename = os.rename
    now = time.monotonic()
    free_at = now + 60.0

    def advance(seconds: float) -> None:
        nonlocal now
        now += seconds

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path) and now < free_at:
            raise PermissionError(errno.EACCES, "Permission denied", str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    _simulate_linux_smb(monkeypatch)
    monkeypatch.setattr("os.rename", rename)
    monkeypatch.setattr(ml.time, "monotonic", lambda: now)
    monkeypatch.setattr(ml.time, "sleep", advance)
    with xflock(lock_path, timeout=90.0):
        assert now >= free_at
    free_at = float("inf")
    with pytest.raises(LockTimeoutError, match="was refused with .*Permission denied"):
        acquire_xflock(lock_path, timeout=90.0)
    monkeypatch.undo()
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
def test_a_wrong_loss_at_the_end_of_a_with_block_can_be_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "x.lock"
    real_lstat = os.lstat
    held: list[XfLock] = []

    def absent(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == _held(lock_path):
            raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
        return real_lstat(path, *args, **kwargs)

    with pytest.raises(ml.LockLostError):
        with xflock(lock_path) as handle:
            held.append(handle)
            monkeypatch.setattr(os, "lstat", absent)
    monkeypatch.setattr(os, "lstat", real_lstat)
    assert _held(lock_path).exists()
    assert held[0].release() is True
    assert not _held(lock_path).exists()


def test_linux_smb_release_outlasts_a_leaked_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A handle leaked by a killed process blocks the release rename until the server gives up on
    it. Release must wait longer than its usual limit, and never unlink the record in place.
    """
    lock_path = tmp_path / "leaked.lock"
    handle = acquire_xflock(lock_path, timeout=5.0)
    owner_path = _owner_file(lock_path, handle.token)
    real_rename, real_unlink = os.rename, os.unlink
    freed_at = time.monotonic() + 0.4
    refused = [0]

    def refused_until_freed(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(src) == owner_path and time.monotonic() < freed_at:
            refused[0] += 1
            raise OSError(errno.EIO, "Input/output error", str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    def no_unlink_in_place(target: Any, **kwargs: Any) -> None:
        assert Path(target) != owner_path
        real_unlink(target, **kwargs)

    _simulate_linux_smb(monkeypatch)
    monkeypatch.setattr(_fs, "_WIN_RETRY_S", 0.05)
    monkeypatch.setattr("os.rename", refused_until_freed)
    monkeypatch.setattr("os.unlink", no_unlink_in_place)
    assert handle.release() is True
    assert refused[0] > 1
    assert not _held(lock_path).exists()


def _fail_on_a_look_into(monkeypatch: pytest.MonkeyPatch, lock_path: Path) -> None:
    """Fail if anything lists `<lock>` or `<lock>/held`, or opens `<lock>/held` or files in it."""
    held = _held(lock_path)

    def guarded_dir(real: Callable[..., Any]) -> Callable[..., Any]:
        def call(path: Any = ".", *args: Any, **kwargs: Any) -> Any:
            if not isinstance(path, int) and Path(path) in (lock_path, held):
                pytest.fail(f"{real.__name__}() of {path} looks into the lock")
            return real(path, *args, **kwargs)

        return call

    def guarded_open(real: Callable[..., Any]) -> Callable[..., Any]:
        def call(path: Any = ".", *args: Any, **kwargs: Any) -> Any:
            if not isinstance(path, int):
                p = Path(path)
                if p in (lock_path, held) or p.parent == held:
                    pytest.fail(f"{real.__name__}() of {path} looks into the lock")
            return real(path, *args, **kwargs)

        return call

    for module, name in [(os, "listdir"), (os, "scandir")]:
        monkeypatch.setattr(module, name, guarded_dir(getattr(module, name)))
    for module, name in [(os, "open"), (io, "open")]:
        monkeypatch.setattr(module, name, guarded_open(getattr(module, name)))


def _forbid_a_look_into(monkeypatch: pytest.MonkeyPatch, lock_path: Path) -> None:
    """Simulate a Linux SMB mount, and fail the test if anything looks into `lock_path`."""
    _simulate_linux_smb(monkeypatch)
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _never_local)
    _fail_on_a_look_into(monkeypatch, lock_path)


def _leave_dead_lock(lock_path: Path) -> None:
    code = f"import os, xflock; xflock.acquire_xflock({str(lock_path)!r}); os._exit(0)"
    subprocess.run([sys.executable, "-c", code], check=True)


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB is simulated on POSIX only")
def test_linux_smb_held_lock_is_never_listed_or_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A look into `<lock>` while others publish or release can block the kernel of an SMB client for
    good. So nobody looks, a dead holder keeps the lock, and an operator releases it.
    """
    lock_path = tmp_path / "held.lock"
    _leave_dead_lock(lock_path)
    dead_token = _only_owner_file(lock_path).name[len("owner-") : -len(".json")]
    _forbid_a_look_into(monkeypatch, lock_path)
    now = time.monotonic()

    def advance(seconds: float) -> None:
        nonlocal now
        now += seconds

    monkeypatch.setattr(ml.time, "monotonic", lambda: now)
    monkeypatch.setattr(ml.time, "sleep", advance)

    def times_out(timeout: float) -> None:
        with pytest.raises(LockTimeoutError, match="does not look for the holder") as exc_info:
            acquire_xflock(lock_path, timeout=timeout)
        assert exc_info.value.holder_state == "contended"
        assert exc_info.value.holder_token is None

    times_out(0.0)
    times_out(30.0)
    assert release_xflock(lock_path, token=dead_token) is True
    held = acquire_xflock(lock_path, timeout=0.0)
    times_out(0.0)
    times_out(30.0)
    assert release_xflock(lock_path, token=dead_token) is False
    assert held.release() is True
    monkeypatch.undo()
    assert _entries(tmp_path) == []


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux statfs")
def test_linux_smb_mount_that_fails_statfs_is_not_looked_into(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A soft SMB mount can fail `statfs` while it reconnects. Whichever check meets that, nobody
    looks into the lock: a waiter does not take over the lock of a dead holder, and a release does
    not list a lock that a foreign entry keeps.
    """
    lock_path = tmp_path / "held.lock"
    _leave_dead_lock(lock_path)
    record = _only_owner_file(lock_path)
    calls = 0
    fails: tuple[int, ...] = ()

    def statfs_magic(_path: Path) -> int | None:
        nonlocal calls
        calls += 1
        return None if calls in fails else 0xFE534D42

    now = time.monotonic()

    def advance(seconds: float) -> None:
        nonlocal now
        now += seconds

    monkeypatch.setattr(ml.time, "monotonic", lambda: now)
    monkeypatch.setattr(ml.time, "sleep", advance)
    monkeypatch.setattr(_fs, "_linux_statfs_magic", statfs_magic)
    _fail_on_a_look_into(monkeypatch, lock_path)
    for check in itertools.count(1):
        # The check asks for the parent, then for `<lock>` itself.
        calls, fails = 0, (check, check + 1)
        with pytest.raises(LockTimeoutError, match="does not look for the holder") as exc_info:
            acquire_xflock(lock_path, timeout=0.5)
        assert (exc_info.value.holder_state, exc_info.value.holder_token) == ("contended", None)
        if check > calls:
            break
    fails = ()
    assert release_xflock(lock_path, token=record.name[len("owner-") : -len(".json")]) is True
    for check in itertools.count(1):
        lease = acquire_xflock(lock_path, timeout=0.0)
        os.mkdir(_held(lock_path) / "junk")
        calls, fails = 0, (check, check + 1)
        assert lease.release() is True
        fails = ()
        os.rmdir(_held(lock_path) / "junk")
        if check > calls:
            break
    monkeypatch.undo()
    assert _entries(tmp_path) == [lock_path]


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB is simulated on POSIX only")
def test_linux_smb_release_raises_an_lstat_error_of_its_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    On Linux SMB, release looks for its record by name only. An error of `lstat` other than a
    missing file does not say that the record is gone, so release raises it and keeps the lock.
    """
    lock_path = tmp_path / "eio.lock"
    _forbid_a_look_into(monkeypatch, lock_path)
    monkeypatch.setattr(_fs, "_WIN_RETRY_S", 0.05)
    held = acquire_xflock(lock_path, timeout=0.0)
    record = _owner_file(lock_path, held.token)
    real_lstat = os.lstat

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == record:
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
        return real_lstat(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "lstat", lstat)
        with pytest.raises(OSError) as exc_info:
            release_xflock(lock_path, token=held.token)
    assert exc_info.value.errno == errno.EIO
    assert held.release() is True
    monkeypatch.undo()
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB is simulated on POSIX only")
def test_linux_smb_release_counts_only_a_regular_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    On Linux SMB, release knows its record by name. Only a regular file counts: a directory with
    that name does not hold the lock, and release leaves it in place.
    """
    lock_path = tmp_path / "planted.lock"
    token = _protocol._new_lock_token()
    planted = _owner_file(lock_path, token)
    planted.mkdir(parents=True)
    _forbid_a_look_into(monkeypatch, lock_path)
    assert release_xflock(lock_path, token=token) is False
    monkeypatch.undo()
    assert _entries(_held(lock_path)) == [planted]


@pytest.mark.skipif(sys.platform == "win32", reason="Linux SMB is simulated on POSIX only")
@pytest.mark.parametrize("there", ["nothing", "successor", "cached record"])
def test_linux_smb_lost_release_is_settled_by_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, there: str
) -> None:
    """
    Somebody else has released the lock. For a second after that, `lstat` on another mount can
    still show the record, while each change to it fails.
    """
    lock_path = tmp_path / "lost.lock"
    _forbid_a_look_into(monkeypatch, lock_path)
    held = acquire_xflock(lock_path)
    record = _owner_file(lock_path, held.token)
    real_lstat = os.lstat
    cached = {
        lock_path: real_lstat(lock_path),
        _held(lock_path): real_lstat(_held(lock_path)),
        record: real_lstat(record),
    }
    assert release_xflock(lock_path, token=held.token) is True
    successor = acquire_xflock(lock_path) if there == "successor" else None

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        return cached.get(Path(path)) or real_lstat(path, *args, **kwargs)

    if there == "cached record":
        monkeypatch.setattr(os, "lstat", lstat)
    began = time.monotonic()
    assert held.release() is False
    assert time.monotonic() - began < 0.5
    monkeypatch.undo()
    assert successor is None or successor.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Linux-only code: needs a no-follow utime")
@pytest.mark.parametrize("record_is_gone", [False, True])
def test_linux_smb_release_survives_missing_file_errors_between_refusals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, record_is_gone: bool
) -> None:
    """
    Missing-file errors must not end a release early while the lock is still held. If the
    record is really gone and only the listing is stale, release reports the loss at once.
    """
    lock_path = tmp_path / "vanish.lock"
    handle = acquire_xflock(lock_path)
    owner_path = _owner_file(lock_path, handle.token)
    real_rename, real_listdir, real_unlink = os.rename, os.listdir, os.unlink
    tries = [0]

    def failing_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(src) == owner_path:
            tries[0] += 1
            if record_is_gone and owner_path.exists():
                real_unlink(owner_path)
            if tries[0] == 1 and not record_is_gone:
                raise OSError(errno.EIO, "Input/output error", str(src), None, str(dst))
            if tries[0] < 10:
                raise FileNotFoundError(errno.ENOENT, "No such file", str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    def stale_listdir(target: str | os.PathLike[str] = ".") -> list[str]:
        names = real_listdir(target)
        if record_is_gone and Path(target) == _held(lock_path) and not names:
            return [owner_path.name]
        return names

    _simulate_linux_smb(monkeypatch)
    monkeypatch.setattr("os.rename", failing_rename)
    monkeypatch.setattr("os.listdir", stale_listdir)
    assert handle.release() is not record_is_gone
    # A real loss is noticed long before the ten tries that a held lock survives.
    assert tries[0] < 5 if record_is_gone else tries[0] == 10


def test_linux_smb_failed_acquire_shares_one_limit_for_its_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An interrupt right after the lock was taken must not wait for the limit three times."""
    lock_path = tmp_path / "interrupted.lock"
    real_rename = os.rename
    began = [0.0]

    def refuse_retire(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(src).parent == _held(lock_path):
            raise OSError(errno.EIO, "Input/output error", str(src), None, str(dst))
        real_rename(src, dst, **kwargs)

    def interrupted(*_args: Any, **_kwargs: Any) -> None:
        began[0] = time.monotonic()
        raise KeyboardInterrupt

    _simulate_linux_smb(monkeypatch)
    monkeypatch.setattr(ml, "_SMB_LEAKED_HANDLE_WAIT_S", 0.5)
    monkeypatch.setattr("os.rename", refuse_retire)
    monkeypatch.setattr(ml, "_maybe_prune_expired_sidecars", interrupted)
    with pytest.raises(KeyboardInterrupt):
        acquire_xflock(lock_path, fsync=False)
    assert 0.4 < time.monotonic() - began[0] < 1.0


def test_linux_smb_release_rechecks_transient_non_directory_lstat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    `strif-13by`: a single transient non-directory `os.lstat` reading on Linux SMB during
    `release()` must be rechecked before raising `NotADirectoryError` and stranding the lock.
    Real regular files still raise `NotADirectoryError`.
    """
    lock_path = tmp_path / "smb_release_non_dir.lock"
    reg_file = tmp_path / "regular_release"
    reg_file.write_text("x", encoding="utf-8")
    real_lstat = os.lstat
    on_smb = [True]
    stale_reads = [0]

    def _smb_mount(_p: Path) -> bool:
        return on_smb[0]

    def stale_lstat(p: os.PathLike[str] | str, *, dir_fd: int | None = None) -> os.stat_result:
        if Path(p) == _held(lock_path) and stale_reads[0] > 0:
            stale_reads[0] -= 1
            return real_lstat(reg_file)
        return real_lstat(p, dir_fd=dir_fd)

    _simulate_linux_smb(monkeypatch, _smb_mount)

    # 1. Transient non-dir reading on release() initial inspection recovers cleanly.
    lease = acquire_xflock(lock_path, timeout=5.0)
    monkeypatch.setattr("os.lstat", stale_lstat)
    stale_reads[0] = 2
    assert lease.release() is True
    assert stale_reads == [0]
    assert not _held(lock_path).exists()

    # 2. Transient non-dir reading on `<lock>/` and syscall ENOTDIR on retire rename/unlink.
    monkeypatch.setattr("os.lstat", real_lstat)
    lease_lt = acquire_xflock(lock_path, timeout=5.0)
    lt_stale = [1]

    def stale_locktmp_lstat(
        p: os.PathLike[str] | str, *, dir_fd: int | None = None
    ) -> os.stat_result:
        if Path(p) == lock_path and lt_stale[0] > 0:
            lt_stale[0] -= 1
            return real_lstat(reg_file)
        return real_lstat(p, dir_fd=dir_fd)

    real_rename = os.rename
    retire_enotdir = [1]

    def enotdir_once_on_retire(
        src: os.PathLike[str] | str,
        dst: os.PathLike[str] | str,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if Path(src).parent == _held(lock_path) and retire_enotdir[0] > 0:
            retire_enotdir[0] -= 1
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", str(src), None, str(dst))
        real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr("os.lstat", stale_locktmp_lstat)
    monkeypatch.setattr("os.rename", enotdir_once_on_retire)
    assert lease_lt.release() is True
    assert lt_stale == [0]
    assert retire_enotdir == [0]
    assert not _held(lock_path).exists()
    monkeypatch.setattr("os.rename", real_rename)

    # 3. Real regular file on SMB still raises NotADirectoryError on release_xflock.
    monkeypatch.setattr("os.lstat", real_lstat)
    with pytest.raises(NotADirectoryError):
        release_xflock(reg_file, token=lease_lt.token)

    # 4. Off SMB, release looks only once more, when it inspects the lock.
    on_smb[0] = False
    lease3 = acquire_xflock(lock_path, timeout=5.0)
    monkeypatch.setattr("os.lstat", stale_lstat)
    stale_reads[0] = 2
    with pytest.raises(NotADirectoryError):
        lease3.release()
    monkeypatch.setattr("os.lstat", real_lstat)
    assert release_xflock(lock_path, token=lease3.token) is True


def test_commit_rename_transient_enoent_revalidates_and_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    strif-zc3f regression: shared/virtualized mounts (such as 9p) can return a transient
    `FileNotFoundError` from `os.rename(stage, lock)` while both `<parent>` and `stage`
    remain intact. That is contention. Lost-reply commits reconcile even if `stage` looked
    cached, and a missing parent still raises `FileNotFoundError`.
    """
    real_rename = os.rename
    real_stat = os.stat

    # 1. Transient ENOENT (2x) while parent and stage exist -> retries and acquires cleanly.
    lock_path = tmp_path / "ninep.lock"
    enoent_left = [2]

    def transient_enoent_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path) and enoent_left[0] > 0:
            enoent_left[0] -= 1
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(src))
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", transient_enoent_rename)
    lease = acquire_xflock(lock_path, timeout=2.0)
    monkeypatch.setattr("os.rename", real_rename)
    assert enoent_left == [0]
    assert lease.release() is True
    assert _entries(tmp_path) == []

    # 2. Lost-reply commit where rename actually succeeded on server while stale cache says stage exists.
    lost_lock = tmp_path / "ninep_lost.lock"
    stale_stage: list[Path | None] = [None]

    def lost_reply_rename(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lost_lock):
            real_rename(src, dst, *args, **kwargs)
            stale_stage[0] = Path(src)
            raise FileNotFoundError(errno.ENOENT, "lost reply", str(src))
        real_rename(src, dst, *args, **kwargs)

    def stale_cached_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if stale_stage[0] is not None and path == stale_stage[0]:
            path = _held(lost_lock)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr("os.rename", lost_reply_rename)
    monkeypatch.setattr("os.stat", stale_cached_stat)
    lease2 = acquire_xflock(lost_lock, timeout=2.0)
    monkeypatch.setattr("os.rename", real_rename)
    monkeypatch.setattr("os.stat", real_stat)
    assert lease2.release() is True
    assert _entries(tmp_path) == []

    # 3. Missing parent directory raises FileNotFoundError immediately on attempt 1.
    gone_parent = tmp_path / "vanishing_parent"
    gone_parent.mkdir()
    gone_lock = gone_parent / "app.lock"
    gone_calls = [0]

    def remove_parent_and_enoent(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(gone_lock):
            gone_calls[0] += 1
            shutil.rmtree(gone_parent)
            raise FileNotFoundError(errno.ENOENT, "parent gone", str(dst))
        real_rename(src, dst, *args, **kwargs)

    monkeypatch.setattr("os.rename", remove_parent_and_enoent)
    with pytest.raises(FileNotFoundError):
        acquire_xflock(gone_lock, timeout=2.0)
    monkeypatch.setattr("os.rename", real_rename)
    assert gone_calls == [1]


def _patch_stale_dir(
    monkeypatch: pytest.MonkeyPatch, stale: Path, uses: Callable[[str, str], bool]
) -> list[int]:
    """
    Make `mkdir`/`rename` calls selected by `uses(src, dst)` fail with `ENOENT` until `stale`'s
    timestamp is set, as an NFSv4 client does while a directory delegation hides that another
    mount replaced the directory (strif-67ga). Returns a one-item count of failures.
    """
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _never_local)
    failures = [0]
    is_stale = [True]
    real_mkdir, real_rename, real_utime = os.mkdir, os.rename, os.utime

    def fail_if_stale(src: Any, dst: Any) -> None:
        if is_stale[0] and uses(str(src), str(dst)):
            failures[0] += 1
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(dst))

    def fake_mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
        fail_if_stale("", path)
        real_mkdir(path, *args, **kwargs)

    def fake_rename(src: Any, dst: Any) -> None:
        fail_if_stale(src, dst)
        real_rename(src, dst)

    def fake_utime(path: Any, *args: Any, **kwargs: Any) -> None:
        real_utime(path, *args, **kwargs)
        if Path(path) == stale:
            is_stale[0] = False

    monkeypatch.setattr(os, "mkdir", fake_mkdir)
    monkeypatch.setattr(os, "rename", fake_rename)
    monkeypatch.setattr(os, "utime", fake_utime)
    monkeypatch.setattr(os, "supports_follow_symlinks", os.supports_follow_symlinks | {fake_utime})
    return failures


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux NFS client behavior")
def test_release_recovers_from_stale_cached_locktmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path)
    failures = _patch_stale_dir(
        monkeypatch,
        lock_path,
        lambda _src, dst: Path(dst).name.startswith("retire-"),
    )
    # The failed rename also makes the client see <lock>/held as empty until it is refreshed.
    refreshed: list[Path] = []
    real_drop: Callable[..., None] = _fs._drop_stale_dir_cache

    def record_drop(*dirs: Path) -> None:
        refreshed.extend(dirs)
        real_drop(*dirs)

    monkeypatch.setattr(_fs, "_drop_stale_dir_cache", record_drop)
    assert held.release() is True
    assert failures == [1]
    assert _held(lock_path) in refreshed
    assert not _held(lock_path).exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux NFS client behavior")
@pytest.mark.parametrize("stale_errno", [errno.ENOENT, errno.ESTALE, None])
def test_acquire_recovers_from_stale_cached_lock_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stale_errno: int | None
) -> None:
    """
    A dead holder's `<lock>/held` that this mount sees as absent, `ESTALE`, or (`None`) empty until a
    timestamp is set (strif-67ga): the container's, or its own if it looks empty.
    Without the refresh, acquire times out on a dead lock.
    """
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _never_local)
    lock_path = tmp_path / "x.lock"
    code = f"import os, xflock; xflock.acquire_xflock({str(lock_path)!r}); os._exit(0)"
    subprocess.run([sys.executable, "-c", code], check=True)

    is_stale = [True]
    held_dir = _held(lock_path)
    needs_touch = held_dir if stale_errno is None else lock_path
    real_lstat, real_utime = os.lstat, os.utime
    real_listdir = cast("Callable[[Any], list[str]]", os.listdir)

    def fake_listdir(path: Any) -> list[str]:
        if is_stale[0] and stale_errno is None and Path(path) == held_dir:
            return []
        return real_listdir(path)

    def fake_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if is_stale[0] and stale_errno is not None and Path(path) == held_dir:
            raise OSError(stale_errno, os.strerror(stale_errno), str(path))
        return real_lstat(path, *args, **kwargs)

    def fake_utime(path: Any, *args: Any, **kwargs: Any) -> None:
        real_utime(path, *args, **kwargs)
        if Path(path) == needs_touch:
            is_stale[0] = False

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "listdir", fake_listdir)
    monkeypatch.setattr(os, "utime", fake_utime)
    with xflock(lock_path, timeout=2, poll_interval=0.01):
        assert is_stale == [False]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
@pytest.mark.parametrize(
    ("reported", "receipt_fails"),
    [
        (errno.EACCES, False),
        (errno.EBUSY, False),
        (errno.ENOENT, True),
        (errno.EIO, False),
        (errno.ETIMEDOUT, False),
        (errno.EROFS, False),
        (errno.ENOTDIR, False),
        (errno.EEXIST, False),
        (errno.ENOTEMPTY, False),
    ],
)
def test_release_is_not_lost_if_the_retire_rename_ran_but_reported_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reported: int, receipt_fails: bool
) -> None:
    """The receipt in `.locktmp` proves the release, also if its first read fails."""
    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path)
    real_rename, real_receipt = os.rename, ml._verify_retire_receipt
    calls = {"rename": 0, "receipt": 0}

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        real_rename(src, dst, **kwargs)
        calls["rename"] += 1
        raise OSError(reported, os.strerror(reported), str(src), None, str(dst))

    def receipt(locktmp: Path, retire_name: str, *, token: str) -> bool:
        calls["receipt"] += 1
        if receipt_fails and calls["receipt"] == 1:
            return False
        return real_receipt(locktmp, retire_name, token=token)

    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(ml, "_verify_retire_receipt", receipt)
    assert held.release() is True
    assert calls["rename"] == 1
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
def test_retire_rename_failed_leaves_handle_retryable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a receipt, a failed retire rename is reported and the handle can release again."""
    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path)
    renames: list[str] = []

    def rename(src: Any, dst: Any, **_kwargs: Any) -> None:
        renames.append(Path(dst).name)
        raise OSError(errno.EIO, os.strerror(errno.EIO), str(src), None, str(dst))

    with monkeypatch.context() as patched:
        patched.setattr(os, "rename", rename)
        with pytest.raises(OSError) as failed:
            held.release()
    assert failed.value.errno == errno.EIO
    assert len(renames) == 1 and renames[0].startswith("retire-")
    assert held.released is False
    assert _owner_file(lock_path, held.token).is_file()
    assert held.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
@pytest.mark.parametrize("full_disk", [False, True])
def test_release_survives_two_wrong_missing_file_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, full_disk: bool
) -> None:
    """
    On a full disk the wrong answers come after the retire rename failed, and the unlink of the
    record in place gives one more.
    """
    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path)
    real_lstat, real_unlink = os.lstat, os.unlink
    wrong = [0, 0]  # From `lstat` of `<lock>`, and from the unlink of the record.
    armed = [not full_disk]

    def rename(src: Path, dst: Path) -> None:
        armed[0] = True
        raise OSError(errno.ENOSPC, "No space left on device", str(src), None, str(dst))

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if armed[0] and Path(path) == _held(lock_path) and wrong[0] < 2:
            wrong[0] += 1
            raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
        return real_lstat(path, *args, **kwargs)

    def unlink(path: Any, *args: Any, **kwargs: Any) -> None:
        if armed[0] and Path(path).parent == _held(lock_path) and wrong[1] < 1:
            wrong[1] += 1
            raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
        real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    if full_disk:
        monkeypatch.setattr(_fs, "_rename_file_exclusive_on_win32", rename)
        monkeypatch.setattr(os, "unlink", unlink)
    assert held.release() is True
    assert wrong == [2, 1 if full_disk else 0]
    assert not _held(lock_path).exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
def test_full_disk_release_finds_the_receipt_of_its_own_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The retire rename runs but reports `ENOSPC`, and the first read of the receipt fails."""
    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path)
    real_rename, real_receipt = os.rename, ml._verify_retire_receipt
    reads = [0]

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        real_rename(src, dst, **kwargs)
        raise OSError(errno.ENOSPC, "No space left on device", str(src), None, str(dst))

    def receipt(locktmp: Path, retire_name: str, *, token: str) -> bool:
        reads[0] += 1
        return reads[0] > 1 and real_receipt(locktmp, retire_name, token=token)

    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(ml, "_verify_retire_receipt", receipt)
    assert held.release() is True
    assert reads == [2]
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
@pytest.mark.parametrize("wrong_parent", [False, True])
@pytest.mark.parametrize("timeout", [0.0, 5.0])
def test_acquire_never_leaves_its_own_lock_behind_after_a_lost_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, timeout: float, wrong_parent: bool
) -> None:
    """
    The publishing rename runs but reports `ENOENT`, and the next look at `<lock>` or its parent
    wrongly says "missing". `acquire` must then hold that lock, or fail and leave it free.
    """
    lock_path = tmp_path / "x.lock"
    wrong_path = lock_path if wrong_parent else _held(lock_path)
    real_rename, real_lstat, real_stat = os.rename, os.lstat, os.stat
    published: list[str] = []
    wrong = [0]

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        real_rename(src, dst, **kwargs)
        if Path(dst) == _held(lock_path) and not published:
            published.append(Path(src).name.removeprefix("stage-"))
            raise FileNotFoundError(errno.ENOENT, "No such file", str(src), None, str(dst))

    def looks_missing(path: Any) -> bool:
        if isinstance(path, int) or not published or wrong[0] or Path(path) != wrong_path:
            return False
        wrong[0] += 1
        return True

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if not wrong_parent and looks_missing(path):
            raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
        return real_lstat(path, *args, **kwargs)

    def stat_call(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if wrong_parent and looks_missing(path):
            raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "rename", rename)
    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(os, "stat", stat_call)
    if wrong_parent:
        with pytest.raises(FileNotFoundError):
            acquire_xflock(lock_path, timeout=timeout)
    else:
        held = acquire_xflock(lock_path, timeout=timeout)
        assert [held.token] == published, "acquire did not adopt the lock that it had published"
        assert held.release() is True
    assert wrong == [1]
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno injection")
@pytest.mark.parametrize("fault", [errno.ENOENT, errno.ENOTDIR])
def test_release_survives_one_wrong_answer_about_the_lock_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: int
) -> None:
    """
    Fail each `lstat` of `<lock>` in turn during release. One wrong answer must never make
    release report a loss, or leave the lock held.
    """
    real_lstat = os.lstat
    for nth in range(1, 20):
        lock_path = tmp_path / f"x{nth}.lock"
        held = acquire_xflock(lock_path)
        seen = [0]

        def faulty(
            path: Any,
            *args: Any,
            _lock: Path = lock_path,
            _seen: list[int] = seen,
            _nth: int = nth,
            **kwargs: Any,
        ) -> Any:
            if Path(path) == _held(_lock):
                _seen[0] += 1
                if _seen[0] == _nth:
                    raise OSError(fault, os.strerror(fault), str(path))
            return real_lstat(path, *args, **kwargs)

        with monkeypatch.context() as patched:
            patched.setattr(os, "lstat", faulty)
            try:
                released = held.release()
            except OSError:
                released = held.release()  # Raising is allowed when a retry then releases.
        assert released is True, f"lstat #{nth}"
        # An empty leftover directory means unlocked, so check that the lock is free.
        acquire_xflock(lock_path, timeout=0).release()
        if seen[0] < nth:
            assert nth > 1
            return
    raise AssertionError("release made more calls than this test covers")


def test_release_can_be_retried_after_the_parent_was_missing(tmp_path: Path) -> None:
    parent, moved = tmp_path / "parent", tmp_path / "moved"
    parent.mkdir()
    held = acquire_xflock(parent / "x.lock")
    parent.rename(moved)
    assert held.release() is False
    moved.rename(parent)
    assert held.release() is True
    assert _entries(parent) == []


def test_staging_failure_honors_the_timeout_and_names_the_cause(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_mkdir = os.mkdir

    def no_stage(path: Any, *args: Any, **kwargs: Any) -> None:
        if Path(path).name.startswith("stage-"):
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
        real_mkdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "mkdir", no_stage)
    for timeout in (0.0, 0.3):
        started = time.monotonic()
        with pytest.raises(LockTimeoutError, match="could not prepare the lock") as exc_info:
            acquire_xflock(tmp_path / "x.lock", timeout=timeout)
        assert time.monotonic() - started < timeout + 1.0
        assert "another process" not in str(exc_info.value)


def test_invalid_lock_message_never_advises_removal(tmp_path: Path) -> None:
    data_dir = tmp_path / "project-data"
    data_dir.mkdir()
    (data_dir / "important.db").write_text("x")
    with pytest.raises(InvalidLockContainerError) as c_exc:
        acquire_xflock(data_dir, timeout=0)
    assert c_exc.value.reason == "not_a_lock"
    assert "remove" not in str(c_exc.value).lower()
    assert "refusing to initialize" in str(c_exc.value).lower()

    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path)
    record = _only_owner_file(lock_path)
    record.write_text(record.read_text().replace('"xflock":"f02"', '"xflock":"f03"'))
    with pytest.raises(LockTimeoutError, match="newer version.*do not remove it"):
        acquire_xflock(lock_path, timeout=0)
    assert _held(held.lock_path).is_dir()

    # Foreign file inside `<lock>/held` also never advises removal.
    foreign_lock = tmp_path / "foreign.lock"
    foreign_lock.mkdir()
    (foreign_lock / ".xflock-f02").write_bytes(b"")
    _held(foreign_lock).mkdir()
    (_held(foreign_lock) / "important.db").write_text("x")
    with pytest.raises(LockTimeoutError) as exc_info:
        acquire_xflock(foreign_lock, timeout=0)
    assert "remove" not in str(exc_info.value)
    assert "check that this is the path" in str(exc_info.value)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux NFS client behavior")
@pytest.mark.parametrize("operation", ["acquire", "release"])
def test_recovers_when_an_existing_locktmp_looks_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    """`mkdir(<lock>)` says it exists, `lstat` says absent, until the parent is touched."""
    monkeypatch.setattr(_fs, "_is_verified_local_filesystem", _never_local)
    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path) if operation == "release" else None
    if held is None:
        lock_path.mkdir(exist_ok=True)
        (lock_path / ".xflock-f02").write_bytes(b"")

    is_stale = [True]
    real_lstat, real_utime = os.lstat, os.utime

    def fake_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if is_stale[0] and Path(path) == lock_path:
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
        return real_lstat(path, *args, **kwargs)

    def fake_utime(path: Any, *args: Any, **kwargs: Any) -> None:
        real_utime(path, *args, **kwargs)
        if Path(path) == tmp_path:
            is_stale[0] = False

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "utime", fake_utime)
    if held is None:
        held = acquire_xflock(lock_path, timeout=1)
    assert held.release() is True
    assert is_stale == [False]
    assert not _held(lock_path).exists()


def test_live_host_and_machine_id_reflect_post_snapshot_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    strif-2on4 regression: a running process (and any forked child) picks up a rotated
    hostname and machine ID immediately without clearing `_self_identity_cache`.
    """
    _liveness._clear_identity_cache()
    raw_id = [b"0123456789abcdef0123456789abcdef"]
    host_name = ["pre-snapshot.example"]

    def fake_platform_machine_id() -> bytes:
        return raw_id[0]

    monkeypatch.setattr(_liveness, "_platform_machine_id", fake_platform_machine_id)
    if hasattr(os, "uname"):

        def fake_uname() -> SimpleNamespace:
            return SimpleNamespace(nodename=host_name[0])

        monkeypatch.setattr(os, "uname", fake_uname)
    else:

        def fake_gethostname() -> str:
            return host_name[0]

        monkeypatch.setattr(_liveness.socket, "gethostname", fake_gethostname)

    before = _liveness._build_owner_identity()
    snap = _liveness._self_identity_cache
    assert snap is not None
    assert before["host"] == "pre-snapshot.example"
    assert before["machine_id"] == _liveness._hash_machine_id(raw_id[0])
    assert _liveness._probe_owner_liveness(before) is True

    # Simulate VM snapshot restore rotating `/etc/machine-id` and hostname in place.
    raw_id[0] = b"fedcba9876543210fedcba9876543210"
    host_name[0] = "post-snapshot-clone.example"
    after = _liveness._build_owner_identity()
    # Process-constant identity snapshot stayed cached, while host and machine_id updated live.
    assert _liveness._self_identity_cache is snap
    assert after["host"] == "post-snapshot-clone.example"
    assert after["machine_id"] == _liveness._hash_machine_id(raw_id[0])
    assert after["machine_id"] != before["machine_id"]
    # Pre-snapshot holder now fails closed as unknown rather than matching this clone.
    assert _liveness._probe_owner_liveness(before) is None
    assert _liveness._probe_owner_liveness(after) is True


def test_fqkj_enotdir_after_committed_rename_restage_sleep_and_reentrant_prune_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    strif-fqkj regressions:
    - X10: `NotADirectoryError` raised after `os.rename(stage, lock)` already committed is adopted.
    - X14: Repeated restaging sleeps instead of spinning without bound.
    - X15: `_last_prune_guard` is reentrant (safe if re-entered from a same-thread signal handler).
    """
    # X15: _last_prune_guard is reentrant on the same thread.
    # A fork handler replaces the guard, so check both. Never block: a plain lock would hang
    # here instead of failing.
    ml._after_fork_in_child()
    with ml._last_prune_guard:
        assert ml._last_prune_guard.acquire(blocking=False)
        ml._last_prune_guard.release()

    # X10: ENOTDIR raised after os.rename actually moved stage -> lock leaves the lock to this call.
    lock_path = tmp_path / "enotdir_committed.lock"
    real_rename = os.rename

    def commit_then_enotdir(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if Path(dst) == _held(lock_path):
            real_rename(src, dst, *args, **kwargs)
            raise NotADirectoryError(errno.ENOTDIR, "Not a directory", str(dst))
        real_rename(src, dst, *args, **kwargs)

    def not_smb(_p: Path) -> bool:
        return False

    monkeypatch.setattr("os.rename", commit_then_enotdir)
    monkeypatch.setattr(_fs, "_is_linux_smb_filesystem", not_smb)
    lease = acquire_xflock(lock_path, timeout=1.0)
    monkeypatch.setattr("os.rename", real_rename)
    assert _only_owner_file(lock_path) == _owner_file(lock_path, lease.token)
    assert lease.release() is True
    assert _entries(tmp_path) == []

    # X14: Repeated restaging sleeps after the first immediate retry instead of spinning.
    spin_lock = tmp_path / "restage_spin.lock"
    sleeps: list[float] = []
    stage_attempts = [0]
    real_sleep = time.sleep

    def always_vanish(_state: Any) -> bool:
        stage_attempts[0] += 1
        return False

    def record_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        real_sleep(seconds)

    monkeypatch.setattr(ml, "_ensure_fresh_stage", always_vanish)
    monkeypatch.setattr(ml.time, "sleep", record_sleep)
    with pytest.raises(LockTimeoutError):
        acquire_xflock(spin_lock, timeout=0.06)
    assert len(sleeps) >= 1
    assert stage_attempts[0] < 30


#
# ---- Interrupted system calls (`EINTR`, Layer 1 policy) ----


def _interrupted() -> InterruptedError:
    return InterruptedError(errno.EINTR, os.strerror(errno.EINTR))


def _is_owner_name(path: Any) -> bool:
    return Path(path).name.startswith(LOCK_OWNER_FILE_PREFIX)


# For each case: the phase in which one call fails, the `os` function, and which of its calls.
_EINTR_CASES: dict[
    str, tuple[Literal["acquire", "release"], str, Callable[[tuple[Any, ...]], bool]]
] = {
    "publish-rename": ("acquire", "rename", lambda args: Path(args[1]).name == "held"),
    "retire-rename": ("release", "rename", lambda args: _is_owner_name(args[0])),
    "mkdir": ("acquire", "mkdir", lambda args: Path(args[0]).name.startswith("stage-")),
    "rmdir": ("release", "rmdir", lambda args: Path(args[0]).name == "held"),
    "unlink": ("release", "unlink", lambda args: Path(args[0]).name.startswith("retire-")),
    "lstat": ("release", "lstat", lambda args: Path(args[0]).name == "held"),
    "open": ("acquire", "open", lambda args: _is_owner_name(args[0])),
    "fsync": ("acquire", "fsync", lambda args: True),
    "utime": ("release", "utime", lambda args: _is_owner_name(args[0])),
}


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no EINTR")
@pytest.mark.parametrize("case", sorted(_EINTR_CASES))
def test_eintr_layer1_calls_are_reissued(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """A call that fails once with `EINTR` and no effect is issued again at once, unchanged."""
    phase, name, selects = _EINTR_CASES[case]
    lock_path = tmp_path / "x.lock"
    real_call: Callable[..., Any] = getattr(os, name)
    real_mkdir = os.mkdir
    calls: list[tuple[object, ...]] = []
    stages: list[str] = []
    interrupted_at: list[int] = []

    def interrupted_once(*args: Any, **kwargs: Any) -> Any:
        calls.append((*args, *sorted(kwargs.items())))
        if not interrupted_at and selects(args):
            interrupted_at.append(len(calls) - 1)
            raise _interrupted()
        return real_call(*args, **kwargs)

    def count_stages(path: Any, *args: Any, **kwargs: Any) -> None:
        (interrupted_once if name == "mkdir" else real_mkdir)(path, *args, **kwargs)
        if Path(path).name.startswith("stage-"):
            stages.append(Path(path).name)

    def inject() -> None:
        monkeypatch.setattr(os, name, interrupted_once)
        if name == "utime":
            monkeypatch.setattr(
                os, "supports_follow_symlinks", os.supports_follow_symlinks | {interrupted_once}
            )

    if phase == "acquire" and name != "mkdir":
        inject()
    monkeypatch.setattr(os, "mkdir", count_stages)
    held = acquire_xflock(lock_path, timeout=0)
    if phase == "release":
        inject()
    assert held.release() is True

    assert len(interrupted_at) == 1
    at = interrupted_at[0]
    assert calls[at + 1] == calls[at]
    assert stages == [f"stage-{held.token}"]
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no EINTR")
def test_eintr_after_applied_publish_rename_reconciles_by_own_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The publish rename is applied, then interrupted: its repeat finds the stage gone."""
    lock_path = tmp_path / "x.lock"
    real_mkdir, real_rename = os.mkdir, os.rename
    stages: list[str] = []
    errors: list[int | None] = []

    def mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
        real_mkdir(path, *args, **kwargs)
        if Path(path).name.startswith("stage-"):
            stages.append(Path(path).name)

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst) != _held(lock_path):
            real_rename(src, dst, **kwargs)
            return
        try:
            real_rename(src, dst, **kwargs)
        except OSError as exc:
            errors.append(exc.errno)
            raise
        errors.append(errno.EINTR)
        raise _interrupted()

    with monkeypatch.context() as patched:
        patched.setattr(os, "mkdir", mkdir)
        patched.setattr(os, "rename", rename)
        held = acquire_xflock(lock_path, timeout=0)
    assert errors == [errno.EINTR, errno.ENOENT]
    assert stages == [f"stage-{held.token}"]
    assert _only_owner_file(lock_path) == _owner_file(lock_path, held.token)
    assert held.release() is True
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no EINTR")
def test_eintr_after_applied_retire_rename_reconciles_by_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The retire rename is applied, then interrupted: its repeat finds the owner file gone."""
    lock_path = tmp_path / "x.lock"
    held = acquire_xflock(lock_path)
    real_rename = os.rename
    errors: list[int | None] = []
    receipts: set[str] = set()

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        receipts.add(Path(dst).name)
        try:
            real_rename(src, dst, **kwargs)
        except OSError as exc:
            errors.append(exc.errno)
            raise
        errors.append(errno.EINTR)
        raise _interrupted()

    monkeypatch.setattr(os, "rename", rename)
    assert held.release() is True
    assert errors == [errno.EINTR, errno.ENOENT]
    assert len(receipts) == 1
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no EINTR")
def test_eintr_from_close_is_success_and_close_is_issued_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`EINTR` from `close` means closed. A second `close` could hit another thread's file."""
    lock_path = tmp_path / "x.lock"
    real_open, real_close = os.open, os.close
    open_fds: set[int] = set()
    closed_twice: list[int] = []
    interrupted = [0]

    def track_open(path: Any, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, *args, **kwargs)
        open_fds.add(fd)
        return fd

    def close(fd: int) -> None:
        if fd not in open_fds:
            closed_twice.append(fd)
        open_fds.discard(fd)
        real_close(fd)
        interrupted[0] += 1
        raise _interrupted()

    with monkeypatch.context() as patched:
        patched.setattr(os, "open", track_open)
        patched.setattr(os, "close", close)
        held = acquire_xflock(lock_path, timeout=0)
        assert interrupted[0] >= 1
        # The `finally` that closes the owner record must not replace the bytes that it read.
        assert held.release() is True
    assert closed_twice == []
    assert open_fds == set()
    assert _entries(tmp_path) == []


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no EINTR")
def test_path_predicates_repeat_on_eintr_and_raise_what_they_cannot_decide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only an errno that answers the question gives `False`, in every Python version."""
    assert _fs._is_dir(tmp_path) is True
    assert _fs._is_dir(tmp_path / "missing") is False
    real_stat = os.stat
    for reported in (errno.EINTR, errno.EACCES):
        seen: list[object] = []

        def once(
            path: Any, _seen: list[object] = seen, _reported: int = reported, **kwargs: Any
        ) -> os.stat_result:
            _seen.append(path)
            if len(_seen) == 1:
                raise OSError(_reported, os.strerror(_reported), str(path))
            return real_stat(path, **kwargs)

        with monkeypatch.context() as patched:
            patched.setattr(os, "stat", once)
            if reported == errno.EINTR:
                assert _fs._is_dir(tmp_path) is True
                assert seen == [tmp_path, tmp_path]
            else:
                with pytest.raises(PermissionError):
                    _fs._is_dir(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX errno")
def test_acquire_reports_why_the_parent_cannot_be_examined(tmp_path: Path) -> None:
    """An error about the parent is not reported as a missing parent."""
    with pytest.raises(OSError) as failed:
        acquire_xflock(tmp_path / ("a" * 300) / "x.lock", timeout=0)
    assert failed.value.errno == errno.ENAMETOOLONG
    with pytest.raises(FileNotFoundError, match="lock parent directory does not exist"):
        acquire_xflock(tmp_path / "missing" / "x.lock", timeout=0)


_EINTR_OS_CALLS = frozenset(
    """
    rename replace mkdir makedirs rmdir unlink remove lstat stat fstat listdir scandir utime
    readlink open read write fsync
    """.split()
)
_EINTR_PATH_METHODS = frozenset(
    """
    is_dir exists is_symlink is_file lstat stat unlink rmdir mkdir rename replace touch iterdir
    open read_text read_bytes write_text write_bytes
    """.split()
)


def _calls_outside_eintr_helpers(source: str) -> list[str]:
    """Return `<function>: <call or reference>` for each Layer 1 call that bypasses the helpers."""
    found: list[str] = []

    def is_os(node: ast.expr) -> bool:
        return isinstance(node, ast.Name) and node.id == "os"

    def visit(node: ast.AST, function: str, *, allowed: bool, compared: bool = False) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
            # The one helper whose loop repeats a nested function, and the Windows-only read.
            allowed = allowed or function in {"_scan_dir_names", "_win_read_regular_file"}
        if isinstance(node, ast.Attribute) and is_os(node.value):
            if node.attr == "close" and function != "_close":
                found.append(f"{function}: os.close")
            if node.attr in _EINTR_OS_CALLS and not (allowed or compared):
                found.append(f"{function}: os.{node.attr}")
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else ""
            if isinstance(func, ast.Name):
                name = func.id
                if name in _EINTR_OS_CALLS and not allowed:  # Such as `open(...)`.
                    found.append(f"{function}: {name}")
            elif isinstance(func, ast.Attribute) and not is_os(func.value) and not allowed:
                if name in _EINTR_PATH_METHODS:
                    found.append(f"{function}: {ast.get_source_segment(source, func)}")
            visit(func, function, allowed=allowed)
            repeated = allowed or name in {
                "_retry_eintr",
                "_retry_win_permission",
                "_retry_delete_pending",
            }
            for argument in (*node.args, *node.keywords):
                visit(argument, function, allowed=repeated)
            return
        # `os.utime in os.supports_follow_symlinks` calls nothing.
        is_operand = isinstance(node, ast.Compare)
        for child in ast.iter_child_nodes(node):
            visit(child, function, allowed=allowed, compared=is_operand)

    visit(ast.parse(source), "<module>", allowed=False)
    return found


def test_layer1_calls_use_eintr_helpers() -> None:
    """Every Layer 1 system call goes through `_retry_eintr`, and every `close` through `_close`."""
    for source, expected in {
        "def f(p):\n    os.lstat(p)": ["f: os.lstat"],
        "def f(p):\n    _retry_eintr(os.lstat, p)": [],
        "def f(p):\n    _retry_win_permission(functools.partial(os.unlink, p))": [],
        "def f(p):\n    _retry_eintr(g, 1).add(os.stat(p))": ["f: os.stat"],
        "def f(p):\n    return p.parent.is_dir()": ["f: p.parent.is_dir"],
        "def f(p):\n    with open(p): pass": ["f: open"],
        "def f(p):\n    return p.read_text()": ["f: p.read_text"],
        "def f(fd):\n    _retry_eintr(os.close, fd)": ["f: os.close"],
        "def f(p):\n    return os.stat(p) == 1": ["f: os.stat"],
    }.items():
        assert _calls_outside_eintr_helpers(source) == expected, source

    sources = _xflock_package_sources()
    found = {
        filename: _calls_outside_eintr_helpers(sources[filename].read_text(encoding="utf-8"))
        for filename in ("locking.py", "_fs.py", "_liveness.py")
    }
    assert found == {
        "locking.py": [],
        # Kernel files, and the local machine ID. Python itself repeats these reads on `EINTR`.
        "_fs.py": [
            "_read_proc_mountinfo: _LINUX_MOUNTINFO_PATH.read_bytes",
            '_linux_mount_id: Path(f"/proc/self/fdinfo/{fd}").read_text',
        ],
        "_liveness.py": [
            "_linux_boot_id_is_authentic: _fs._LINUX_MOUNTINFO_PATH.read_text",
            "_local_boot_id: _LINUX_BOOT_ID_PATH.read_text",
            "_platform_machine_id: Path(raw_path).read_bytes",
            '_linux_boot_time_s: Path("/proc/stat").read_text',
            '_platform_pid_info: Path(f"/proc/{pid}/stat").read_text',
        ],
    }


def _count_record_reads(monkeypatch: pytest.MonkeyPatch, lock_path: Path) -> list[str]:
    """Record the names of the files that are opened for reading inside `<lock>/held`."""
    real_read = _fs._read_regular_file
    names: list[str] = []

    def record_read(path: Path, max_bytes: int = _protocol._MAX_OWNER_BYTES) -> Any:
        if path.parent == _held(lock_path):
            names.append(path.name)
        return real_read(path, max_bytes)

    monkeypatch.setattr(_fs, "_read_regular_file", record_read)
    return names


def test_release_skips_successor_read_and_damaged_own_record_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Release fallback inspection never opens a sole successor's record, never opens a damaged own
    record after transient rename EINVAL/ENOENT, and still fails closed on a symlinked own record.
    """
    # 1. Sole successor (healthy and corrupt/unreadable): release(T1) returns False with 0 reads.
    for corrupt in (False, True):
        lock_path = tmp_path / f"succ_{corrupt}.lock"
        lease_t2 = acquire_xflock(lock_path, timeout=0.1)
        token_t1 = _protocol._new_lock_token()
        if corrupt:
            _owner_file(lock_path, lease_t2.token).write_bytes(b"{corrupt")
        reads = _count_record_reads(monkeypatch, lock_path)
        assert release_xflock(lock_path, token=token_t1) is False
        assert reads == []
        monkeypatch.undo()
        assert lease_t2.release() is True

    # 2. Damaged own record + transient EINVAL / ENOENT on first retire rename: retires cleanly.
    real_rename = os.rename

    def run_damaged_own(err_code: int) -> None:
        lock_path = tmp_path / f"damaged_{err_code}.lock"
        lease = acquire_xflock(lock_path, timeout=0.1)
        owner_path = _owner_file(lock_path, lease.token)
        owner_path.write_bytes(b"{corrupt")
        reads = _count_record_reads(monkeypatch, lock_path)
        failed_once = False

        def transient_rename(src: Any, dst: Any, **kwargs: Any) -> None:
            nonlocal failed_once
            if Path(src) == owner_path and not failed_once:
                failed_once = True
                if err_code == errno.ENOENT:
                    raise FileNotFoundError(errno.ENOENT, "transient ENOENT", str(src))
                raise OSError(errno.EINVAL, "transient macOS EINVAL", str(src))
            real_rename(src, dst, **kwargs)

        monkeypatch.setattr("os.rename", transient_rename)
        assert lease.release() is True
        assert failed_once is True
        assert reads == []
        monkeypatch.undo()
        assert not _held(lock_path).exists()

    for err_code in (errno.EINVAL, errno.ENOENT):
        run_damaged_own(err_code)

    # 3. Planted symlink at own owner-<T1>.json fails closed per XF-PUB-03.
    if sys.platform != "win32":
        lock_sym = tmp_path / "sym_own.lock"
        lease_sym = acquire_xflock(lock_sym, timeout=0.1)
        owner_sym = _owner_file(lock_sym, lease_sym.token)
        decoy = tmp_path / "decoy.json"
        decoy.write_text("{}", encoding="utf-8")
        owner_sym.unlink()
        owner_sym.symlink_to(decoy)
        with pytest.raises(OSError, match="unreadable"):
            release_xflock(lock_sym, token=lease_sym.token)
        owner_sym.unlink()
        _held(lock_sym).rmdir()


def test_rollback_unsettled_tokens_finds_earlier_token_with_foreign_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    When `unsettled_tokens = [T1, T2]` and `<lock>/held` holds `owner-T1.json` alongside foreign
    entry `junk.txt` (or while `listdir(held)` raises EIO), rollback discovers T1 via lstat and
    retires it without stranding T1 or attaching a false 'may still hold' note. A note names the
    foreign entry, which keeps `<lock>/held`.
    """
    real_rename = os.rename
    real_lstat = os.lstat
    real_listdir = os.listdir

    def run_rollback_mode(mode: str) -> None:
        lock_path = tmp_path / f"unset_{mode}.lock"
        held_dir = _held(lock_path)
        rename_count = 0
        listdir_calls = 0

        def drive_rename(src: Any, dst: Any, **kwargs: Any) -> None:
            nonlocal rename_count
            if Path(dst) == held_dir:
                rename_count += 1
                if rename_count == 1:
                    # Commit stage 1 (T1) on disk, drop optional foreign sibling, report ENOENT.
                    real_rename(src, dst, **kwargs)
                    if mode == "foreign_sibling":
                        (held_dir / "junk.txt").write_text("foreign", encoding="utf-8")
                    raise FileNotFoundError(errno.ENOENT, "lost reply T1", str(src))
                if rename_count == 2:
                    # Stage 2 (T2) vanishes so unsettled_tokens becomes [T1, T2].
                    for child in list(Path(src).iterdir()):
                        child.unlink()
                    Path(src).rmdir()
                    raise FileNotFoundError(errno.ENOENT, "vanished stage T2", str(src))
                # Stage 3 fails fast with ENOSPC, triggering _rollback_failed_acquire.
                raise OSError(errno.ENOSPC, "no space for stage 3", str(dst))
            real_rename(src, dst, **kwargs)

        def stale_once_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            if rename_count == 1 and Path(path) == held_dir:
                raise FileNotFoundError(errno.ENOENT, "stale negative cache after T1", str(path))
            return real_lstat(path, *args, **kwargs)

        def guarded_listdir(path: Any = ".") -> list[str]:
            nonlocal listdir_calls
            if Path(path) == held_dir:
                listdir_calls += 1
                if mode == "listdir_eio":
                    raise OSError(errno.EIO, "listdir EIO", str(path))
            return cast("list[str]", real_listdir(path))

        monkeypatch.setattr("os.rename", drive_rename)
        monkeypatch.setattr("os.lstat", stale_once_lstat)
        monkeypatch.setattr("os.listdir", guarded_listdir)
        with pytest.raises(OSError) as exc_info:
            acquire_xflock(lock_path, timeout=1.0, fsync=False)
        monkeypatch.undo()
        assert exc_info.value.errno == errno.ENOSPC
        assert rename_count == 3
        notes = getattr(exc_info.value, "__notes__", [])
        assert not any("may still hold" in note for note in notes), notes
        leftover = "unexpected foreign entries remain: 'junk.txt'"
        assert [leftover in note for note in notes] == ([True] if mode == "foreign_sibling" else [])
        if mode == "foreign_sibling":
            # T1's owner record was retired cleanly; only the foreign sibling remains.
            assert real_listdir(held_dir) == ["junk.txt"]
            (held_dir / "junk.txt").unlink()
            held_dir.rmdir()
        else:
            assert listdir_calls == 0
            assert not held_dir.exists()

    for mode in ("foreign_sibling", "listdir_eio"):
        run_rollback_mode(mode)


def test_release_propagates_eio_from_lock_lstat_and_recovers_on_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EIO from lstat(<lock>/held) fails release closed (not False) and leaves the handle retryable."""
    lock_path = tmp_path / "lstat_eio.lock"
    lease = acquire_xflock(lock_path, timeout=0.1)
    real_lstat = os.lstat
    fail_lstat = True

    def eio_on_lock_lstat(
        p: os.PathLike[str] | str, *, dir_fd: int | None = None
    ) -> os.stat_result:
        if fail_lstat and Path(p) == _held(lock_path):
            raise OSError(errno.EIO, "simulated EIO on lock lstat", str(p))
        return real_lstat(p, dir_fd=dir_fd)

    monkeypatch.setattr("os.lstat", eio_on_lock_lstat)
    with pytest.raises(OSError) as exc_info:
        lease.release()
    assert exc_info.value.errno == errno.EIO
    fail_lstat = False
    monkeypatch.undo()

    assert lease.released is False
    assert _owner_file(lock_path, lease.token).is_file()
    assert _in_sidecar(lock_path) == []
    assert lease.release() is True
    assert _entries(tmp_path) == []


def test_restage_adopted_unsettled_token_rolls_back_on_finish_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    When `restage` at `remaining <= 0` adopts an earlier unsettled token `T1` (`stage_dir is None`,
    `token == T1`, `rename_attempted == True`) and an interrupt fires inside `_finish_acquisition`,
    outer rollback retires `T1` cleanly instead of stranding `<lock>/held` on disk.
    """
    lock_path = tmp_path / "restage_adopt_abort.lock"
    held_dir = _held(lock_path)
    real_rename = os.rename
    real_utime = os.utime
    real_listdir = os.listdir

    now = 100.0
    rename_count = 0
    first_owner_touched: list[str] = []
    armed = False
    interrupt_fired: list[bool] = []

    def drive_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal now, rename_count
        if Path(dst) == held_dir:
            rename_count += 1
            if rename_count == 1:
                real_rename(src, dst, **kwargs)
                return
            if rename_count == 2:
                shutil.rmtree(src)
                now = 102.0
                raise FileNotFoundError(errno.ENOENT, "vanished stage T2", str(src))
        real_rename(src, dst, **kwargs)

    def watch_listdir(path: Any = ".") -> list[str]:
        nonlocal armed
        if Path(path) == held_dir and rename_count == 2:
            armed = True
        return cast("list[str]", real_listdir(path))

    def drive_utime(path: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal armed
        target = Path(path)
        if target.parent == held_dir and not first_owner_touched:
            first_owner_touched.append(target.name)
            raise OSError(errno.ESTALE, os.strerror(errno.ESTALE), str(path))
        if target == held_dir and armed:
            armed = False
            interrupt_fired.append(True)
            raise KeyboardInterrupt("interrupt in finish_acquisition after restage adoption")
        real_utime(path, *args, **kwargs)

    monkeypatch.setattr(ml.time, "monotonic", lambda: now)
    monkeypatch.setattr("os.rename", drive_rename)
    monkeypatch.setattr("os.listdir", watch_listdir)
    monkeypatch.setattr("os.utime", drive_utime)
    with pytest.raises(KeyboardInterrupt, match="finish_acquisition") as exc_info:
        acquire_xflock(lock_path, timeout=1.0, fsync=False)
    monkeypatch.undo()

    assert rename_count == 2
    assert len(first_owner_touched) == 1
    assert first_owner_touched[0].startswith(LOCK_OWNER_FILE_PREFIX)
    assert interrupt_fired == [True]
    notes = getattr(exc_info.value, "__notes__", [])
    assert not any("may still hold" in note for note in notes), notes
    assert not held_dir.exists()
    assert _entries(tmp_path) == []


def test_rollback_unsettled_tokens_skips_inspect_when_lstat_confirms_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    When `lstat` cleanly confirms an unsettled token is absent, `_find_unsettled_token` returns
    `None` without listing `<lock>/held` or reading another holder's record; on Linux SMB, non-dir
    `lstat` stays ambiguous and falls back to `_inspect_lock_path` with `deadline=inf` so a real
    regular file settles once without a 6 s stall or false note while a transient cached non-dir
    still rolls back a committed unsettled token.
    """
    real_rename = os.rename
    real_lstat = os.lstat
    real_listdir = os.listdir
    real_open = os.open
    real_read_regular = _fs._read_regular_file

    def _always_false(_path: Path) -> bool:
        return False

    # (a) Non-SMB foreign/corrupt <lock>/held (junk.txt) with unsettled T1: zero listdir, no false note.
    foreign_lock = tmp_path / "foreign_unsettled.lock"
    foreign_held = _held(foreign_lock)
    rename_count_a = 0
    listdir_calls_a = 0

    def rename_a(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal rename_count_a
        if Path(dst) == foreign_held:
            rename_count_a += 1
            if rename_count_a == 1:
                shutil.rmtree(src)
                foreign_held.mkdir()
                (foreign_held / "junk.txt").write_text("foreign", encoding="utf-8")
                raise FileNotFoundError(errno.ENOENT, "vanished stage T1", str(src))
            raise OSError(errno.ENOSPC, "no space for stage 2", str(dst))
        real_rename(src, dst, **kwargs)

    def listdir_a(path: Any = ".") -> list[str]:
        nonlocal listdir_calls_a
        if Path(path) == foreign_held:
            listdir_calls_a += 1
        return cast("list[str]", real_listdir(path))

    with monkeypatch.context() as patch:
        patch.setattr(_fs, "_is_linux_smb_filesystem", _always_false)
        patch.setattr("os.rename", rename_a)
        patch.setattr("os.listdir", listdir_a)
        with pytest.raises(OSError) as exc_a:
            acquire_xflock(foreign_lock, timeout=1.0, fsync=False)
    assert exc_a.value.errno == errno.ENOSPC
    assert rename_count_a == 2
    assert listdir_calls_a == 0
    assert not any("may still hold" in n for n in getattr(exc_a.value, "__notes__", []))
    assert real_listdir(foreign_held) == ["junk.txt"]
    shutil.rmtree(foreign_lock)

    # (b1) Linux SMB regular file at <lock>/held after expired deadline: settles once (~2 s, not 6 s),
    # zero listdir, no false 'may still hold' note.
    smb_file_lock = tmp_path / "smb_file_unsettled.lock"
    smb_file_held = _held(smb_file_lock)
    now_b1 = 100.0
    slept_b1 = 0.0
    listdir_calls_b1 = 0

    def sleep_b1(secs: float) -> None:
        nonlocal now_b1, slept_b1
        dt = max(0.0, secs)
        now_b1 += dt
        slept_b1 += dt

    def rename_b1(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal now_b1
        if Path(dst) == smb_file_held:
            shutil.rmtree(src)
            smb_file_held.write_text("not a dir", encoding="utf-8")
            now_b1 = 102.0
            raise FileNotFoundError(errno.ENOENT, "vanished stage T1", str(src))
        real_rename(src, dst, **kwargs)

    def listdir_b1(path: Any = ".") -> list[str]:
        nonlocal listdir_calls_b1
        if Path(path) == smb_file_held:
            listdir_calls_b1 += 1
        return cast("list[str]", real_listdir(path))

    with monkeypatch.context() as patch:
        _simulate_linux_smb(patch)
        patch.setattr(_fs, "_is_verified_local_filesystem", _always_false)
        patch.setattr(time, "monotonic", lambda: now_b1)
        patch.setattr(time, "sleep", sleep_b1)
        patch.setattr("os.rename", rename_b1)
        patch.setattr("os.listdir", listdir_b1)
        with pytest.raises(LockTimeoutError) as exc_b1:
            acquire_xflock(smb_file_lock, timeout=1.0, fsync=False)
    assert listdir_calls_b1 == 0
    assert 3.5 <= slept_b1 < 5.0, f"expected single SMB recheck (~4 s), got {slept_b1:.3f}s"
    assert not any("may still hold" in n for n in getattr(exc_b1.value, "__notes__", []))
    assert smb_file_held.is_file()
    smb_file_held.unlink()

    # (b2) Linux SMB transient cached non-dir hiding committed T1 after expired deadline:
    # fallback resolves once cache clears and retires T1 cleanly without listing <lock>/held.
    smb_cached_lock = tmp_path / "smb_cached_nondir.lock"
    smb_cached_held = _held(smb_cached_lock)
    dummy_file = tmp_path / "smb_dummy_regular.txt"
    dummy_file.write_text("dummy", encoding="utf-8")
    dummy_st = real_lstat(dummy_file)
    now_b2 = 100.0
    spoof_active = False
    listdir_calls_b2 = 0

    def sleep_b2(secs: float) -> None:
        nonlocal now_b2
        now_b2 += max(0.0, secs)

    def rename_b2(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal now_b2, spoof_active
        if Path(dst) == smb_cached_held:
            real_rename(src, dst, **kwargs)
            now_b2 = 102.0
            spoof_active = True
            raise FileNotFoundError(errno.ENOENT, "lost reply T1 under cached non-dir", str(src))
        real_rename(src, dst, **kwargs)

    def lstat_b2(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if spoof_active and Path(path) == smb_cached_held and now_b2 < 102.5:
            return dummy_st
        return real_lstat(path, *args, **kwargs)

    def listdir_b2(path: Any = ".") -> list[str]:
        nonlocal listdir_calls_b2
        if Path(path) == smb_cached_held:
            listdir_calls_b2 += 1
        return cast("list[str]", real_listdir(path))

    with monkeypatch.context() as patch:
        _simulate_linux_smb(patch)
        patch.setattr(_fs, "_is_verified_local_filesystem", _always_false)
        patch.setattr(time, "monotonic", lambda: now_b2)
        patch.setattr(time, "sleep", sleep_b2)
        patch.setattr("os.rename", rename_b2)
        patch.setattr("os.lstat", lstat_b2)
        patch.setattr("os.listdir", listdir_b2)
        with pytest.raises(LockTimeoutError) as exc_b2:
            acquire_xflock(smb_cached_lock, timeout=1.0, fsync=False)
    assert listdir_calls_b2 == 0
    assert not any("may still hold" in n for n in getattr(exc_b2.value, "__notes__", []))
    assert not smb_cached_held.exists()
    dummy_file.unlink()

    # (c) Non-SMB healthy successor T2 with unsettled T1: zero listdir, zero open of owner-T2.json.
    succ_lock = tmp_path / "successor_unsettled.lock"
    succ_held = _held(succ_lock)
    lease2 = acquire_xflock(succ_lock, timeout=0.1, fsync=False)
    owner_t2 = _owner_file(succ_lock, lease2.token)
    rename_count_c = 0
    listdir_calls_c = 0
    open_calls_c = 0

    def rename_c(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal rename_count_c
        if Path(dst) == succ_held:
            rename_count_c += 1
            if rename_count_c == 1:
                shutil.rmtree(src)
                raise FileNotFoundError(errno.ENOENT, "vanished stage T1", str(src))
            raise OSError(errno.ENOSPC, "no space for stage 2", str(dst))
        real_rename(src, dst, **kwargs)

    def listdir_c(path: Any = ".") -> list[str]:
        nonlocal listdir_calls_c
        if Path(path) == succ_held:
            listdir_calls_c += 1
        return cast("list[str]", real_listdir(path))

    def open_c(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        nonlocal open_calls_c
        if Path(path) == owner_t2:
            open_calls_c += 1
        return real_open(path, flags, mode, **kwargs)

    def read_regular_c(path: Path, max_bytes: int) -> tuple[os.stat_result | None, bytes | None]:
        nonlocal open_calls_c
        if path == owner_t2:
            open_calls_c += 1
        return real_read_regular(path, max_bytes)

    with monkeypatch.context() as patch:
        patch.setattr(_fs, "_is_linux_smb_filesystem", _always_false)
        patch.setattr("os.rename", rename_c)
        patch.setattr("os.listdir", listdir_c)
        patch.setattr("os.open", open_c)
        patch.setattr(_fs, "_read_regular_file", read_regular_c)
        with pytest.raises(OSError) as exc_c:
            acquire_xflock(succ_lock, timeout=1.0, fsync=False)
    assert exc_c.value.errno == errno.ENOSPC
    assert rename_count_c == 2
    assert listdir_calls_c == 0
    assert open_calls_c == 0
    assert not any("may still hold" in n for n in getattr(exc_c.value, "__notes__", []))
    assert lease2.release() is True
    assert _entries(tmp_path) == []
