"""
Self-contained network-filesystem verification harness for ``xflock.xflock``.

Exercises ``xflock.xflock`` across one or more mount paths pointing to the same
underlying directory (for example, two independent loopback NFS ``nosharecache``
mounts, two CIFS/SMB mounts, or a live cloud network drive):

1. **Multi-process CLOCK_MONOTONIC overlap oracle** — workers record ``(enter, leave)``
   hold intervals in process-local memory and return them to the coordinator. Because
   ``CLOCK_MONOTONIC`` is system-wide on one host, overlapping intervals prove a
   mutual-exclusion failure directly without conflating lock exclusion with NFS/SMB
   file-data cache coherence.
2. **Multi-process SIGKILL crash-recovery stress** — workers contend across the
   provided mount paths while the coordinator kills random workers with ``SIGKILL``
   and respawns replacements, checking for zero hold overlaps, zero wedges, and
   clean post-kill re-acquisition. On a Linux SMB mount, nobody takes over the lock of
   a dead holder (XF-INS-05). There the harness checks that it stays held, and releases
   it by its token, as an operator does (``--server-dir``).
3. **Live mount invariant checks** — verifies ``Q3`` non-local filesystem detection
   (when ``--expect-non-local`` is passed), ``Q5`` foreign-sibling owner retirement,
   operator token release, and measured uncontended ``fsync=True`` vs ``fsync=False``
   cycle latency.
4. **Known-failure negative probe** (``--self-test-broken-lock``) — runs the overlap
   oracle against a deliberately broken no-op lock and verifies the oracle detects
   overlapping holds and fails loudly.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import errno
import json
import logging
import multiprocessing
import os
import queue
import random
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from collections.abc import Callable, Generator, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from multiprocessing.process import BaseProcess
from pathlib import Path
from typing import IO, Any

import xflock
from xflock import _fs

_VALID_IMPLS = ("python", "rust", "ts", "mixed")
_DRIVER_ENV_VARS = {
    "python": "XFLOCK_DRIVER_PYTHON",
    "rust": "XFLOCK_DRIVER_RUST",
    "ts": "XFLOCK_DRIVER_TS",
}
_SCRUB_DRIVER_ENV = frozenset(
    {
        "PYTHONPATH",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "UV_EXCLUDE_NEWER",
        "NODE_OPTIONS",
        "CARGO_TARGET_DIR",
    }
)
_NAMED_DRIVER_KEYS = frozenset({"python", "rust", "ts", "typescript"})


def _parse_driver_argv(raw_cmd: str, label: str) -> tuple[str, ...]:
    parts = shlex.split(raw_cmd, posix=(os.name != "nt"))
    if os.name == "nt":
        parts = [
            tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in {'"', "'"} else tok
            for tok in parts
        ]
    if not parts:
        raise ValueError(f"empty --driver-cmd for {label!r}")
    exe_raw = parts[0]
    if "/" not in exe_raw and "\\" not in exe_raw and not Path(exe_raw).is_absolute():
        raise ValueError(
            f"driver {label!r} executable must be an explicit path (no PATH fallback): {exe_raw!r}"
        )
    exe_path = Path(exe_raw)
    if not exe_path.is_file():
        raise FileNotFoundError(f"driver {label!r} executable not found: {exe_path}")
    if os.name == "posix" and not os.access(exe_path, os.X_OK):
        raise PermissionError(f"driver {label!r} executable is not executable: {exe_path}")
    return tuple(parts)


def resolve_driver_cmds(
    impl: str = "python",
    driver_cmds: Sequence[str] | None = None,
) -> list[tuple[str, ...]] | None:
    """
    Resolve explicit conformance-driver argv tuples for `impl` and optional `--driver-cmd` args.

    Returns `None` for native `--impl python` when no `--driver-cmd` is supplied so existing
    in-process Python callers keep identical behavior.
    """
    if impl not in _VALID_IMPLS:
        raise ValueError(f"unsupported --impl {impl!r}; expected one of {_VALID_IMPLS}")
    if impl == "python" and not driver_cmds:
        return None

    named: dict[str, tuple[str, ...]] = {}
    unnamed: list[tuple[str, ...]] = []
    for raw in driver_cmds or ():
        if "=" in raw:
            key, cmd = raw.split("=", 1)
            stripped_key = key.strip()
            if stripped_key in _NAMED_DRIVER_KEYS:
                norm = "ts" if stripped_key == "typescript" else stripped_key
                named[norm] = _parse_driver_argv(cmd.strip(), norm)
                continue
        unnamed.append(_parse_driver_argv(raw.strip(), impl))

    if impl == "mixed":
        resolved = list(named.values()) + unnamed
        if not resolved:
            for name, env_key in _DRIVER_ENV_VARS.items():
                env_val = os.environ.get(env_key, "").strip()
                if env_val:
                    resolved.append(_parse_driver_argv(env_val, name))
        if len(resolved) < 2:
            raise ValueError(
                "--impl mixed requires at least 2 drivers via --driver-cmd or XFLOCK_DRIVER_*"
            )
        return resolved

    if impl in named:
        return [named[impl]]
    if unnamed:
        return unnamed
    env_key = _DRIVER_ENV_VARS[impl]
    env_val = os.environ.get(env_key, "").strip()
    if env_val:
        return [_parse_driver_argv(env_val, impl)]
    raise ValueError(f"--impl {impl!r} requires --driver-cmd or environment variable {env_key}")


def _driver_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _SCRUB_DRIVER_ENV}


def _run_driver_once(
    driver_argv: tuple[str, ...], args: list[str], *, timeout: float = 60.0
) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [*driver_argv, *args],
        env=_driver_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(
            f"driver {driver_argv} ({args}) produced no JSON stdout "
            f"(rc={proc.returncode}, stderr={proc.stderr!r})"
        )
    return proc.returncode, dict(json.loads(lines[-1]))


def _readline_with_timeout(stream: IO[str], timeout: float) -> str:
    """Read one line from `stream` with a hard cross-platform wall-clock deadline."""
    result: queue.Queue[tuple[bool, str | BaseException]] = queue.Queue(maxsize=1)

    def _reader() -> None:
        try:
            result.put((True, stream.readline()))
        except BaseException as exc:  # noqa: BLE001
            result.put((False, exc))

    threading.Thread(target=_reader, daemon=True).start()
    try:
        ok, payload = result.get(timeout=max(0.0, timeout))
    except queue.Empty as exc:
        raise TimeoutError(f"driver did not reply within {timeout:.2f}s") from exc
    if not ok:
        assert isinstance(payload, BaseException)
        raise payload
    assert isinstance(payload, str)
    return payload


def _start_driver_hold(
    driver_argv: tuple[str, ...],
    lock_path: Path,
    *,
    timeout: float,
    poll_interval: float,
    fsync: bool,
    broken_lock: bool = False,
    reply_timeout: float | None = None,
    on_spawn: Callable[[subprocess.Popen[str]], None] | None = None,
) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    subcmd = "broken-hold" if broken_lock else "hold"
    proc = subprocess.Popen(
        [
            *driver_argv,
            subcmd,
            "--lock",
            str(lock_path),
            "--timeout",
            str(timeout),
            "--poll-interval",
            str(poll_interval),
            "--fsync",
            "true" if fsync else "false",
        ],
        env=_driver_env(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if on_spawn is not None:
        on_spawn(proc)
    try:
        assert proc.stdout is not None
        wait_s = max(timeout + 15.0, 30.0) if reply_timeout is None else reply_timeout
        line = _readline_with_timeout(proc.stdout, wait_s)
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            proc.wait(timeout=5.0)
            raise RuntimeError(
                f"driver {subcmd} exited before acquiring (rc={proc.returncode}, stderr={stderr!r})"
            )
        ev = dict(json.loads(line))
        if ev.get("event") != "acquired":
            proc.wait(timeout=5.0)
            raise RuntimeError(f"driver {subcmd} failed to acquire: {ev!r}")
        return proc, ev
    except BaseException:
        _cleanup_driver_proc(proc)
        raise


def _release_driver_hold(proc: subprocess.Popen[str], *, timeout: float = 15.0) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write("release\n")
        proc.stdin.flush()
        line = _readline_with_timeout(proc.stdout, timeout)
        proc.wait(timeout=max(1.0, timeout))
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"driver hold exited without release reply (stderr={stderr!r})")
        return dict(json.loads(line))
    except BaseException:
        _cleanup_driver_proc(proc)
        raise


start_driver_hold = _start_driver_hold
release_driver_hold = _release_driver_hold


def _cleanup_driver_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=5.0)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


@dataclass(frozen=True)
class OverlapResult:
    mounts: list[str]
    processes: int
    holds_per_process: int
    expected_holds: int
    completed_holds: int
    overlaps: int
    broken_lock: bool
    error: str | None = None


# A killed process can leave a file open on the SMB server. The next operation that needs that file
# then waits until Samba gives up on the handle (docs/xflock-reference.md), 39 s in one CI run.
_SMB_LEAKED_HANDLE_STALL_S = 45.0
# On Linux 7.0+ (through 7.5-rc1), SIGKILL during an NFSv4 GETATTR compound that requested a
# directory delegation can orphan that delegation on nfsd, stalling conflicting mutations inside
# <lock>/ on NFS4ERR_DELAY for up to the server lease period plus recall grace (~90 s default,
# observed up to ~2 min). Applied ONLY to SIGKILL stress on nfs4 with directory_delegations == Y.
_NFS_DIR_DELEGATION_STALL_S = 150.0
_NFS4_DIR_DELEGATIONS_PARAM = Path("/sys/module/nfsv4/parameters/directory_delegations")


def _sigkill_stall_seconds(mount_info: Mapping[str, str], *, on_smb: bool) -> float:
    """Return the expected kernel-bug stall allowance for SIGKILL stress (strictly 0.0 otherwise)."""
    if on_smb:
        return _SMB_LEAKED_HANDLE_STALL_S
    if not sys.platform.startswith("linux"):
        return 0.0
    is_nfs4 = any(info.split(None, 1)[:1] == ["nfs4"] for info in mount_info.values())
    if not is_nfs4:
        return 0.0
    try:
        if _NFS4_DIR_DELEGATIONS_PARAM.read_text(encoding="utf-8").strip() == "Y":
            return _NFS_DIR_DELEGATION_STALL_S
    except OSError:
        return 0.0
    return 0.0


@dataclass(frozen=True)
class SigkillResult:
    mounts: list[str]
    workers: int
    duration_seconds: float
    completed_holds: int
    kills: int
    overlaps: int
    recovery_ms: float
    stop_ms: float = 0.0
    operator_releases: int = 0
    error: str | None = None


@dataclass(frozen=True)
class InvariantResult:
    mount: str
    is_verified_local_fs: bool
    expect_non_local: bool
    foreign_sibling_retired: bool
    operator_release_ok: bool
    median_fsync_true_ms: float
    median_fsync_false_ms: float
    offline_clean_ok: bool = False
    error: str | None = None


def count_overlaps(per_worker: list[list[tuple[float, float]]]) -> int:
    """Count overlapping ``(enter, leave)`` hold intervals belonging to distinct workers."""
    intervals = sorted(
        (enter, leave, worker_id)
        for worker_id, held in enumerate(per_worker)
        for enter, leave in held
    )
    overlaps = 0
    latest_leave = float("-inf")
    latest_worker = -1
    for enter, leave, worker_id in intervals:
        if enter < latest_leave and worker_id != latest_worker:
            overlaps += 1
        if leave > latest_leave:
            latest_leave = leave
            latest_worker = worker_id
    return overlaps


class _RingLogHandler(logging.Handler):
    def __init__(self, maxlen: int = 8) -> None:
        super().__init__(level=logging.DEBUG)
        self.messages: collections.deque[str] = collections.deque(maxlen=maxlen)

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


def _overlap_worker(
    args: tuple[str, int, float, float, float, bool, bool],
) -> tuple[list[tuple[float, float]], str | None]:
    lock_path_str, holds, hold_seconds, gap_max_seconds, acquire_timeout, fsync, broken_lock = args
    lock_path = Path(lock_path_str)
    intervals: list[tuple[float, float]] = []
    rng = random.Random(os.getpid() ^ int(time.monotonic_ns()))
    ring = _RingLogHandler()
    ml_logger = logging.getLogger("xflock.locking")
    ml_logger.setLevel(logging.DEBUG)
    ml_logger.addHandler(ring)
    calls = _RecentCalls()

    try:
        for _ in range(holds):
            try:
                if broken_lock:
                    enter = time.monotonic()
                    time.sleep(hold_seconds)
                    leave = time.monotonic()
                    intervals.append((enter, leave))
                else:
                    with (
                        _trace_os_calls(calls),
                        xflock.xflock(
                            lock_path,
                            timeout=acquire_timeout,
                            poll_interval=0.01,
                            fsync=fsync,
                        ),
                    ):
                        enter = time.monotonic()
                        time.sleep(hold_seconds)
                        leave = time.monotonic()
                        intervals.append((enter, leave))
            except Exception as exc:  # noqa: BLE001 - harness records failure for coordinator
                tb = traceback.format_exc().strip().splitlines()
                tail = " | ".join(line.strip() for line in tb[-4:])
                debug_tail = " ; ".join(ring.messages)
                extra = f" debug=[{debug_tail}]" if debug_tail else ""
                return (
                    intervals,
                    f"pid={os.getpid()} mount={lock_path.parent} holds={len(intervals)} "
                    f"{type(exc).__name__}: {exc} [{tail}]{extra} calls=[{calls}]",
                )
            if gap_max_seconds > 0:
                time.sleep(rng.uniform(0.0, gap_max_seconds))
        return intervals, None
    finally:
        ml_logger.removeHandler(ring)


def _driver_overlap_worker(
    worker_id: int,
    driver_argv: tuple[str, ...],
    lock_path: Path,
    *,
    holds: int,
    hold_seconds: float,
    gap_max_seconds: float,
    acquire_timeout: float,
    fsync: bool,
    broken_lock: bool,
    stop_event: threading.Event,
    active_procs: list[subprocess.Popen[str]],
    active_lock: threading.Lock,
) -> tuple[list[tuple[float, float]], str | None]:
    intervals: list[tuple[float, float]] = []
    rng = random.Random(worker_id ^ int(time.monotonic_ns()))
    for _ in range(holds):
        if stop_event.is_set():
            return intervals, None
        proc: subprocess.Popen[str] | None = None

        def _register_proc(spawned: subprocess.Popen[str]) -> None:
            nonlocal proc
            proc = spawned
            with active_lock:
                active_procs.append(spawned)
            if stop_event.is_set():
                with contextlib.suppress(OSError):
                    spawned.kill()

        try:
            proc, _ev = _start_driver_hold(
                driver_argv,
                lock_path,
                timeout=acquire_timeout,
                poll_interval=0.01,
                fsync=fsync,
                broken_lock=broken_lock,
                on_spawn=_register_proc,
            )
            enter = time.monotonic()
            time.sleep(hold_seconds)
            leave = time.monotonic()
            rel = _release_driver_hold(proc)
            if rel.get("released") is not True:
                return (
                    intervals,
                    f"worker={worker_id} mount={lock_path.parent} holds={len(intervals)} "
                    f"unexpected release reply: {rel}",
                )
            intervals.append((enter, leave))
        except Exception as exc:  # noqa: BLE001
            if stop_event.is_set():
                return intervals, None
            return (
                intervals,
                f"worker={worker_id} mount={lock_path.parent} holds={len(intervals)} "
                f"{type(exc).__name__}: {exc}",
            )
        finally:
            if proc is not None:
                with active_lock:
                    if proc in active_procs:
                        active_procs.remove(proc)
                _cleanup_driver_proc(proc)
        if gap_max_seconds > 0 and not stop_event.is_set():
            time.sleep(rng.uniform(0.0, gap_max_seconds))
    return intervals, None


def _overlap_worker_entry(
    args: tuple[str, int, float, float, float, bool, bool],
    result_path_str: str,
) -> None:
    intervals, err = _overlap_worker(args)
    Path(result_path_str).write_text(
        json.dumps({"intervals": intervals, "error": err}), encoding="utf-8"
    )


def run_overlap_oracle(
    mounts: list[Path],
    *,
    processes: int = 4,
    holds: int = 40,
    hold_seconds: float = 0.004,
    gap_max_seconds: float = 0.006,
    acquire_timeout: float = 60.0,
    time_limit: float = 300.0,
    fsync: bool = True,
    broken_lock: bool = False,
    impl: str = "python",
    driver_cmds: Sequence[str] | None = None,
) -> OverlapResult:
    """Run the multi-process CLOCK_MONOTONIC hold-interval overlap oracle across mounts."""
    if not mounts:
        raise ValueError("At least one mount path is required")
    if processes < 2:
        raise ValueError("At least 2 processes are required to test mutual exclusion")

    resolved_drivers = resolve_driver_cmds(impl, driver_cmds)
    run_id = uuid.uuid4().hex[:10]
    lock_name = f"xflock-oracle-{run_id}.lock"
    lock_paths = [str(mounts[i % len(mounts)] / lock_name) for i in range(processes)]

    results: list[tuple[list[tuple[float, float]], str | None]]
    timed_out = False
    if resolved_drivers is None:
        worker_args = [
            (lp, holds, hold_seconds, gap_max_seconds, acquire_timeout, fsync, broken_lock)
            for lp in lock_paths
        ]
        ctx = multiprocessing.get_context("spawn")
        with tempfile.TemporaryDirectory(prefix="xflock-oracle-") as res_tmp:
            res_dir = Path(res_tmp)
            res_paths = [res_dir / f"worker-{i}.json" for i in range(processes)]
            # Daemon workers are terminated if the parent exits abnormally; timed-out workers are
            # explicitly SIGKILLed below (and CI job timeout-minutes bounds unkillable D-state).
            procs = [
                ctx.Process(
                    target=_overlap_worker_entry,
                    args=(arg, str(rpath)),
                    daemon=True,
                )
                for arg, rpath in zip(worker_args, res_paths, strict=True)
            ]
            for proc in procs:
                proc.start()
            deadline = time.monotonic() + time_limit
            for proc in procs:
                remaining = max(0.0, deadline - time.monotonic())
                proc.join(timeout=remaining)
            alive = [proc for proc in procs if proc.is_alive()]
            if alive:
                timed_out = True
                # A worker can block in the kernel, where the lock timeout cannot reach it.
                for proc in alive:
                    if proc.pid is not None:
                        info = _describe_blocked_worker(proc.pid)
                        if info:
                            print(info, flush=True)
                        _kill_process_tree(proc.pid)
                for proc in alive:
                    proc.join(timeout=1.0)
                results = [([], f"workers did not finish within {time_limit:g} s")]
            else:
                results = []
                for idx, (proc, rpath) in enumerate(zip(procs, res_paths, strict=True)):
                    if rpath.is_file():
                        data = json.loads(rpath.read_text(encoding="utf-8"))
                        intervals = [(float(a), float(b)) for a, b in data["intervals"]]
                        err = data["error"]
                        results.append((intervals, str(err) if err is not None else None))
                    else:
                        results.append(
                            ([], f"worker {idx} exited with code {proc.exitcode} without output")
                        )
    else:
        stop_event = threading.Event()
        active_procs: list[subprocess.Popen[str]] = []
        active_lock = threading.Lock()
        with concurrent.futures.ThreadPoolExecutor(max_workers=processes) as pool:
            futs = [
                pool.submit(
                    _driver_overlap_worker,
                    idx,
                    resolved_drivers[idx % len(resolved_drivers)],
                    Path(lp),
                    holds=holds,
                    hold_seconds=hold_seconds,
                    gap_max_seconds=gap_max_seconds,
                    acquire_timeout=acquire_timeout,
                    fsync=fsync,
                    broken_lock=broken_lock,
                    stop_event=stop_event,
                    active_procs=active_procs,
                    active_lock=active_lock,
                )
                for idx, lp in enumerate(lock_paths)
            ]
            _done, not_done = concurrent.futures.wait(futs, timeout=time_limit)
            if not_done:
                timed_out = True
                stop_event.set()
                with active_lock:
                    for proc in list(active_procs):
                        with contextlib.suppress(OSError):
                            proc.kill()
                results = [([], f"workers did not finish within {time_limit:g} s")]
            else:
                results = [f.result() for f in futs]

    per_worker = [intervals for intervals, _ in results]
    errors = [err for _, err in results if err is not None]
    # Surface root-cause non-timeout worker errors before secondary LockTimeoutErrors.
    errors.sort(key=lambda e: ("LockTimeoutError:" in e,))
    first_error = " || ".join(errors) if errors else None
    completed = sum(len(intervals) for intervals in per_worker)
    overlaps = count_overlaps(per_worker)

    # Best-effort cleanup of any leftover lock container unless workers wedged in the kernel.
    if not timed_out:
        leftover = mounts[0] / lock_name
        if leftover.exists():
            shutil.rmtree(leftover, ignore_errors=True)

    return OverlapResult(
        mounts=[str(m) for m in mounts],
        processes=processes,
        holds_per_process=holds,
        expected_holds=processes * holds,
        completed_holds=completed,
        overlaps=overlaps,
        broken_lock=broken_lock,
        error=first_error,
    )


def _sigkill_worker(
    lock_path_str: str,
    log_path_str: str,
    stop_file_str: str,
    acquire_timeout: float,
    reclaim_dead: bool,
    fsync: bool,
) -> None:
    lock_path = Path(lock_path_str)
    log_path = Path(log_path_str)
    stop_file = Path(stop_file_str)
    pid = os.getpid()
    rng = random.Random(pid ^ int(time.monotonic_ns()))
    calls = _RecentCalls()

    with log_path.open("a", encoding="utf-8", buffering=1) as log_fh, _trace_os_calls(calls):
        while not stop_file.exists():
            try:
                with xflock.xflock(
                    lock_path,
                    timeout=acquire_timeout,
                    poll_interval=0.01,
                    reclaim_dead=reclaim_dead,
                    fsync=fsync,
                ) as held:
                    enter = time.monotonic()
                    log_fh.write(f"E {pid} {enter:.9f} {held.token}\n")
                    log_fh.flush()
                    time.sleep(rng.uniform(0.002, 0.012))
                    leave = time.monotonic()
                    log_fh.write(f"L {pid} {enter:.9f} {leave:.9f}\n")
                    log_fh.flush()
            except Exception as exc:  # noqa: BLE001
                log_fh.write(f"X {pid} {type(exc).__name__}: {exc} calls=[{calls}]\n")
                log_fh.flush()
                return
            time.sleep(rng.uniform(0.0, 0.005))


def _parse_sigkill_logs(
    log_dir: Path,
    kill_times: dict[int, float],
    operator_releases: dict[str, float] | None = None,
) -> tuple[int, int, str | None]:
    """
    Parse worker logs into ``(completed_holds, overlaps, first_error)``.

    For a hold that completed normally (``L pid enter leave``), its exact interval is
    ``(enter, leave)``. For a worker killed mid-hold (``E pid enter`` with no matching
    ``L``), the worker was guaranteed alive until at least ``kill_times[pid]`` (before
    ``SIGKILL`` was sent), so ``(enter, kill_times[pid])`` is also checked for overlap.
    If only an operator may release the lock of a dead holder, the hold lasts until the time
    in ``operator_releases`` (by token).
    """
    per_worker: dict[int, list[tuple[float, float]]] = {}
    pending_enter: dict[int, tuple[float, str]] = {}
    completed = 0
    first_error: str | None = None

    for log_file in sorted(log_dir.glob("worker-*.log")):
        for raw_line in log_file.read_text(encoding="utf-8").splitlines():
            parts = raw_line.split(" ", 3)
            if not parts:
                continue
            tag = parts[0]
            if tag == "E" and len(parts) == 4:
                pid = int(parts[1])
                pending_enter[pid] = float(parts[2]), parts[3]
            elif tag == "L" and len(parts) == 4:
                pid = int(parts[1])
                enter = float(parts[2])
                leave = float(parts[3])
                pending_enter.pop(pid, None)
                per_worker.setdefault(pid, []).append((enter, leave))
                completed += 1
            elif tag == "X" and first_error is None:
                first_error = raw_line

    for pid, (enter, token) in pending_enter.items():
        if operator_releases is None:
            end = kill_times.get(pid)
        else:
            end = operator_releases.get(token)
            if end is None and first_error is None:
                first_error = f"the operator never found the lock of the killed holder {token}"
        if end is not None and end > enter:
            per_worker.setdefault(pid, []).append((enter, end))

    overlaps = count_overlaps(list(per_worker.values()))
    return completed, overlaps, first_error


_TRACED_CALLS = ("mkdir", "rename", "rmdir", "lstat", "listdir", "unlink", "open", "fsync", "utime")


@contextlib.contextmanager
def _trace_os_calls(trace: list[tuple[float, float, str]]) -> Generator[None]:
    """Record (start, seconds, description) of the filesystem calls made in this process."""
    originals = {name: getattr(os, name) for name in _TRACED_CALLS}
    began = time.monotonic()

    def traced(name: str, original: Callable[..., Any]) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            start = time.monotonic()
            outcome = "ok"
            try:
                return original(*args, **kwargs)
            except OSError as exc:
                outcome = errno.errorcode.get(exc.errno or 0, "OSError")
                raise
            finally:
                target = Path(args[0]).name if isinstance(args[0], (str, Path)) else ""
                seconds = time.monotonic() - start
                trace.append(
                    (round(start - began, 3), round(seconds, 3), f"{name} {target} {outcome}")
                )

        return call

    try:
        for name, original in originals.items():
            setattr(os, name, traced(name, original))
        yield
    finally:
        for name, original in originals.items():
            setattr(os, name, original)


class _RecentCalls(list[tuple[float, float, str]]):
    """A trace of a worker: its last calls, and a line at once for each that took a second."""

    def append(self, call: tuple[float, float, str], /) -> None:
        if call[1] >= 1.0:
            now = time.strftime("%H:%M:%S", time.gmtime())
            print(
                f"slow-call: {now} pid={os.getpid()} {call[1]:.1f}s {call[2]}",
                file=sys.stderr,
                flush=True,
            )
        del self[:-39]
        super().append(call)

    def __str__(self) -> str:
        return "; ".join(f"{call} {seconds}" for _start, seconds, call in self)


def _describe_stall(
    trace: list[tuple[float, float, str]], mounts: list[Path], lock_name: str
) -> str:
    """Summarize a failed recovery: its slowest and last calls, and what each mount shows."""

    def listing(path: Path) -> str:
        try:
            return str(sorted(os.listdir(path)))
        except OSError as exc:
            return errno.errorcode.get(exc.errno or 0, "OSError")

    lines = [f"  recovery made {len(trace)} filesystem calls (start s, seconds, call):"]
    lines += [f"    slow {call}" for call in sorted(trace, key=lambda c: -c[1])[:6]]
    lines += [f"    first {call}" for call in trace[:12]]
    lines += [f"    last {call}" for call in trace[-12:]]
    for mount in mounts:
        lines.append(
            f"  {mount}: container={listing(mount / lock_name)} "
            f"held={listing(mount / lock_name / 'held')}"
        )
    return "\n".join(lines)


def _driver_sigkill_worker(
    driver_argv: tuple[str, ...],
    lock_path_str: str,
    log_path_str: str,
    stop_file_str: str,
    acquire_timeout: float,
    release_timeout: float,
    fsync: bool,
) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.setsid()
    lock_path = Path(lock_path_str)
    log_path = Path(log_path_str)
    stop_file = Path(stop_file_str)
    pid = os.getpid()
    rng = random.Random(pid ^ int(time.monotonic_ns()))

    with log_path.open("a", encoding="utf-8", buffering=1) as log_fh:
        while not stop_file.exists():
            proc: subprocess.Popen[str] | None = None
            try:
                proc, ev = _start_driver_hold(
                    driver_argv,
                    lock_path,
                    timeout=acquire_timeout,
                    poll_interval=0.01,
                    fsync=fsync,
                )
                enter = time.monotonic()
                log_fh.write(f"E {pid} {enter:.9f} {ev['token']}\n")
                log_fh.flush()
                time.sleep(rng.uniform(0.002, 0.012))
                leave = time.monotonic()
                # Log and flush L BEFORE releasing the lock on disk, matching `_sigkill_worker`,
                # so SIGKILL arriving right after release never creates a false overlap.
                log_fh.write(f"L {pid} {enter:.9f} {leave:.9f}\n")
                log_fh.flush()
                rel = _release_driver_hold(proc, timeout=release_timeout)
                if rel.get("released") is not True:
                    raise RuntimeError(f"driver release failed: {rel}")
            except Exception as exc:  # noqa: BLE001
                log_fh.write(f"X {pid} {type(exc).__name__}: {exc}\n")
                log_fh.flush()
                return
            finally:
                if proc is not None:
                    _cleanup_driver_proc(proc)
            time.sleep(rng.uniform(0.0, 0.005))


def _describe_blocked_worker(pid: int) -> str:
    """List a worker and its driver with the kernel function that each one waits in."""
    if sys.platform == "darwin":
        res = subprocess.run(
            ["ps", "-o", "pid,ppid,stat,wchan,command", "-p", str(pid)],
            capture_output=True,
            text=True,
            check=False,
        )
        return "\n".join(
            f"  blocked {ln.strip()}" for ln in res.stdout.splitlines()[1:] if ln.strip()
        )
    lines: list[str] = []
    for stat in sorted(Path("/proc").glob("[0-9]*/stat")):
        with contextlib.suppress(OSError, IndexError, ValueError):
            state, _ppid, pgrp = stat.read_text(encoding="utf-8").rpartition(")")[2].split()[:3]
            if pid not in (int(stat.parent.name), int(pgrp)):
                continue
            argv = (
                (stat.parent / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
            )
            wchan = (stat.parent / "wchan").read_text(encoding="utf-8")
            lines.append(f"  blocked {stat.parent.name} state={state} wchan={wchan} {argv}")
    return "\n".join(lines)


def _kill_process_tree(pid: int) -> None:
    if os.name == "posix":
        try:
            os.killpg(pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            pass
        except PermissionError:
            pass
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)
        return
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGTERM)


def _release_by_token(lock_path: Path, token: str, driver: tuple[str, ...] | None) -> None:
    if driver is None:
        released = xflock.release_xflock(lock_path, token=token)
    else:
        argv = ["release", "--lock", str(lock_path), "--token", token]
        released = _run_driver_once(driver, argv, timeout=90.0)[1].get("released") is True
    if not released:
        raise RuntimeError(f"release by the token {token} did not find the lock")


def _find_dead_holder(lock_on_server: Path) -> str | None:
    """The token of the lock if its holder ran on this machine and has exited."""
    try:
        # Up to Python 3.12, `glob()` itself raises if the lock is released while it starts.
        for record in (lock_on_server / "held").glob("owner-*.json"):
            try:
                os.kill(json.loads(record.read_text(encoding="utf-8"))["pid"], 0)
            except ProcessLookupError:
                return record.name.removeprefix("owner-").removesuffix(".json")
    except FileNotFoundError:
        pass  # Released just now.
    return None


def check_dead_holder_keeps_lock(mounts: list[Path]) -> None:
    """
    Check the rule for Linux SMB mounts: nobody takes over the lock of a dead holder, and its token
    releases it.
    """
    name = f"xflock-dead-{uuid.uuid4().hex[:10]}.lock"
    take = "import os, sys, xflock; print(xflock.acquire_xflock(sys.argv[1]).token, flush=True); os._exit(0)"
    argv = [sys.executable, "-c", take, str(mounts[0] / name)]
    token = subprocess.run(argv, stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    for mount in mounts:
        try:
            xflock.acquire_xflock(mount / name, timeout=1.0)
        except xflock.LockTimeoutError as exc:
            if (exc.holder_state, exc.holder_token) != ("contended", None):
                raise
        else:
            raise RuntimeError(f"the lock of a dead holder was taken over through {mount}")
    _release_by_token(mounts[-1] / name, token, None)
    xflock.acquire_xflock(mounts[0] / name, timeout=3.0).release()


def check_two_mount_assert_owned(mounts: list[Path]) -> None:
    """
    Verify `XfLock.assert_owned()` across two independent client caches (`mounts[0]` vs
    `mounts[1]`): after warming `mounts[0]`'s dentry/attribute cache, both (a) an external
    release (and successor takeover) from `mounts[1]` and (b) a cross-mount rename of
    `owner-<token>.json` to `retire-<id>.json` (keeping the receipt inode and `<lock>/held/`
    alive on the server) must cause `assert_owned()` on `mounts[0]` to raise `LockLostError`.
    """
    if len(mounts) < 2:
        raise ValueError("check_two_mount_assert_owned requires at least two mounts")
    name = f"xflock-assert-owned-{uuid.uuid4().hex[:10]}.lock"
    name_rename = f"xflock-assert-owned-ren-{uuid.uuid4().hex[:10]}.lock"
    lock_a = mounts[0] / name
    lock_b = mounts[1] / name
    lock_ren_a = mounts[0] / name_rename
    lock_ren_b = mounts[1] / name_rename
    try:
        # Case A: external release from mounts[1] and successor takeover after warming mounts[0].
        lease_a = xflock.acquire_xflock(lock_a, timeout=10.0, fsync=False)
        owner_a = lock_a / "held" / f"owner-{lease_a.token}.json"
        os.lstat(lock_a / "held")
        os.listdir(lock_a / "held")
        os.lstat(owner_a)
        lease_a.assert_owned()

        if not xflock.release_xflock(lock_b, token=lease_a.token):
            raise RuntimeError(f"peer mount {mounts[1]} failed to release {lease_a.token}")
        try:
            lease_a.assert_owned()
        except xflock.LockLostError:
            pass
        else:
            raise RuntimeError("two-mount assert_owned() missed external release from peer mount")

        lease_b = xflock.acquire_xflock(lock_b, timeout=10.0, fsync=False)
        try:
            try:
                lease_a.assert_owned()
            except xflock.LockLostError:
                pass
            else:
                raise RuntimeError(
                    "two-mount assert_owned() missed successor takeover on peer mount"
                )
        finally:
            lease_b.release()

        # Case B: rename owner-<token>.json -> retire-<id>.json from mounts[1] while keeping both
        # the retired receipt inode and <lock>/held/ alive on the server (tests held_fd SETATTR
        # cache invalidation + owner_fd/lstat inode identity verification on live NFSv3/v4).
        lease_c = xflock.acquire_xflock(lock_ren_a, timeout=10.0, fsync=False)
        owner_c_a = lock_ren_a / "held" / f"owner-{lease_c.token}.json"
        owner_c_b = lock_ren_b / "held" / f"owner-{lease_c.token}.json"
        os.lstat(lock_ren_a / "held")
        os.listdir(lock_ren_a / "held")
        os.lstat(owner_c_a)
        lease_c.assert_owned()

        # Refresh mounts[1]'s directory cache before raw os.rename so mounts[1] sees the new
        # lock created by mounts[0] immediately without affecting mounts[0]'s warm cache.
        _fs._drop_stale_dir_cache(mounts[1], lock_ren_b, lock_ren_b / "held")
        retired_b = lock_ren_b / f"retire-{uuid.uuid4().hex}.json"
        os.rename(owner_c_b, retired_b)
        try:
            lease_c.assert_owned()
        except xflock.LockLostError:
            pass
        else:
            raise RuntimeError(
                "two-mount assert_owned() missed cross-mount rename-to-retire with live inode"
            )
    finally:
        for leftover in (lock_a, lock_ren_a):
            if leftover.exists():
                shutil.rmtree(leftover, ignore_errors=True)


def run_sigkill_stress(
    mounts: list[Path],
    *,
    workers: int = 6,
    duration_seconds: float = 6.0,
    kill_interval_min: float = 0.06,
    kill_interval_max: float = 0.18,
    acquire_timeout: float = 30.0,
    stop_timeout: float = 10.0,
    stall_seconds: float = 0.0,
    server_dir: Path | None = None,
    reclaim_dead: bool = True,
    fsync: bool = True,
    impl: str = "python",
    driver_cmds: Sequence[str] | None = None,
) -> SigkillResult:
    """
    Run concurrent workers across mounts while randomly SIGKILLing holders.

    After the end, each worker must finish its last hold within `stop_timeout`. One file operation
    may block for `stall_seconds`, which extends every time limit.

    With `server_dir`, no worker may take over the lock of a dead holder. The lock must stay held
    until this process releases it by its token. It looks for the token in `server_dir`, which is
    the directory of `mounts` on the server, because a look through a Linux SMB mount could block
    the kernel (XF-INS-05). `reclaim_dead=False` lets Python workers follow that rule on any file
    system, for the unit test.
    """
    acquire_timeout += stall_seconds
    stop_timeout += stall_seconds
    if os.name == "nt":
        raise RuntimeError("SIGKILL stress harness requires POSIX")
    if not mounts:
        raise ValueError("At least one mount path is required")

    resolved_drivers = resolve_driver_cmds(impl, driver_cmds)
    run_id = uuid.uuid4().hex[:10]
    lock_name = f"xflock-sigkill-{run_id}.lock"
    ctx = multiprocessing.get_context("spawn")
    rng = random.Random(int(time.monotonic_ns()))

    with tempfile.TemporaryDirectory(prefix="xflock-sigkill-logs-") as log_tmp:
        log_dir = Path(log_tmp)
        stop_file = log_dir / "stop"
        active: list[tuple[int, BaseProcess]] = []
        unreaped: list[BaseProcess] = []
        kill_times: dict[int, float] = {}
        kills = 0
        seq = 0
        released: dict[str, float] = {}
        operator_error: str | None = None

        def act_as_operator() -> None:
            nonlocal operator_error
            if server_dir is None or operator_error is not None:
                return
            if (token := _find_dead_holder(server_dir / lock_name)) is None:
                return
            released[token] = time.monotonic()
            driver = resolved_drivers[seq % len(resolved_drivers)] if resolved_drivers else None
            try:
                _release_by_token(mounts[seq % len(mounts)] / lock_name, token, driver)
            except Exception as exc:  # noqa: BLE001
                operator_error = f"{type(exc).__name__}: {exc}"

        def spawn_worker(slot: int) -> BaseProcess:
            nonlocal seq
            seq += 1
            lock_path = mounts[slot % len(mounts)] / lock_name
            log_path = log_dir / f"worker-{seq:05d}.log"
            if resolved_drivers is None:
                proc = ctx.Process(
                    target=_sigkill_worker,
                    args=(
                        str(lock_path),
                        str(log_path),
                        str(stop_file),
                        acquire_timeout,
                        reclaim_dead,
                        fsync,
                    ),
                )
            else:
                drv = resolved_drivers[slot % len(resolved_drivers)]
                proc = ctx.Process(
                    target=_driver_sigkill_worker,
                    args=(
                        drv,
                        str(lock_path),
                        str(log_path),
                        str(stop_file),
                        acquire_timeout,
                        15.0 + stall_seconds,
                        fsync,
                    ),
                )
            proc.start()
            return proc

        for slot in range(workers):
            active.append((slot, spawn_worker(slot)))

        deadline = time.monotonic() + duration_seconds
        try:
            while time.monotonic() < deadline:
                time.sleep(rng.uniform(kill_interval_min, kill_interval_max))
                if time.monotonic() >= deadline:
                    break
                # The others have had the time since the last kill to take the lock over wrongly.
                act_as_operator()
                # Respawn any exited worker, then SIGKILL one random live worker.
                for idx, (slot, proc) in enumerate(active):
                    if not proc.is_alive():
                        proc.join(timeout=1.0)
                        active[idx] = (slot, spawn_worker(slot))
                victim_idx = rng.randrange(len(active))
                slot, victim = active[victim_idx]
                if victim.pid is not None and victim.is_alive():
                    kill_times[victim.pid] = time.monotonic()
                    if resolved_drivers is None:
                        try:
                            os.kill(victim.pid, signal.SIGKILL)
                            kills += 1
                        except ProcessLookupError:
                            pass
                    else:
                        _kill_process_tree(victim.pid)
                        kills += 1
                    victim.join(timeout=5.0)
                    if victim.is_alive():
                        unreaped.append(victim)
                active[victim_idx] = (slot, spawn_worker(slot))
        finally:
            stop_file.write_text("stop", encoding="utf-8")
            all_procs = [proc for _, proc in active] + unreaped
            stop_began = time.monotonic()
            while server_dir is not None and time.monotonic() < stop_began + stop_timeout:
                act_as_operator()
                if not any(proc.is_alive() for proc in all_procs):
                    break
                time.sleep(0.05)
            for proc in all_procs:
                proc.join(timeout=max(0.0, stop_began + stop_timeout - time.monotonic()))
            stop_ms = (time.monotonic() - stop_began) * 1000.0
            blocked = [proc.pid for proc in all_procs if proc.is_alive() and proc.pid is not None]
            for pid in blocked:
                print(_describe_blocked_worker(pid), flush=True)
            for pid in blocked:
                _kill_process_tree(pid)
            for proc in all_procs:
                proc.join(timeout=5.0)

        act_as_operator()
        completed, overlaps, first_error = _parse_sigkill_logs(
            log_dir, kill_times, None if server_dir is None else released
        )
        first_error = operator_error or first_error
        if blocked and first_error is None:
            first_error = (
                f"{len(blocked)} worker(s) still blocked {stop_timeout:g} s after the stop signal"
            )

    # Confirm that the lock is free through every mount (no wedge) after all kills stop.
    recovery_error: str | None = None
    recovery_ms = 0.0
    for mount in mounts:
        recovery_start = time.monotonic()
        trace: list[tuple[float, float, str]] = []
        try:
            if resolved_drivers is None:
                with (
                    _trace_os_calls(trace),
                    xflock.xflock(
                        mount / lock_name,
                        timeout=10.0 + stall_seconds,
                        poll_interval=0.01,
                        fsync=fsync,
                    ),
                ):
                    pass
            else:
                rc, res = _run_driver_once(
                    resolved_drivers[0],
                    [
                        "acquire",
                        "--lock",
                        str(mount / lock_name),
                        "--timeout",
                        str(10.0 + stall_seconds),
                        "--poll-interval",
                        "0.01",
                        "--fsync",
                        "true" if fsync else "false",
                        "--release-after",
                        "true",
                    ],
                    timeout=60.0 + 2 * stall_seconds,
                )
                if rc != 0 or not res.get("ok") or res.get("released") is not True:
                    raise RuntimeError(f"driver recovery failed: {res}")
        except Exception as exc:  # noqa: BLE001
            recovery_error = f"Post-kill recovery failed: {type(exc).__name__}: {exc}"
            if resolved_drivers is None:
                print(_describe_stall(trace, mounts, lock_name), flush=True)
            break
        finally:
            recovery_ms = max(recovery_ms, (time.monotonic() - recovery_start) * 1000.0)

    # Clean up lock container left over from killed stagers/retirers.
    leftover = mounts[0] / lock_name
    if leftover.exists():
        shutil.rmtree(leftover, ignore_errors=True)

    return SigkillResult(
        mounts=[str(m) for m in mounts],
        workers=workers,
        duration_seconds=duration_seconds,
        completed_holds=completed,
        kills=kills,
        overlaps=overlaps,
        recovery_ms=round(recovery_ms, 2),
        stop_ms=round(stop_ms, 2),
        operator_releases=len(released),
        error=first_error or recovery_error,
    )


def describe_mount(path: Path) -> str:
    """Return the filesystem type and options that `findmnt` reports, for the record."""
    findmnt = shutil.which("findmnt")
    if findmnt is None:
        return "unknown (findmnt is not installed)"
    result = subprocess.run(
        [findmnt, "-n", "-o", "FSTYPE,OPTIONS", "-T", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    return " ".join(result.stdout.split()) or "unknown"


def _measure_cycle_ms(lock_path: Path, *, fsync: bool, iterations: int = 15) -> float:
    samples: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        with xflock.xflock(lock_path, timeout=10.0, fsync=fsync):
            pass
        samples.append((time.perf_counter() - t0) * 1000.0)
    return round(statistics.median(samples), 3)


def _measure_driver_cycle_ms(
    driver_argv: tuple[str, ...], lock_path: Path, *, fsync: bool, iterations: int = 8
) -> float:
    samples: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        rc, res = _run_driver_once(
            driver_argv,
            [
                "acquire",
                "--lock",
                str(lock_path),
                "--timeout",
                "10.0",
                "--fsync",
                "true" if fsync else "false",
                "--release-after",
                "true",
            ],
        )
        if rc != 0 or not res.get("ok"):
            raise RuntimeError(f"driver latency probe failed: {res}")
        samples.append((time.perf_counter() - t0) * 1000.0)
    return round(statistics.median(samples), 3)


def run_invariant_checks(
    mount: Path,
    *,
    expect_non_local: bool = False,
    impl: str = "python",
    driver_cmds: Sequence[str] | None = None,
) -> InvariantResult:
    """Verify Q3 filesystem classification, Q5 foreign siblings, operator release, and latency."""
    resolved_drivers = resolve_driver_cmds(impl, driver_cmds)
    run_id = uuid.uuid4().hex[:10]
    probe_lock = mount / f"xflock-inv-{run_id}.lock"

    if resolved_drivers is not None:
        drv_error: str | None = None
        any_local = False
        all_foreign_retired = True
        all_op_ok = True
        all_clean_ok = True
        fsync_true_samples: list[float] = []
        fsync_false_samples: list[float] = []

        for drv_idx, drv in enumerate(resolved_drivers):
            drv_lock = mount / f"xflock-inv-{run_id}-{drv_idx}.lock"
            rc_id, id_res = _run_driver_once(drv, ["identity", "--path", str(mount)])
            if rc_id != 0:
                return InvariantResult(
                    mount=str(mount),
                    is_verified_local_fs=False,
                    expect_non_local=expect_non_local,
                    foreign_sibling_retired=False,
                    operator_release_ok=False,
                    median_fsync_true_ms=0.0,
                    median_fsync_false_ms=0.0,
                    error=f"driver[{drv_idx}] identity failed: {id_res}",
                )
            is_local = bool(id_res.get("is_verified_local_fs"))
            any_local = any_local or is_local
            if expect_non_local and is_local and drv_error is None:
                drv_error = (
                    f"Q3 violation on driver[{drv_idx}]: expected non-local filesystem for "
                    f"{mount}, got local=True"
                )

            foreign_retired = False
            proc, ev = _start_driver_hold(
                drv, drv_lock, timeout=10.0, poll_interval=0.01, fsync=False
            )
            try:
                tok = str(ev["token"])
                (drv_lock / "held" / ".DS_Store").write_bytes(b"junk")
                rel = _release_driver_hold(proc)
                owner_file = drv_lock / "held" / f"owner-{tok}.json"
                foreign_retired = not owner_file.exists() and bool(rel.get("released", False))
                if not foreign_retired and drv_error is None:
                    drv_error = (
                        f"Q5 violation on driver[{drv_idx}]: foreign sibling prevented "
                        f"owner-<token>.json retirement"
                    )
            finally:
                _cleanup_driver_proc(proc)
                if drv_lock.exists():
                    shutil.rmtree(drv_lock, ignore_errors=True)
            all_foreign_retired = all_foreign_retired and foreign_retired

            op_ok = False
            op_proc, op_ev = _start_driver_hold(
                drv, drv_lock, timeout=10.0, poll_interval=0.01, fsync=False
            )
            try:
                op_tok = str(op_ev["token"])
                rc_rel, rel_res = _run_driver_once(
                    drv, ["release", "--lock", str(drv_lock), "--token", op_tok]
                )
                op_ok = rc_rel == 0 and bool(rel_res.get("released"))
                if not op_ok and drv_error is None:
                    drv_error = f"Operator release on driver[{drv_idx}] returned {rel_res}"
                _release_driver_hold(op_proc)
            finally:
                _cleanup_driver_proc(op_proc)
                if drv_lock.exists():
                    shutil.rmtree(drv_lock, ignore_errors=True)
            all_op_ok = all_op_ok and op_ok

            fsync_true_samples.append(_measure_driver_cycle_ms(drv, drv_lock, fsync=True))
            fsync_false_samples.append(_measure_driver_cycle_ms(drv, drv_lock, fsync=False))

            # Offline container cleanup after all contenders have stopped.
            rc_cln1, cln1_res = _run_driver_once(drv, ["clean", "--lock", str(drv_lock)])
            rc_cln2, cln2_res = _run_driver_once(drv, ["clean", "--lock", str(drv_lock)])
            clean_ok = (
                rc_cln1 == 0
                and bool(cln1_res.get("ok"))
                and cln1_res.get("cleaned") is True
                and not drv_lock.exists()
                and rc_cln2 == 0
                and bool(cln2_res.get("ok"))
                and cln2_res.get("cleaned") is False
            )
            if not clean_ok and drv_error is None:
                drv_error = (
                    f"Offline clean on driver[{drv_idx}] failed: "
                    f"first={cln1_res}, second={cln2_res}, exists={drv_lock.exists()}"
                )
            if drv_lock.exists():
                shutil.rmtree(drv_lock, ignore_errors=True)
            all_clean_ok = all_clean_ok and clean_ok

        return InvariantResult(
            mount=str(mount),
            is_verified_local_fs=any_local,
            expect_non_local=expect_non_local,
            foreign_sibling_retired=all_foreign_retired,
            operator_release_ok=all_op_ok,
            median_fsync_true_ms=round(statistics.median(fsync_true_samples), 2),
            median_fsync_false_ms=round(statistics.median(fsync_false_samples), 2),
            offline_clean_ok=all_clean_ok,
            error=drv_error,
        )

    local_checker = getattr(_fs, "_is_verified_local_filesystem", None)
    if local_checker is None:
        return InvariantResult(
            mount=str(mount),
            is_verified_local_fs=False,
            expect_non_local=expect_non_local,
            foreign_sibling_retired=False,
            operator_release_ok=False,
            median_fsync_true_ms=0.0,
            median_fsync_false_ms=0.0,
            error="Missing _is_verified_local_filesystem helper on xflock._fs",
        )

    is_local = bool(local_checker(mount))
    error: str | None = None
    if expect_non_local and is_local:
        error = f"Q3 violation: expected non-local filesystem for {mount}, got local=True"

    # Q5: Foreign sibling inside <lock>/held/ must NOT block owner-<token>.json retirement.
    foreign_retired = False
    handle = xflock.acquire_xflock(probe_lock, timeout=10.0)
    foreign_file = probe_lock / "held" / ".DS_Store"
    foreign_file.write_bytes(b"junk")
    try:
        try:
            handle.release()
        except (xflock.ForeignEntriesLeftoverError, OSError):
            pass
        owner_file = probe_lock / "held" / f"owner-{handle.token}.json"
        foreign_retired = not owner_file.exists() and handle.released
        if not foreign_retired and error is None:
            error = "Q5 violation: foreign sibling prevented owner-<token>.json retirement"
    finally:
        if probe_lock.exists():
            shutil.rmtree(probe_lock, ignore_errors=True)

    # Operator token release.
    op_ok = False
    op_handle = xflock.acquire_xflock(probe_lock, timeout=10.0)
    try:
        op_ok = bool(xflock.release_xflock(probe_lock, token=op_handle.token))
        if not op_ok and error is None:
            error = "Operator release_xflock(token=...) returned False"
    finally:
        if probe_lock.exists():
            shutil.rmtree(probe_lock, ignore_errors=True)

    # Latency measurement (fsync=True vs fsync=False).
    fsync_true_ms = _measure_cycle_ms(probe_lock, fsync=True)
    fsync_false_ms = _measure_cycle_ms(probe_lock, fsync=False)

    # Offline container cleanup after all contenders have stopped.
    clean_ok = False
    try:
        cleaned_first = xflock.clean_xflock(probe_lock)
        cleaned_second = xflock.clean_xflock(probe_lock)
        clean_ok = cleaned_first is True and not probe_lock.exists() and cleaned_second is False
        if not clean_ok and error is None:
            error = (
                f"Offline clean_xflock failed: first={cleaned_first}, "
                f"second={cleaned_second}, exists={probe_lock.exists()}"
            )
    except Exception as exc:  # noqa: BLE001
        if error is None:
            error = f"Offline clean_xflock raised {type(exc).__name__}: {exc}"
    finally:
        if probe_lock.exists():
            shutil.rmtree(probe_lock, ignore_errors=True)

    return InvariantResult(
        mount=str(mount),
        is_verified_local_fs=is_local,
        expect_non_local=expect_non_local,
        foreign_sibling_retired=foreign_retired,
        operator_release_ok=op_ok,
        median_fsync_true_ms=fsync_true_ms,
        median_fsync_false_ms=fsync_false_ms,
        offline_clean_ok=clean_ok,
        error=error,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify xflock.xflock mutual exclusion, crash recovery, and mount invariants."
    )
    parser.add_argument(
        "mounts",
        nargs="*",
        type=Path,
        help="One or more directories pointing to the same filesystem (e.g. two nosharecache mounts).",
    )
    parser.add_argument("--processes", type=int, default=4, help="Overlap oracle worker processes.")
    parser.add_argument("--holds", type=int, default=40, help="Holds per worker in overlap oracle.")
    parser.add_argument(
        "--sigkill-seconds",
        type=float,
        default=6.0,
        help="Duration of SIGKILL stress run (0 to skip).",
    )
    parser.add_argument(
        "--expect-non-local",
        action="store_true",
        help="Fail if _is_verified_local_filesystem reports True (Q3 check for NFS/SMB/FUSE).",
    )
    parser.add_argument(
        "--self-test-broken-lock",
        action="store_true",
        help="Negative probe: verify overlap oracle catches overlapping holds on a broken no-op lock.",
    )
    parser.add_argument(
        "--impl",
        choices=_VALID_IMPLS,
        default="python",
        help="Implementation surface to exercise (python, rust, ts, or mixed).",
    )
    parser.add_argument(
        "--driver-cmd",
        action="append",
        default=None,
        help="Explicit conformance driver command (repeatable; `<cmd>` or `<impl>=<cmd>`).",
    )
    parser.add_argument(
        "--server-dir",
        type=Path,
        default=None,
        help="The directory of the mounts on the SMB server, for the SIGKILL stress on Linux SMB.",
    )
    parser.add_argument(
        "--time-limit",
        type=float,
        default=300.0,
        help="Wall-clock timeout in seconds for the overlap oracle.",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON summary file.")
    args = parser.parse_args(argv)

    # Preflight driver configuration early before creating mounts or running tests.
    resolve_driver_cmds(args.impl, args.driver_cmd)

    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if args.mounts:
            # Create the first mount directory BEFORE resolving sibling mounts so an
            # independent NFS client cache on mounts[1:] does not record a negative dentry.
            args.mounts[0].mkdir(parents=True, exist_ok=True)
            mounts = [p.resolve() for p in args.mounts]
            for mount in mounts[1:]:
                if not mount.is_dir():
                    mount.mkdir(parents=True, exist_ok=True)
        else:
            tmp_ctx = tempfile.TemporaryDirectory(prefix="xflock-netfs-verify-")
            mounts = [Path(tmp_ctx.name)]

        if args.self_test_broken_lock:
            probe = run_overlap_oracle(
                mounts,
                processes=max(4, args.processes),
                holds=20,
                hold_seconds=0.01,
                gap_max_seconds=0.0,
                broken_lock=True,
                impl=args.impl,
                driver_cmds=args.driver_cmd,
            )
            ok = probe.overlaps > 0 and probe.completed_holds == probe.expected_holds
            status = "PASS" if ok else "FAIL"
            print(
                f"negative-probe (broken-lock): {status} "
                f"overlaps={probe.overlaps} holds={probe.completed_holds}/{probe.expected_holds}",
                file=sys.stderr if not ok else sys.stdout,
            )
            return 0 if ok else 1

        on_smb = not _fs._may_look_into(mounts[0] / "x")
        if on_smb and args.sigkill_seconds > 0 and args.server_dir is None:
            parser.error(
                "on a Linux SMB mount, pass --server-dir or --sigkill-seconds 0: the SIGKILL "
                "stress looks into a lock that others wait for, which is safe only on the server"
            )

        mount_info = {str(mount): describe_mount(mount) for mount in mounts}
        for name, info in mount_info.items():
            print(f"mount: {name} {info}")
        oracle = run_overlap_oracle(
            mounts,
            processes=args.processes,
            holds=args.holds,
            time_limit=args.time_limit,
            impl=args.impl,
            driver_cmds=args.driver_cmd,
        )
        oracle_ok = (
            oracle.overlaps == 0
            and oracle.completed_holds == oracle.expected_holds
            and oracle.error is None
        )
        print(
            f"overlap-oracle: {'PASS' if oracle_ok else 'FAIL'} "
            f"holds={oracle.completed_holds}/{oracle.expected_holds} overlaps={oracle.overlaps}"
            + (f" error={oracle.error}" if oracle.error else ""),
            flush=True,
        )
        if not oracle_ok:
            summary_fail: dict[str, Any] = {
                "impl": args.impl,
                "mounts": mount_info,
                "overlap_oracle": asdict(oracle),
                "invariants": None,
                "sigkill_stress": None,
                "passed": False,
            }
            if args.json_out is not None:
                args.json_out.write_text(
                    json.dumps(summary_fail, indent=2) + "\n", encoding="utf-8"
                )
            return 1

        invariants = run_invariant_checks(
            mounts[0],
            expect_non_local=args.expect_non_local,
            impl=args.impl,
            driver_cmds=args.driver_cmd,
        )
        if on_smb and invariants.error is None:
            try:
                check_dead_holder_keeps_lock(mounts)
            except Exception as exc:  # noqa: BLE001
                error = f"dead holder on SMB: {type(exc).__name__}: {exc}"
                invariants = replace(invariants, error=error)
        elif not on_smb and len(mounts) >= 2 and invariants.error is None:
            try:
                check_two_mount_assert_owned(mounts)
            except Exception as exc:  # noqa: BLE001
                error = f"two-mount assert_owned: {type(exc).__name__}: {exc}"
                invariants = replace(invariants, error=error)
        inv_ok = (
            invariants.error is None
            and invariants.foreign_sibling_retired
            and invariants.operator_release_ok
            and invariants.offline_clean_ok
        )
        print(
            f"invariants: {'PASS' if inv_ok else 'FAIL'} "
            f"local_fs={invariants.is_verified_local_fs} "
            f"q5_foreign={invariants.foreign_sibling_retired} "
            f"op_release={invariants.operator_release_ok} "
            f"offline_clean={invariants.offline_clean_ok} "
            f"fsync_true_ms={invariants.median_fsync_true_ms} "
            f"fsync_false_ms={invariants.median_fsync_false_ms}"
            + (f" error={invariants.error}" if invariants.error else "")
        )

        sigkill: SigkillResult | None = None
        sigkill_ok = True
        if args.sigkill_seconds > 0 and os.name != "nt":
            kill_min, kill_max = (0.3, 0.9) if on_smb else (0.06, 0.18)
            stall_s = _sigkill_stall_seconds(mount_info, on_smb=on_smb)
            sigkill = run_sigkill_stress(
                mounts,
                duration_seconds=args.sigkill_seconds,
                kill_interval_min=kill_min,
                kill_interval_max=kill_max,
                stall_seconds=stall_s,
                server_dir=args.server_dir if on_smb else None,
                impl=args.impl,
                driver_cmds=args.driver_cmd,
            )
            sigkill_ok = (
                sigkill.overlaps == 0
                and sigkill.completed_holds > 0
                and sigkill.kills > 0
                and sigkill.error is None
            )
            print(
                f"sigkill-stress: {'PASS' if sigkill_ok else 'FAIL'} "
                f"holds={sigkill.completed_holds} kills={sigkill.kills} "
                f"overlaps={sigkill.overlaps} recovery_ms={sigkill.recovery_ms} "
                f"stop_ms={sigkill.stop_ms} operator_releases={sigkill.operator_releases}"
                + (f" error={sigkill.error}" if sigkill.error else "")
            )

        summary: dict[str, Any] = {
            "impl": args.impl,
            "mounts": mount_info,
            "overlap_oracle": asdict(oracle),
            "invariants": asdict(invariants),
            "sigkill_stress": asdict(sigkill) if sigkill is not None else None,
            "passed": bool(oracle_ok and inv_ok and sigkill_ok),
        }
        if args.json_out is not None:
            args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

        return 0 if summary["passed"] else 1
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
