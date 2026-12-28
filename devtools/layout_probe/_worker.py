"""
Worker of `bench.py` and `old_client_check.py`: one interpreter, started as
`python -I -S _worker.py SRC`.

SRC goes first on `sys.path`, so `import xflock` loads the build under test. Commands arrive
as JSON lines on stdin, and each gets one JSON line on stdout. A command that fails reports
`error`, which stops the driver; `acquire`, `release`, and `inspect` instead report the
exception they got as data. Standard library only.
"""

from __future__ import annotations

import gc
import json
import os
import sys
import time
import traceback
from typing import Any

sys.path.insert(0, sys.argv[1])

import xflock  # noqa: E402  (the build under test, from the path above)

Answer = dict[str, Any]


def _wait_until(wall: float) -> None:
    delay = wall - time.time()
    if delay > 0:
        time.sleep(delay)


def _names(path: str) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError as exc:
        return [f"<{type(exc).__name__}>"]


def hello(_: Answer) -> Answer:
    return {
        "pid": os.getpid(),
        "xflock_file": os.path.realpath(xflock.__file__ or ""),
        "xflock_version": getattr(xflock, "__version__", "?"),
        "python": sys.version.split()[0],
    }


def fingerprint(msg: Answer) -> Answer:
    """What a held lock looks like on disk: the lock's parent, the lock, and `held` if any."""
    lock = msg["lock"]
    parent = os.path.dirname(lock)
    handle = xflock.acquire_xflock(lock, timeout=30, fsync=False)
    try:
        in_parent = _names(parent)
        in_lock = _names(lock)
        in_held = _names(os.path.join(lock, "held")) if "held" in in_lock else []
    finally:
        handle.release()
    after = _names(parent)
    if "held" in in_lock:
        layout = "container+staging" if "staging" in in_lock else "container"
    elif any(n.startswith("owner-") for n in in_lock):
        layout = "sidecar"
    else:
        layout = "unknown"
    return {
        "layout": layout,
        "parent_while_held": in_parent,
        "lock_while_held": [n if not n.startswith("owner-") else "owner-*" for n in in_lock],
        "held_while_held": ["owner-*" if n.startswith("owner-") else n for n in in_held],
        "parent_after_release": after,
    }


def cycles(msg: Answer) -> Answer:
    """Acquire and release without contention, `n` times or for `seconds`, whichever ends first."""
    lock, fsync = msg["lock"], bool(msg["fsync"])
    n, seconds = int(msg["n"]), float(msg["seconds"])
    if "start_at" in msg:
        _wait_until(float(msg["start_at"]))
    durations: list[int] = []
    lost = 0
    gc.collect()
    gc.disable()
    try:
        end = time.perf_counter() + seconds
        while len(durations) < n and time.perf_counter() < end:
            t0 = time.perf_counter_ns()
            handle = xflock.acquire_xflock(lock, timeout=60, poll_interval=0.002, fsync=fsync)
            if not handle.release():
                lost += 1
            durations.append(time.perf_counter_ns() - t0)
    finally:
        gc.enable()
    return {"durations_ns": durations, "lost": lost}


def contend(msg: Answer) -> Answer:
    """Acquire, hold, release in a loop for `seconds` from `start_at`; time each acquire."""
    lock, fsync = msg["lock"], bool(msg["fsync"])
    seconds, hold = float(msg["seconds"]), float(msg["hold_s"])
    poll, timeout = float(msg["poll"]), float(msg["timeout"])
    _wait_until(float(msg["start_at"]))
    waits: list[int] = []
    timeouts = lost = 0
    gc.collect()
    gc.disable()
    started = time.perf_counter()
    try:
        end = started + seconds
        while time.perf_counter() < end:
            t0 = time.perf_counter_ns()
            try:
                handle = xflock.acquire_xflock(
                    lock, timeout=timeout, poll_interval=poll, fsync=fsync
                )
            except xflock.LockTimeoutError:
                timeouts += 1
                continue
            waits.append(time.perf_counter_ns() - t0)
            if hold > 0:
                time.sleep(hold)
            if not handle.release():
                lost += 1
    finally:
        gc.enable()
    return {
        "waits_ns": waits,
        "timeouts": timeouts,
        "lost": lost,
        "elapsed_s": time.perf_counter() - started,
    }


def scan(msg: Answer) -> Answer:
    """List a directory and `lstat` every entry in it, in a loop, as `ls -l` does."""
    directory: str = msg["dir"]
    seconds = float(msg["seconds"])
    _wait_until(float(msg["start_at"]))
    durations: list[int] = []
    entries = vanished = 0
    gc.collect()
    gc.disable()
    try:
        end = time.perf_counter() + seconds
        while time.perf_counter() < end:
            t0 = time.perf_counter_ns()
            names = os.listdir(directory)
            for name in names:
                try:
                    os.lstat(os.path.join(directory, name))
                except FileNotFoundError:
                    vanished += 1
            durations.append(time.perf_counter_ns() - t0)
            entries = len(names)
    finally:
        gc.enable()
    return {"durations_ns": durations, "entries": entries, "vanished": vanished}


_held: list[Any] = []


def _exception(exc: BaseException, started: float) -> Answer:
    return {
        "ok": False,
        "type": type(exc).__name__,
        "mro": [c.__name__ for c in type(exc).__mro__],
        "message": str(exc),
        "elapsed_s": time.monotonic() - started,
    }


def acquire(msg: Answer) -> Answer:
    """Acquire and keep the handle; report the exception, if any, as data."""
    started = time.monotonic()
    try:
        handle = xflock.acquire_xflock(
            msg["lock"], timeout=float(msg["timeout"]), poll_interval=0.01, fsync=False
        )
    except Exception as exc:  # noqa: BLE001 - the driver judges the exception
        return _exception(exc, started)
    _held.append(handle)
    return {"ok": True, "token": handle.token, "elapsed_s": time.monotonic() - started}


def release(_: Answer) -> Answer:
    started = time.monotonic()
    try:
        return {"ok": True, "released": bool(_held.pop().release())}
    except Exception as exc:  # noqa: BLE001 - the driver judges the exception
        return _exception(exc, started)


def inspect(msg: Answer) -> Answer:
    started = time.monotonic()
    try:
        info = xflock.inspect_xflock(msg["lock"])
    except Exception as exc:  # noqa: BLE001 - the driver judges the exception
        return _exception(exc, started)
    return {
        "ok": True,
        "lock_path": str(getattr(info, "lock_path", "?")),
        "status": str(getattr(info, "status", "?")),
        "reason": str(getattr(info, "invalid_reason", None)),
        "detail": str(getattr(info, "detail", None)),
    }


COMMANDS = {
    "acquire": acquire,
    "release": release,
    "inspect": inspect,
    "hello": hello,
    "fingerprint": fingerprint,
    "cycles": cycles,
    "contend": contend,
    "scan": scan,
}


def main() -> int:
    for line in sys.stdin:
        msg: Answer = json.loads(line)
        if msg.get("op") == "exit":
            return 0
        try:
            answer = COMMANDS[msg["op"]](msg)
        except Exception as exc:  # noqa: BLE001 - reported to the driver, which stops the run
            tb = traceback.format_exc().strip().splitlines()
            answer = {"error": f"{type(exc).__name__}: {exc} [{' | '.join(tb[-3:])}]"}
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
