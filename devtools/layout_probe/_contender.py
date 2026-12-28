"""
Contender of `smb_list_stress.py`: `python -I -S _contender.py SRC LOCK SECONDS HOLD_MS GAP_MS
POLL TIMEOUT START_AT STOP_FILE SHORT`.

SRC goes first on `sys.path`, so `import xflock` loads the build under test. The contender
acquires, holds, and releases LOCK in a loop until SECONDS pass or STOP_FILE exists, and
records each hold as `(enter, leave)` in `time.monotonic()`, which is one clock for all
processes of a host. The driver finds overlaps in these intervals, so this witness needs
nothing from the lock or from the file system. It also reports how long acquire calls took,
whatever their outcome (`wait_max_s`, `wait_p99_s`). Standard library only.

With SHORT = 1 it stands for a series of programs that lock once and exit, such as `xflock run`:
before each acquire it forgets when it last pruned the lock, as a new process does, and waits
50 to 150 ms, about the time to start one.
"""

from __future__ import annotations

import json
import os
import random
import sys
import time
import traceback
from typing import Any

SRC, LOCK = sys.argv[1], sys.argv[2]
SECONDS, HOLD_MS, GAP_MS = float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
POLL, TIMEOUT, START_AT = float(sys.argv[6]), float(sys.argv[7]), float(sys.argv[8])
STOP_FILE, SHORT = sys.argv[9], sys.argv[10] == "1"

sys.path.insert(0, SRC)

import xflock  # noqa: E402  (the build under test, from the path above)
import xflock.locking  # noqa: E402


def main() -> int:
    out: dict[str, Any] = {
        "pid": os.getpid(),
        "xflock_file": os.path.realpath(xflock.__file__ or ""),
        "holds": [],
        "timeouts": 0,
        "lost": 0,
        "unreleased": 0,
        "errors": {},
        "error_samples": [],
        "acquires": 0,
        "wait_max_s": 0.0,
        "wait_p99_s": 0.0,
    }
    waits: list[float] = []
    holds: list[tuple[float, float]] = out["holds"]
    errors: dict[str, int] = out["errors"]
    samples: list[str] = out["error_samples"]

    def error(where: str, exc: BaseException) -> None:
        key = f"{where}:{type(exc).__name__}"
        errors[key] = errors.get(key, 0) + 1
        if len(samples) < 5:
            tb = " | ".join(traceback.format_exc().strip().splitlines()[-3:])
            samples.append(f"{key}: {exc} [{tb}]")

    rng = random.Random(os.getpid() ^ time.monotonic_ns())
    delay = START_AT - time.time()
    if delay > 0:
        time.sleep(delay)
    end = time.monotonic() + SECONDS
    while time.monotonic() < end and not os.path.exists(STOP_FILE):
        if SHORT:
            time.sleep(rng.uniform(0.05, 0.15))
            xflock.locking._LAST_PRUNE_MONO.clear()  # pyright: ignore[reportPrivateUsage]
        t0 = time.monotonic()
        try:
            handle = xflock.acquire_xflock(LOCK, timeout=TIMEOUT, poll_interval=POLL, fsync=False)
        except xflock.LockTimeoutError:
            waits.append(time.monotonic() - t0)
            out["timeouts"] += 1
            continue
        except Exception as exc:  # noqa: BLE001 - counted and reported by the driver
            waits.append(time.monotonic() - t0)
            error("acquire", exc)
            time.sleep(0.01)
            continue
        enter = time.monotonic()
        waits.append(enter - t0)
        time.sleep(HOLD_MS / 1000.0 * rng.uniform(0.5, 1.5))
        leave = time.monotonic()
        holds.append((enter, leave))
        for attempt in range(5):
            try:
                if not handle.release():
                    out["lost"] += 1
                break
            except OSError as exc:
                error("release", exc)
                time.sleep(0.05)
                if attempt == 4:
                    out["unreleased"] += 1
        time.sleep(rng.uniform(0.0, 2.0 * GAP_MS / 1000.0))
    waits.sort()
    if waits:
        out["acquires"] = len(waits)
        out["wait_max_s"] = waits[-1]
        out["wait_p99_s"] = waits[min(len(waits) - 1, (99 * len(waits)) // 100)]
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
