"""
Measure ordinary use of a lock on one or two mounts of one directory.

    uv run --project python --locked python devtools/netfs/usage_profile.py \
        --workload c [--src DIR] [--label NAME] [--seconds 40] DIR_A [DIR_B]

DIR_A and DIR_B are the same directory, reached through two mounts. The workloads:

- a: one process on one mount, nobody else
- b: four processes on one mount; each takes the lock about five times a second for 20 ms
- c: two processes on each mount; each takes the lock about once a second for 50 ms
- d: the same processes without a pause, like the overlap test of `verify_network_fs.py`
- e: like c, and every 5 s one process is killed and replaced

It prints one `usage:` line: how many acquires succeeded, the errors by type, the time to
acquire and to release in ms (median/99th percentile/worst), and how many holds overlapped.
`--src` names the directory that holds the `xflock` package to measure, so that one job can
compare two source trees. `loopback.sh smb usage` runs this. Diagnostic, not a test.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import importlib
import json
import math
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
ACQUIRE_TIMEOUT_S = 30.0
# After the measured time a worker may still wait for the server, which can take 35 s.
STOP_LIMIT_S = 60.0


@dataclass(frozen=True)
class Workload:
    mounts: int
    per_mount: int
    # A process pauses between two uses for a random time of up to twice this.
    pause_s: float
    hold_s: float
    # None means the default of the library.
    poll_s: float | None = None
    kill_every_s: float = 0.0


WORKLOADS = {
    "a": Workload(mounts=1, per_mount=1, pause_s=0.01, hold_s=0.01),
    "b": Workload(mounts=1, per_mount=4, pause_s=0.15, hold_s=0.02),
    "c": Workload(mounts=2, per_mount=2, pause_s=0.95, hold_s=0.05),
    "d": Workload(mounts=2, per_mount=2, pause_s=0.003, hold_s=0.004, poll_s=0.01),
    "e": Workload(mounts=2, per_mount=2, pause_s=0.95, hold_s=0.05, kill_every_s=5.0),
}


def load(src: str | None) -> tuple[Any, Any]:
    """Import `xflock`, from `src` if given, and the harness whose helpers this script uses."""
    if src:
        sys.path.insert(0, str(Path(src).resolve()))
    sys.path.insert(0, str(HERE.parents[1]))
    lock_module = importlib.import_module("xflock")
    if src and Path(src).resolve() not in Path(str(lock_module.__file__)).resolve().parents:
        raise SystemExit(f"error: xflock came from {lock_module.__file__}, not from {src}")
    return lock_module, importlib.import_module("verify_network_fs")


class CallLog:
    """Counts the file system calls of a worker by name and outcome."""

    def __init__(self, recent: Any) -> None:
        # Prints each call that takes a second or more, and keeps the last ones.
        self.recent: Any = recent
        self.counts: collections.Counter[str] = collections.Counter()
        self.slow: int = 0
        self.worst_s: float = 0.0

    def append(self, call: tuple[float, float, str]) -> None:
        self.recent.append(call)
        words = call[2].split(" ")
        self.counts[f"{words[0]} {words[-1]}"] += 1
        self.slow += call[1] >= 1.0
        self.worst_s = max(self.worst_s, call[1])


def worker(args: argparse.Namespace) -> None:
    """
    Use the lock until the stop file appears. Each line of the log is one event with times of
    the system-wide monotonic clock: `A` acquired (asked, got), `H` hold over (got, until),
    `R` released (asked, done, result), `X` error, `C` the calls so far.
    """
    lock_module, harness = load(args.src)
    lock_path, stop_file = Path(args.worker[0]), Path(args.worker[2])
    pause_s, hold_s = float(args.worker[3]), float(args.worker[4])
    options: dict[str, float] = {"timeout": ACQUIRE_TIMEOUT_S}
    if args.worker[5]:
        options["poll_interval"] = float(args.worker[5])
    rng = random.Random(os.getpid() ^ time.monotonic_ns())
    calls = CallLog(harness._RecentCalls())
    counts_written = time.monotonic()

    with open(args.worker[1], "a", encoding="utf-8", buffering=1) as log:

        def failed(step: str, began: float, exc: Exception) -> None:
            text = " ".join(f"{type(exc).__name__}: {exc} calls=[{calls.recent}]".split())
            log.write(f"X {step} {began:.6f} {time.monotonic():.6f} {text}\n")

        def write_counts() -> None:
            totals = {"slow": calls.slow, "worst_s": calls.worst_s, "calls": calls.counts}
            log.write(f"C {json.dumps(totals)}\n")

        with harness._trace_os_calls(calls):
            while not stop_file.exists():
                time.sleep(rng.uniform(0.0, 2.0 * pause_s))
                asked = time.monotonic()
                try:
                    lease = lock_module.acquire_xflock(lock_path, **options)
                except Exception as exc:  # noqa: BLE001 - every error is a result here
                    failed("acquire", asked, exc)
                    continue
                got = time.monotonic()
                log.write(f"A {asked:.6f} {got:.6f}\n")
                time.sleep(hold_s)
                until = time.monotonic()
                # Written before the release: a worker that is killed without this line still held.
                log.write(f"H {got:.6f} {until:.6f}\n")
                try:
                    released = lease.release()
                except Exception as exc:  # noqa: BLE001
                    failed("release", until, exc)
                    continue
                log.write(f"R {until:.6f} {time.monotonic():.6f} {int(released)}\n")
                if time.monotonic() - counts_written >= 1.0:
                    write_counts()
                    counts_written = time.monotonic()
        write_counts()


@dataclass
class Totals:
    waits: list[float]
    releases: list[float]
    holds: dict[str, list[tuple[float, float]]]
    errors: collections.Counter[str]
    first_error: dict[str, str]
    calls: collections.Counter[str]
    slow: int = 0
    worst_call_s: float = 0.0
    worst_failed_s: float = 0.0
    killed_holding: int = 0


def read_logs(log_dir: Path, ended_at: dict[str, float]) -> Totals:
    """Add up the worker logs. `ended_at` has the time just before each kill, by log name."""
    totals = Totals([], [], {}, collections.Counter(), {}, collections.Counter())
    for log_file in sorted(log_dir.glob("worker-*.log")):
        holds = totals.holds.setdefault(log_file.name, [])
        got: float | None = None
        counts: dict[str, Any] = {}
        for line in log_file.read_text(encoding="utf-8").splitlines():
            tag, _, rest = line.partition(" ")
            words = rest.split(" ")
            if tag == "A":
                totals.waits.append(float(words[1]) - float(words[0]))
                got = float(words[1])
            elif tag == "H":
                holds.append((float(words[0]), float(words[1])))
                got = None
            elif tag == "R":
                totals.releases.append(float(words[1]) - float(words[0]))
                if words[2] != "1":
                    totals.errors["release returned False"] += 1
            elif tag == "X":
                kind = f"{words[0]} {words[3].rstrip(':')}"
                totals.errors[kind] += 1
                totals.worst_failed_s = max(
                    totals.worst_failed_s, float(words[2]) - float(words[1])
                )
                totals.first_error.setdefault(kind, " ".join(words[3:])[:1500])
            elif tag == "C":
                counts = json.loads(rest)
        if got is not None and log_file.name in ended_at:
            holds.append((got, max(got, ended_at[log_file.name])))
            totals.killed_holding += 1
        totals.calls.update(counts.get("calls", {}))
        totals.slow += counts.get("slow", 0)
        totals.worst_call_s = max(totals.worst_call_s, counts.get("worst_s", 0.0))
    return totals


def three(seconds: list[float]) -> str:
    """Median, 99th percentile and worst, in ms."""
    if not seconds:
        return "-"
    ordered = sorted(seconds)
    p99 = ordered[max(0, math.ceil(0.99 * len(ordered)) - 1)]
    return "/".join(
        f"{value * 1000:.1f}" for value in (statistics.median(ordered), p99, ordered[-1])
    )


def measure(args: argparse.Namespace) -> int:
    lock_module, harness = load(args.src)
    workload = WORKLOADS[args.workload]
    if len(args.dirs) < workload.mounts:
        raise SystemExit(f"error: workload {args.workload} needs {workload.mounts} directories")
    lock_name = f"usage-{uuid.uuid4().hex[:10]}.lock"
    local = Path(tempfile.mkdtemp(prefix="xflock-usage-"))
    stop_file = local / "stop"
    workers: dict[str, tuple[subprocess.Popen[bytes], str]] = {}
    ended_at: dict[str, float] = {}
    rng = random.Random()

    def start(directory: str) -> None:
        name = f"worker-{len(workers) + len(ended_at):03d}.log"
        command = [sys.executable, str(HERE), "--workload", args.workload]
        command += ["--src", args.src] if args.src else []
        poll = "" if workload.poll_s is None else str(workload.poll_s)
        command += ["--worker", str(Path(directory) / lock_name), str(local / name), str(stop_file)]
        command += [str(workload.pause_s), str(workload.hold_s), poll]
        workers[name] = (subprocess.Popen(command), directory)

    def end(name: str) -> None:
        process, _directory = workers.pop(name)
        ended_at[name] = time.monotonic()
        process.kill()
        process.wait()

    print(f"usage: measuring {Path(str(lock_module.__file__)).parent}", flush=True)
    for directory in args.dirs[: workload.mounts]:
        for _ in range(workload.per_mount):
            start(directory)
    began = time.monotonic()
    next_kill = began + workload.kill_every_s if workload.kill_every_s else math.inf
    kills = 0
    try:
        while (now := time.monotonic()) < began + args.seconds:
            if now >= next_kill:
                name = rng.choice(sorted(workers))
                directory = workers[name][1]
                end(name)
                start(directory)
                kills += 1
                next_kill += workload.kill_every_s
            time.sleep(0.05)

        stop_file.touch()
        stopping = time.monotonic()
        while any(process.poll() is None for process, _ in workers.values()):
            if time.monotonic() - stopping > STOP_LIMIT_S:
                break
            time.sleep(0.05)
        stuck = [name for name, (process, _) in workers.items() if process.poll() is None]
        crashed = sum(process.returncode not in (None, 0) for process, _ in workers.values())
        for name in stuck:
            end(name)
        stop_s = time.monotonic() - stopping
    finally:
        # A worker that outlives this process would keep the mount busy.
        for process, _directory in workers.values():
            if process.poll() is None:
                process.kill()

    totals = read_logs(local, ended_at)
    overlaps = harness.count_overlaps(list(totals.holds.values()))
    errors = ",".join(f"{kind}={count}" for kind, count in sorted(totals.errors.items()))
    print(
        f"usage: label={args.label} workload={args.workload} "
        f"processes={workload.mounts * workload.per_mount} mounts={workload.mounts} "
        f"seconds={args.seconds:g} acquires={len(totals.waits)} errors=[{errors}] "
        f"worst_failed_s={totals.worst_failed_s:.1f} "
        f"acquire_ms={three(totals.waits)} release_ms={three(totals.releases)} "
        f"overlaps={overlaps} kills={kills} killed_holding={totals.killed_holding} "
        f"slow_calls={totals.slow} worst_call_s={totals.worst_call_s:.1f} "
        f"stuck={len(stuck)} crashed={crashed} stop_s={stop_s:.1f}"
    )
    by_name: dict[str, list[str]] = {}
    for key, count in sorted(totals.calls.items()):
        name, outcome = key.split(" ")
        by_name.setdefault(name, []).append(f"{outcome}={count}")
    print("  calls: " + "; ".join(f"{name} {' '.join(parts)}" for name, parts in by_name.items()))
    for kind, text in totals.first_error.items():
        print(f"  first {kind}: {text}")

    for leftover in (lock_name, f".{lock_name}.locktmp"):
        with contextlib.suppress(OSError):
            shutil.rmtree(Path(args.dirs[0]) / leftover)
    shutil.rmtree(local, ignore_errors=True)
    return 1 if overlaps or crashed else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--workload", choices=sorted(WORKLOADS), required=True)
    parser.add_argument("--src", help="directory that holds the xflock package to measure")
    parser.add_argument("--label", default="head")
    parser.add_argument("--seconds", type=float, default=40.0)
    parser.add_argument("--worker", nargs=6, help=argparse.SUPPRESS)
    parser.add_argument("dirs", nargs="*")
    args = parser.parse_args()
    if args.worker:
        worker(args)
        return 0
    return measure(args)


if __name__ == "__main__":
    sys.exit(main())
