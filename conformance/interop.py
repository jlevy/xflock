"""
Zero-dependency Tier 2 live cross-language interoperability harness for `xflock`.

Accepts 1 or more explicit conformance drivers (`--driver <name>=<cmd>`, `--build-python-wheel`,
or `XFLOCK_DRIVER_PYTHON` / `XFLOCK_DRIVER_RUST` / `XFLOCK_DRIVER_TS`, with zero `PATH`
fallback). With 1 driver, exercises `(A, A)`; with 2+ drivers, exercises every ordered
`(holder, contender)` cross-language pair across:

1. Live contention + clean handoff
2. `SIGKILL` crash + dead-owner reclaim
3. Cross-language operator release by token
4. ABA late-releaser refusal (evicted holder must not disturb successor)
5. Mixed-case volume aliasing (when running on a case-insensitive filesystem)

Plus a simultaneous multi-worker `CLOCK_MONOTONIC` overlap oracle (`overlaps == 0`), which
also counts how often each language found the lock held by the other and fails if that
hardly happened, and a mandatory `--self-test-broken-lock` negative probe proving that
`broken-hold`, with the same timing, produces `overlaps > 0` and nonzero oracle exit status.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

CONFORMANCE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CONFORMANCE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from conformance import parity_classes  # noqa: E402
from conformance.run_conformance import (  # noqa: E402
    DriverSpec,
    _readline_with_timeout,  # pyright: ignore[reportPrivateUsage]
    _scrubbed_env,  # pyright: ignore[reportPrivateUsage]
    _terminate_proc,  # pyright: ignore[reportPrivateUsage]
    build_packaged_python_driver,
    build_packaged_rust_driver,
    build_packaged_ts_driver,
    leftovers,
    resolve_drivers,
    run_driver_json,
)

# No overlap means little for two languages that never competed. So each oracle worker goes on
# until every pair with its language has contended this often, and the oracle fails if that
# takes more than this many times the requested holds.
MIN_CONTENDED_PER_PAIR = 3
MAX_HOLDS_FACTOR = 10


class HoldTimeoutError(RuntimeError):
    """`hold` timed out; `holder_token` is the token of the holder it saw, if any."""

    def __init__(self, message: str, holder_token: str | None) -> None:
        super().__init__(message)
        self.holder_token: str | None = holder_token


@dataclass(frozen=True)
class InteropOverlapResult:
    drivers: list[str]
    workers: int
    holds_per_worker: int
    expected_holds: int
    completed_holds: int
    overlaps: int
    contended: dict[str, int]
    broken_lock: bool
    exit_code: int
    error: str | None = None


def count_overlaps(per_worker: list[list[tuple[float, float]]]) -> int:
    """Count overlapping `(enter, leave)` intervals belonging to distinct workers."""
    intervals = sorted(
        (enter, leave, wid) for wid, held in enumerate(per_worker) for enter, leave in held
    )
    overlaps = 0
    latest_leave = float("-inf")
    latest_worker = -1
    for enter, leave, wid in intervals:
        if enter < latest_leave and wid != latest_worker:
            overlaps += 1
        if leave > latest_leave:
            latest_leave = leave
            latest_worker = wid
    return overlaps


def driver_pairs(drivers: list[DriverSpec]) -> list[tuple[DriverSpec, DriverSpec]]:
    """Every ordered `(holder, contender)` cross-language pair, or `(A, A)` for one driver."""
    if len(drivers) == 1:
        return [(drivers[0], drivers[0])]
    return [(a, b) for a in drivers for b in drivers if a.name != b.name]


def count_contended(
    drivers: list[DriverSpec], holders: dict[str, str], refusals: list[tuple[str, str]]
) -> dict[tuple[str, str], int]:
    """
    Count per `(holder, contender)` pair how often the contender found the lock held.
    `holders` maps each token to its driver; `refusals` lists `(holder_token, contender)`.
    """
    counts = {(holder.name, contender.name): 0 for holder, contender in driver_pairs(drivers)}
    for token, contender in refusals:
        pair = (holders.get(token, ""), contender)
        if pair in counts:
            counts[pair] += 1
    return counts


def _start_hold(
    driver: DriverSpec,
    lock_path: Path,
    *,
    timeout: float = 10.0,
    poll_interval: float = 0.01,
    fsync: bool = False,
    broken: bool = False,
) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    subcmd = "broken-hold" if broken else "hold"
    cmd = [
        *driver.argv,
        subcmd,
        "--lock",
        str(lock_path),
        "--timeout",
        str(timeout),
        "--poll-interval",
        str(poll_interval),
        "--fsync",
        "true" if fsync else "false",
    ]
    proc = subprocess.Popen(
        cmd,
        env=_scrubbed_env(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=(os.name == "posix"),
    )
    assert proc.stdout is not None
    line = _readline_with_timeout(proc, timeout=max(30.0, timeout + 10.0))
    if not line:
        stderr = proc.stderr.read() if proc.stderr else ""
        _terminate_proc(proc)
        raise RuntimeError(
            f"driver {driver.name!r} {subcmd} exited before acquiring "
            f"(rc={proc.returncode}, stderr={stderr!r})"
        )
    ev = json.loads(line)
    if ev.get("event") != "acquired":
        _terminate_proc(proc)
        _close_proc_pipes(proc)
        message = f"driver {driver.name!r} {subcmd} failed to acquire: {ev!r}"
        if ev.get("error_kind") == "timeout":
            raise HoldTimeoutError(message, ev.get("holder_token"))
        raise RuntimeError(message)
    return proc, ev


def _release_hold(proc: subprocess.Popen[str]) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    try:
        proc.stdin.write("release\n")
        proc.stdin.flush()
        line = _readline_with_timeout(proc, timeout=30.0)
        proc.wait(timeout=15.0)
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"hold process exited without release event (stderr={stderr!r})")
        return dict(json.loads(line))
    finally:
        _close_proc_pipes(proc)


def _kill_hold(proc: subprocess.Popen[str], holder_pid: int | None = None) -> None:
    if os.name == "posix":
        if holder_pid is not None and holder_pid != proc.pid:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(holder_pid, signal.SIGKILL)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            with contextlib.suppress(ProcessLookupError):
                os.kill(proc.pid, signal.SIGKILL)
    else:
        proc.kill()
    proc.wait(timeout=15.0)
    if os.name == "posix" and holder_pid is not None and holder_pid != proc.pid:
        wait_until = time.monotonic() + 2.0
        while time.monotonic() < wait_until:
            try:
                os.kill(holder_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.005)


def _close_proc_pipes(proc: subprocess.Popen[str]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


def _is_case_insensitive_dir(path: Path) -> bool:
    probe = path / "xflock_case_probe_lo"
    probe.write_text("x", encoding="utf-8")
    try:
        return (path / "XFLOCK_CASE_PROBE_LO").exists()
    finally:
        probe.unlink(missing_ok=True)


def state_of_live_holder(holder: DriverSpec, contender: DriverSpec) -> str:
    """
    The state that `contender` reports for a live `holder`: `running` needs a start time that the
    holder recorded and the contender can read.
    """
    both = all(parity_classes.reads_process_times(driver.name) for driver in (holder, contender))
    return "running" if both else "unknown"


def expect_dead_holder(label: str, contender: DriverSpec, lock: Path, token: str) -> None:
    """
    Expect that `contender` reports the dead holder of `lock` and reclaims it on request, or, if
    it cannot judge holders, that it never takes the lock before an operator releases it.
    """
    judges = parity_classes.reads_process_times(contender.name)
    acquire = ["acquire", "--lock", str(lock), "--reclaim-dead"]
    rc, res = run_driver_json(contender, [*acquire, "false", "--timeout", "0"])
    if (
        rc == 0
        or res.get("error_kind") != "timeout"
        or res.get("holder_state") != ("dead" if judges else "unknown")
        or res.get("holder_token") != token
    ):
        raise AssertionError(f"[{label}] dead holder with reclaim_dead=false mismatch: {res}")

    reclaim = [*acquire, "true", "--release-after", "true", "--timeout"]
    if not judges:
        rc, res = run_driver_json(contender, [*reclaim, "0.5"])
        if rc == 0 or res.get("holder_state") != "unknown" or res.get("holder_token") != token:
            raise AssertionError(f"[{label}] a holder of unknown state was reclaimed: {res}")
        rc, res = run_driver_json(contender, ["release", "--lock", str(lock), "--token", token])
        if rc != 0 or res.get("released") is not True:
            raise AssertionError(f"[{label}] operator release of a dead holder failed: {res}")
    rc, res = run_driver_json(contender, [*reclaim, "2.0"])
    if rc != 0 or not res.get("ok") or res.get("released") is not True:
        raise AssertionError(f"[{label}] acquire after a dead holder failed: {res}")


def run_pair_matrix(
    holder: DriverSpec,
    contender: DriverSpec,
) -> dict[str, Any]:
    """Run all 5 interop checks for one ordered `(holder, contender)` pair."""
    label = f"{holder.name}->{contender.name}"
    live_state = state_of_live_holder(holder, contender)
    results: dict[str, Any] = {}

    # 1. Contention + clean handoff
    with tempfile.TemporaryDirectory(prefix="xflock-interop-handoff-") as tmp:
        root = Path(tmp)
        lock = root / "handoff.lock"
        proc, ev = _start_hold(holder, lock)
        try:
            tok = str(ev["token"])
            rc, res = run_driver_json(contender, ["acquire", "--lock", str(lock), "--timeout", "0"])
            if (
                rc == 0
                or res.get("error_kind") != "timeout"
                or res.get("holder_state") != live_state
                or res.get("holder_token") != tok
            ):
                raise AssertionError(f"[{label}] handoff contention mismatch: rc={rc} res={res}")
            rel = _release_hold(proc)
            if rel.get("released") is not True:
                raise AssertionError(f"[{label}] holder release failed: {rel}")
        finally:
            if proc.poll() is None:
                _kill_hold(proc)
            _close_proc_pipes(proc)

        rc2, res2 = run_driver_json(
            contender,
            [
                "acquire",
                "--lock",
                str(lock),
                "--timeout",
                "1.0",
                "--release-after",
                "true",
            ],
        )
        if rc2 != 0 or not res2.get("ok") or res2.get("released") is not True:
            raise AssertionError(f"[{label}] contender handoff acquire failed: {res2}")
        if left := leftovers(root):
            raise AssertionError(f"[{label}] handoff left clutter: {left}")
        results["contention_and_handoff"] = "pass"

    # 2. SIGKILL crash + dead-owner reclaim
    with tempfile.TemporaryDirectory(prefix="xflock-interop-sigkill-") as tmp:
        root = Path(tmp)
        lock = root / "crash.lock"
        proc, ev = _start_hold(holder, lock)
        try:
            tok = str(ev["token"])
            _kill_hold(proc, int(ev["pid"]))
        finally:
            _close_proc_pipes(proc)

        expect_dead_holder(label, contender, lock, tok)
        if left := leftovers(root):
            raise AssertionError(f"[{label}] crash reclaim left clutter: {left}")
        results["sigkill_crash_and_reclaim"] = "pass"

    # 3. Operator release by token
    with tempfile.TemporaryDirectory(prefix="xflock-interop-oprel-") as tmp:
        root = Path(tmp)
        lock = root / "operator.lock"
        proc, ev = _start_hold(holder, lock)
        try:
            tok = str(ev["token"])
            rc_op, res_op = run_driver_json(
                contender, ["release", "--lock", str(lock), "--token", tok]
            )
            if rc_op != 0 or res_op.get("released") is not True:
                raise AssertionError(f"[{label}] operator release failed: {res_op}")
            rc_acq, res_acq = run_driver_json(
                contender,
                ["acquire", "--lock", str(lock), "--timeout", "0", "--release-after", "true"],
            )
            if rc_acq != 0 or res_acq.get("released") is not True:
                raise AssertionError(f"[{label}] post-operator acquire failed: {res_acq}")
            late = _release_hold(proc)
            if late.get("released") is not False:
                raise AssertionError(f"[{label}] evicted holder should return False: {late}")
        finally:
            if proc.poll() is None:
                _kill_hold(proc)
            _close_proc_pipes(proc)
        if left := leftovers(root):
            raise AssertionError(f"[{label}] operator release left clutter: {left}")
        results["operator_release_by_token"] = "pass"

    # 4. ABA late-releaser refusal
    with tempfile.TemporaryDirectory(prefix="xflock-interop-aba-") as tmp:
        root = Path(tmp)
        lock = root / "aba.lock"
        p1, ev1 = _start_hold(holder, lock)
        p2: subprocess.Popen[str] | None = None
        try:
            tok1 = str(ev1["token"])
            rc_evict, res_evict = run_driver_json(
                contender, ["release", "--lock", str(lock), "--token", tok1]
            )
            if rc_evict != 0 or res_evict.get("released") is not True:
                raise AssertionError(f"[{label}] ABA eviction failed: {res_evict}")
            p2, ev2 = _start_hold(contender, lock)
            tok2 = str(ev2["token"])
            late1 = _release_hold(p1)
            if late1.get("released") is not False:
                raise AssertionError(f"[{label}] ABA late releaser returned True: {late1}")
            rc_chk, res_chk = run_driver_json(
                holder, ["acquire", "--lock", str(lock), "--timeout", "0"]
            )
            if (
                rc_chk == 0
                or res_chk.get("holder_state") != live_state
                or res_chk.get("holder_token") != tok2
            ):
                raise AssertionError(f"[{label}] ABA successor corrupted: {res_chk}")
            rel2 = _release_hold(p2)
            if rel2.get("released") is not True:
                raise AssertionError(f"[{label}] ABA successor release failed: {rel2}")
        finally:
            for p in (p1, p2):
                if p is not None:
                    if p.poll() is None:
                        _kill_hold(p)
                    _close_proc_pipes(p)
        if left := leftovers(root):
            raise AssertionError(f"[{label}] ABA left clutter: {left}")
        results["aba_late_releaser_refusal"] = "pass"

    # 5. Mixed-case aliasing (when filesystem is case-insensitive)
    with tempfile.TemporaryDirectory(prefix="xflock-interop-case-") as tmp:
        root = Path(tmp)
        if not _is_case_insensitive_dir(root):
            results["mixed_case_aliasing"] = "skipped_case_sensitive"
        else:
            lower = root / "mixedcase.lock"
            mixed = root / "MixedCase.lock"
            upper = root / "MIXEDCASE.LOCK"
            proc, ev = _start_hold(holder, mixed)
            try:
                tok = str(ev["token"])
                rc_c, res_c = run_driver_json(
                    contender, ["acquire", "--lock", str(lower), "--timeout", "0"]
                )
                if (
                    rc_c == 0
                    or res_c.get("holder_state") != live_state
                    or res_c.get("holder_token") != tok
                ):
                    raise AssertionError(f"[{label}] mixed-case contention mismatch: {res_c}")
                _kill_hold(proc, int(ev["pid"]))
            finally:
                _close_proc_pipes(proc)
            expect_dead_holder(label, contender, upper, tok)
            if left := leftovers(root):
                raise AssertionError(f"[{label}] mixed-case left clutter: {left}")
            results["mixed_case_aliasing"] = "pass"

    # 6. Dotfile lock self-contained f02 container interop (no sibling .locktmp directory)
    with tempfile.TemporaryDirectory(prefix="xflock-interop-dotfile-") as tmp:
        root = Path(tmp)
        lock = root / ".app.lock"
        proc, ev = _start_hold(holder, lock)
        try:
            tok = str(ev["token"])
            if not (lock / ".xflock-f02").is_file():
                raise AssertionError(f"[{label}] missing f02 marker .app.lock/.xflock-f02")
            if (root / ".app.lock.locktmp").exists() or (root / "..app.lock.locktmp").exists():
                raise AssertionError(f"[{label}] unexpected legacy sibling .locktmp directory")
            rc_insp, res_insp = run_driver_json(contender, ["inspect", "--lock", str(lock)])
            if (
                rc_insp != 0
                or res_insp.get("status") != "locked"
                or res_insp.get("token") != tok
                or res_insp.get("holder_state") != live_state
            ):
                raise AssertionError(f"[{label}] dotfile inspect mismatch: {res_insp}")
            rc_c, res_c = run_driver_json(
                contender, ["acquire", "--lock", str(lock), "--timeout", "0"]
            )
            if (
                rc_c == 0
                or res_c.get("error_kind") != "timeout"
                or res_c.get("holder_state") != live_state
                or res_c.get("holder_token") != tok
            ):
                raise AssertionError(f"[{label}] dotfile contention mismatch: {res_c}")
            rel = _release_hold(proc)
            if rel.get("released") is not True:
                raise AssertionError(f"[{label}] dotfile holder release failed: {rel}")
        finally:
            if proc.poll() is None:
                _kill_hold(proc)
            _close_proc_pipes(proc)
        rc_ac, res_ac = run_driver_json(
            contender,
            ["acquire", "--lock", str(lock), "--timeout", "1.0", "--release-after", "true"],
        )
        if rc_ac != 0 or res_ac.get("released") is not True:
            raise AssertionError(f"[{label}] dotfile contender handoff failed: {res_ac}")
        if sorted(os.listdir(root)) != [".app.lock"] or sorted(os.listdir(lock)) != [".xflock-f02"]:
            raise AssertionError(
                f"[{label}] dotfile handoff expected idle .app.lock/.xflock-f02, got "
                f"root={os.listdir(root)} lock={os.listdir(lock)}"
            )
        results["dotfile_self_contained_container"] = "pass"

    return results


def run_overlap_oracle(
    drivers: list[DriverSpec],
    *,
    workers_per_driver: int = 2,
    holds_per_worker: int = 10,
    hold_seconds: float = 0.015,
    acquire_timeout: float = 30.0,
    broken_lock: bool = False,
) -> InteropOverlapResult:
    """Run simultaneous cross-language CLOCK_MONOTONIC overlap oracle across all drivers."""
    total_workers = max(4, len(drivers) * workers_per_driver)
    holders: dict[str, str] = {}
    refusals: list[tuple[str, str]] = []

    def contended_enough(driver: DriverSpec) -> bool:
        counts = count_contended(drivers, holders, list(refusals))
        return broken_lock or all(
            count >= MIN_CONTENDED_PER_PAIR for pair, count in counts.items() if driver.name in pair
        )

    def start_hold(driver: DriverSpec) -> tuple[subprocess.Popen[str], dict[str, Any]]:
        try:
            # Try once without waiting: a refusal names the holder, which proves contention.
            return _start_hold(driver, lock_path, timeout=0.0, broken=broken_lock)
        except HoldTimeoutError as exc:
            if exc.holder_token is not None:
                refusals.append((exc.holder_token, driver.name))
        return _start_hold(driver, lock_path, timeout=acquire_timeout)

    def work(worker_id: int) -> tuple[list[tuple[float, float]], str | None]:
        driver = drivers[worker_id % len(drivers)]
        intervals: list[tuple[float, float]] = []
        while len(intervals) < holds_per_worker or (
            len(intervals) < holds_per_worker * MAX_HOLDS_FACTOR and not contended_enough(driver)
        ):
            proc: subprocess.Popen[str] | None = None
            try:
                proc, ev = start_hold(driver)
                enter = time.monotonic()
                holders[str(ev["token"])] = driver.name
                time.sleep(hold_seconds)
                leave = time.monotonic()
                rel = _release_hold(proc)
                if rel.get("released") is not True:
                    return intervals, f"worker={worker_id}({driver.name}) release returned {rel}"
                intervals.append((enter, leave))
            except Exception as exc:  # noqa: BLE001
                return intervals, f"worker={worker_id}({driver.name}) {type(exc).__name__}: {exc}"
            finally:
                if proc is not None:
                    if proc.poll() is None:
                        _kill_hold(proc)
                    _close_proc_pipes(proc)
        return intervals, None

    with tempfile.TemporaryDirectory(prefix="xflock-interop-oracle-") as tmp:
        lock_path = Path(tmp) / "shared.lock"
        with concurrent.futures.ThreadPoolExecutor(max_workers=total_workers) as pool:
            futs = [pool.submit(work, worker_id) for worker_id in range(total_workers)]
            outcomes = [f.result(timeout=180.0) for f in futs]

    per_worker = [ivs for ivs, _ in outcomes]
    errors = [err for _, err in outcomes if err is not None]
    if not all(map(contended_enough, drivers)):
        errors.append(f"a pair contended fewer than {MIN_CONTENDED_PER_PAIR} times")
    completed = sum(len(ivs) for ivs in per_worker)
    expected = total_workers * holds_per_worker
    overlaps = count_overlaps(per_worker)
    contended = count_contended(drivers, holders, refusals)
    first_error = " || ".join(errors) if errors else None
    passed = overlaps == 0 and completed >= expected and first_error is None
    return InteropOverlapResult(
        drivers=[d.name for d in drivers],
        workers=total_workers,
        holds_per_worker=holds_per_worker,
        expected_holds=expected,
        completed_holds=completed,
        overlaps=overlaps,
        contended={f"{a}->{b}": count for (a, b), count in contended.items()},
        broken_lock=broken_lock,
        exit_code=0 if passed else 1,
        error=first_error,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run live cross-language xflock interoperability tests and overlap oracle."
    )
    parser.add_argument(
        "--driver",
        action="append",
        default=None,
        help="Explicit driver specification `<name>=<cmd>` (repeatable; no PATH fallback).",
    )
    parser.add_argument(
        "--build-python-wheel",
        action="store_true",
        help="Build Python wheel offline into an isolated venv and add it as the `python` driver.",
    )
    parser.add_argument(
        "--build-rust-crate",
        action="store_true",
        help="Package Rust .crate, unpack outside checkout, build example driver, and add `rust`.",
    )
    parser.add_argument(
        "--build-ts-package",
        action="store_true",
        help="Pack TypeScript npm tarball offline into an isolated dir and add it as the `typescript` driver.",
    )
    parser.add_argument("--workers-per-driver", type=int, default=2)
    parser.add_argument("--holds-per-worker", type=int, default=10)
    parser.add_argument("--hold-seconds", type=float, default=0.015)
    parser.add_argument(
        "--broken-lock",
        action="store_true",
        help="Run the overlap oracle using `broken-hold` (exits nonzero on overlap).",
    )
    parser.add_argument(
        "--self-test-broken-lock",
        action="store_true",
        help="Mandatory negative probe: verify `broken-hold` produces overlaps > 0 and nonzero oracle exit.",
    )
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    with contextlib.ExitStack() as stack:
        extra: list[DriverSpec] = []
        if args.build_python_wheel:
            extra.append(stack.enter_context(build_packaged_python_driver()))
        if args.build_rust_crate:
            extra.append(stack.enter_context(build_packaged_rust_driver()))
        if args.build_ts_package:
            extra.append(stack.enter_context(build_packaged_ts_driver()))
        drivers = resolve_drivers(args.driver, extra_drivers=extra)

        if args.broken_lock:
            res = run_overlap_oracle(
                drivers,
                workers_per_driver=args.workers_per_driver,
                holds_per_worker=args.holds_per_worker,
                hold_seconds=args.hold_seconds,
                broken_lock=True,
            )
            print(
                f"overlap-oracle (broken-lock): exit={res.exit_code} "
                f"holds={res.completed_holds}/{res.expected_holds} overlaps={res.overlaps}"
            )
            return res.exit_code

        if args.self_test_broken_lock:
            # Probe every driver individually so a working broken-lock on driver A can
            # never mask a non-broken implementation on driver B.
            all_ok = True
            for drv in drivers:
                probe = run_overlap_oracle(
                    [drv],
                    workers_per_driver=args.workers_per_driver,
                    holds_per_worker=args.holds_per_worker,
                    hold_seconds=args.hold_seconds,
                    broken_lock=True,
                )
                ok = (
                    probe.overlaps > 0
                    and probe.exit_code != 0
                    and probe.completed_holds == probe.expected_holds
                    and probe.error is None
                )
                all_ok = all_ok and ok
                print(
                    f"negative-probe[{drv.name}] (broken-lock): {'PASS' if ok else 'FAIL'} "
                    f"overlaps={probe.overlaps} oracle_exit={probe.exit_code} "
                    f"holds={probe.completed_holds}/{probe.expected_holds}",
                    file=sys.stdout if ok else sys.stderr,
                )
            return 0 if all_ok else 1

        pair_results: dict[str, Any] = {}
        for holder, contender in driver_pairs(drivers):
            key = f"{holder.name}->{contender.name}"
            pair_results[key] = run_pair_matrix(holder, contender)
            print(f"interop[{key}]: PASS {pair_results[key]}", flush=True)

        oracle = run_overlap_oracle(
            drivers,
            workers_per_driver=args.workers_per_driver,
            holds_per_worker=args.holds_per_worker,
            hold_seconds=args.hold_seconds,
            broken_lock=False,
        )
        print(
            f"overlap-oracle[{','.join(oracle.drivers)}]: "
            f"{'PASS' if oracle.exit_code == 0 else 'FAIL'} "
            f"holds={oracle.completed_holds}/{oracle.expected_holds} overlaps={oracle.overlaps} "
            f"contended={oracle.contended}" + (f" error={oracle.error}" if oracle.error else ""),
            flush=True,
        )

        summary = {
            "drivers": [d.name for d in drivers],
            "pairs": pair_results,
            "overlap_oracle": asdict(oracle),
            "passed": oracle.exit_code == 0,
        }
        if args.json_out is not None:
            args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        return oracle.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
