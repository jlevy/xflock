"""
Compare builds of the Python port that differ in their on-disk layout.

    uv run --project python --locked python devtools/layout_probe/bench.py \\
        --tree v0.2.0=/trees/v0.2.0 --tree container=. \\
        --mount /mnt/a [--mount /mnt/b] [--label nfs4.2] --json-out b.json --md-out b.md

The first `--tree` is the baseline that the others are compared with; `--pair A:B` adds a
comparison of B with A. Standard library only; every worker is its own interpreter.

Cases, each measured for every tree in every round:

- `uncontended`, `uncontended-fsync`: one process acquires and releases in a loop (fsync off,
  then on). Latency p50/p95/p99 of a cycle, cycles per second, client requests per cycle.
- `contended`: several processes, spread over the mounts, cycle one lock. Holds per second,
  and the time an acquire takes (the wait), p50/p95.
- `parent`: the lock's parent holds `--parent-files` other files. Uncontended cycles alone;
  then the same cycles while another process (on the second mount if given) lists the parent
  and `lstat`s every entry in a loop. Reported: the cost of such a scan with no lock activity
  ("idle", tree-independent) and while the tree's lock cycles ("busy"), and the client requests
  of the scanning mount per scan.

Fairness: trees run one after another within a round, in alternating order (forward, then
reverse), so steady drift of the runner does not favour one. Each round yields one value per
metric and tree; tables show the median over rounds with the range (min–max) in brackets. A
comparison names a winner only when the two ranges do not overlap, and says "within spread"
otherwise. The per-round ratio and the number of rounds in which a tree was better are shown
too, but do not decide. Client request counts come from /proc/self/mountstats (NFS) and
/proc/fs/cifs/Stats (SMB); they count every process on that mount.
"""

from __future__ import annotations

import argparse
import math
import os
import shutil
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, final

if TYPE_CHECKING:
    from devtools.layout_probe import _common as common
else:  # Run as a script, with this directory first on sys.path.
    import _common as common

WORKER = common.HERE / "_worker.py"
CASES = ("uncontended", "uncontended-fsync", "contended", "parent")
NS_PER_MS = 1e6


@dataclass
class TreeRun:
    tree: common.Tree
    contenders: list[common.Worker]
    contender_dirs: list[Path]
    info: dict[str, Any] = field(default_factory=dict)

    @property
    def solo(self) -> common.Worker:
        return self.contenders[0]


# per_round[case][tree][metric] -> one value per round; samples[case][tree] -> count per round
Rounds = dict[str, dict[str, dict[str, list[float]]]]


@final
class Bench:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.trees: list[common.Tree] = args.tree
        self.mounts: list[Path] = [Path(m).resolve() for m in args.mount]
        self.cases: list[str] = args.cases
        self.per_round: Rounds = {}
        self.samples: dict[str, dict[str, list[int]]] = {}
        self.pooled: dict[str, dict[str, dict[str, list[float]]]] = {}
        self.ops_detail: dict[str, dict[str, str]] = {}
        self.runs: list[TreeRun] = []
        self.observer: common.Worker | None = None
        self.dirs: list[Path] = []
        self.counter: common.OpCounter | None = None

    # ---- bookkeeping ----

    def record(self, case: str, tree: str, metric: str, value: float) -> None:
        self.per_round.setdefault(case, {}).setdefault(tree, {}).setdefault(metric, []).append(
            value
        )

    def record_samples(self, case: str, tree: str, n: int) -> None:
        self.samples.setdefault(case, {}).setdefault(tree, []).append(n)

    def pool(self, case: str, tree: str, series: str, values: list[float]) -> None:
        self.pooled.setdefault(case, {}).setdefault(tree, {}).setdefault(series, []).extend(values)

    def snap(self) -> Any:
        return self.counter.snapshot() if self.counter is not None else None

    def delta(self, before: Any) -> Any:
        if self.counter is None or before is None:
            return {"nfs": {}, "smb": {}}
        return self.counter.delta(before, self.counter.snapshot())

    # ---- setup ----

    def start(self) -> None:
        self.dirs = common.make_run_dir(self.mounts, "layout-bench")
        counter = common.OpCounter(self.dirs)
        self.counter = counter if counter.available else None
        k = self.args.contenders
        for tree in self.trees:
            workers: list[common.Worker] = []
            dirs: list[Path] = []
            for i in range(k):
                d = self.dirs[i % len(self.dirs)]
                workers.append(common.Worker(WORKER, [str(tree.src)], f"{tree.name}#{i}@{d}"))
                dirs.append(d)
            self.runs.append(TreeRun(tree, workers, dirs))
        observer_dir = self.dirs[-1]
        observer = common.Worker(WORKER, [str(self.trees[0].src)], f"observer@{observer_dir}")
        self.observer = observer
        seen: dict[str, str] = {}
        for run in self.runs:
            hellos = [w.call({"op": "hello"}, 60) for w in run.contenders]
            files = {h["xflock_file"] for h in hellos}
            expected = str(run.tree.src.resolve())
            if len(files) != 1 or not next(iter(files)).startswith(expected + os.sep):
                raise SystemExit(f"error: {run.tree.name} imported {files}, not from {expected}")
            xf = next(iter(files))
            if xf in seen:
                raise SystemExit(f"error: {run.tree.name} and {seen[xf]} import the same {xf}")
            seen[xf] = run.tree.name
            fp = run.solo.call({"op": "fingerprint", "lock": str(self.lock(run, "fp"))}, 120)
            run.info = {**common.describe_tree(run.tree), **hellos[0], **fp}
            print(f"tree {run.tree.name}: layout={fp['layout']} xflock={xf}", flush=True)
        observer.call({"op": "hello"}, 60)
        if "parent" in self.cases:
            big = self.dirs[0] / "big"
            big.mkdir()
            t0 = time.monotonic()
            for i in range(self.args.parent_files):
                fd = os.open(big / f"file-{i:05d}", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
                os.close(fd)
            print(
                f"created {self.args.parent_files} files in {time.monotonic() - t0:.1f} s",
                flush=True,
            )

    def lock(self, run: TreeRun, case: str, index: int = 0) -> Path:
        base = run.contender_dirs[index]
        if case == "parent":
            return base / "big" / f"job-{run.tree.name}.lock"
        lock = base / f"{case}-{run.tree.name}" / "job.lock"
        lock.parent.mkdir(exist_ok=True)
        return lock

    def stop(self) -> None:
        for run in self.runs:
            for w in run.contenders:
                w.close()
        if self.observer is not None:
            self.observer.close()
        if self.dirs and not self.args.keep:
            shutil.rmtree(self.dirs[0], ignore_errors=True)

    # ---- cases ----

    def cycles(self, run: TreeRun, lock: Path, fsync: bool, **extra: Any) -> dict[str, Any]:
        msg: dict[str, Any] = {
            "op": "cycles",
            "lock": str(lock),
            "fsync": fsync,
            "n": self.args.max_cycles,
            "seconds": self.args.batch_seconds,
        }
        msg.update(extra)
        answer = run.solo.call(msg, 120 + float(msg["seconds"]) * 4)
        if answer["lost"]:
            raise common.WorkerError(
                f"{run.tree.name}: release() returned False {answer['lost']} times"
            )
        return answer

    def warm(self, run: TreeRun, lock: Path, fsync: bool) -> None:
        run.solo.call(
            {
                "op": "cycles",
                "lock": str(lock),
                "fsync": fsync,
                "n": self.args.warmup,
                "seconds": 30,
            },
            120,
        )

    def uncontended(self, run: TreeRun, case: str) -> None:
        name = run.tree.name
        fsync = case == "uncontended-fsync"
        lock = self.lock(run, "uncontended")
        self.warm(run, lock, fsync)
        before = self.snap()
        answer = self.cycles(run, lock, fsync)
        delta = self.delta(before)
        ms = [d / NS_PER_MS for d in answer["durations_ns"]]
        n = len(ms)
        self.record_samples(case, name, n)
        self.pool(case, name, "cycle_ms", ms)
        self.record(case, name, "p50_ms", common.percentile(ms, 50))
        self.record(case, name, "p95_ms", common.percentile(ms, 95))
        self.record(case, name, "p99_ms", common.percentile(ms, 99))
        self.record(case, name, "cycles_per_s", n / (sum(ms) / 1000.0) if n else math.nan)
        self.record(case, name, "ops_per_cycle", common.ops_total(delta, self.dirs[0]) / max(n, 1))
        self.ops_detail.setdefault(case, {})[name] = common.ops_breakdown(delta, n, self.dirs[0])

    def contended(self, run: TreeRun) -> None:
        case, name = "contended", run.tree.name
        start_at = time.time() + 0.5
        before = self.snap()
        for i, w in enumerate(run.contenders):
            w.send(
                {
                    "op": "contend",
                    "lock": str(self.lock(run, case, i)),
                    "fsync": False,
                    "seconds": self.args.contend_seconds,
                    "hold_s": self.args.hold_ms / 1000.0,
                    "poll": self.args.poll_interval,
                    "timeout": 60,
                    "start_at": start_at,
                }
            )
        answers = [w.read(180 + self.args.contend_seconds * 4) for w in run.contenders]
        delta = self.delta(before)
        lost = sum(a["lost"] for a in answers)
        if lost:
            raise common.WorkerError(
                f"{name}: release() returned False {lost} times under contention"
            )
        waits = [d / NS_PER_MS for a in answers for d in a["waits_ns"]]
        holds = len(waits)
        elapsed = max(a["elapsed_s"] for a in answers)
        per_worker = [len(a["waits_ns"]) for a in answers]
        self.record_samples(case, name, holds)
        self.pool(case, name, "wait_ms", waits)
        self.record(case, name, "holds_per_s", holds / elapsed if elapsed > 0 else math.nan)
        self.record(case, name, "wait_p50_ms", common.percentile(waits, 50))
        self.record(case, name, "wait_p95_ms", common.percentile(waits, 95))
        self.record(case, name, "min_worker_share", min(per_worker) / max(holds, 1))
        self.record(case, name, "timeouts", float(sum(a["timeouts"] for a in answers)))
        self.record(case, name, "ops_per_hold", common.ops_total(delta) / max(holds, 1))
        self.ops_detail.setdefault(case, {})[name] = common.ops_breakdown(delta, holds)

    def parent_idle(self) -> None:
        assert self.observer is not None
        before = self.snap()
        answer = self.observer.call(self.scan_msg(time.time() + 0.1), 120 + self.args.scan_seconds)
        delta = self.delta(before)
        ms = [d / NS_PER_MS for d in answer["durations_ns"]]
        self.record("parent", "(idle)", "scan_p50_ms", common.percentile(ms, 50))
        self.record("parent", "(idle)", "scan_p95_ms", common.percentile(ms, 95))
        self.record("parent", "(idle)", "entries", float(answer["entries"]))
        self.record(
            "parent",
            "(idle)",
            "observer_ops_per_scan",
            common.ops_total(delta, self.dirs[-1]) / len(ms),
        )
        self.record_samples("parent", "(idle)", len(ms))
        self.pool("parent", "(idle)", "scan_ms", ms)

    def scan_msg(self, start_at: float) -> dict[str, Any]:
        return {
            "op": "scan",
            "dir": str(self.dirs[-1] / "big"),
            "seconds": self.args.scan_seconds,
            "start_at": start_at,
        }

    def parent(self, run: TreeRun) -> None:
        assert self.observer is not None
        case, name = "parent", run.tree.name
        lock = self.lock(run, case)
        self.warm(run, lock, False)
        before = self.snap()
        alone = self.cycles(run, lock, False)
        delta = self.delta(before)
        ms = [d / NS_PER_MS for d in alone["durations_ns"]]
        self.record(case, name, "cycle_p50_ms", common.percentile(ms, 50))
        self.record(case, name, "cycle_p95_ms", common.percentile(ms, 95))
        self.record(
            case, name, "ops_per_cycle", common.ops_total(delta, self.dirs[0]) / max(len(ms), 1)
        )
        self.pool(case, name, "cycle_ms", ms)
        # The same cycles while the observer scans the parent.
        start_at = time.time() + 0.3
        before = self.snap()
        self.observer.send(self.scan_msg(start_at))
        busy = self.cycles(
            run, lock, False, start_at=start_at, seconds=self.args.scan_seconds, n=10**9
        )
        scan = self.observer.read(120 + self.args.scan_seconds * 4)
        delta = self.delta(before)
        scan_ms = [d / NS_PER_MS for d in scan["durations_ns"]]
        busy_ms = [d / NS_PER_MS for d in busy["durations_ns"]]
        idle = self.per_round[case]["(idle)"]["scan_p50_ms"][-1]
        self.record(case, name, "scan_busy_p50_ms", common.percentile(scan_ms, 50))
        self.record(case, name, "scan_busy_p95_ms", common.percentile(scan_ms, 95))
        self.record(case, name, "scan_slowdown", common.percentile(scan_ms, 50) / idle)
        self.record(case, name, "cycle_busy_p50_ms", common.percentile(busy_ms, 50))
        self.record(case, name, "vanished_per_scan", scan["vanished"] / max(len(scan_ms), 1))
        if len(self.dirs) > 1:
            observer_ops = common.ops_total(delta, self.dirs[-1]) / max(len(scan_ms), 1)
        else:
            observer_ops = math.nan  # One mount: the counters cannot tell the two processes apart.
        self.record(case, name, "observer_ops_per_scan", observer_ops)
        self.record_samples(case, name, len(scan_ms))
        self.pool(case, name, "scan_busy_ms", scan_ms)
        self.ops_detail.setdefault("parent-observer", {})[name] = common.ops_breakdown(
            delta, len(scan_ms), self.dirs[-1] if len(self.dirs) > 1 else None
        )

    # ---- main loop ----

    def run(self) -> None:
        t_start = time.monotonic()
        for r in range(self.args.rounds):
            order = self.runs if r % 2 == 0 else list(reversed(self.runs))
            t_round = time.monotonic()
            for case in self.cases:
                if case == "parent":
                    self.parent_idle()
                for run in order:
                    if case.startswith("uncontended"):
                        self.uncontended(run, case)
                    elif case == "contended":
                        self.contended(run)
                    else:
                        self.parent(run)
            print(
                f"round {r + 1}/{self.args.rounds} ({' '.join(x.tree.name for x in order)}) "
                f"took {time.monotonic() - t_round:.1f} s",
                flush=True,
            )
        print(f"all rounds took {time.monotonic() - t_start:.1f} s", flush=True)

    # ---- report ----

    def comparisons(self) -> list[common.Comparison]:
        names = [t.name for t in self.trees]
        pairs = [(names[0], n) for n in names[1:]]
        for spec in self.args.pair:
            a, _, b = spec.partition(":")
            if a not in names or b not in names:
                raise SystemExit(f"error: --pair {spec}: unknown tree")
            if (a, b) not in pairs:
                pairs.append((a, b))
        metrics: list[tuple[str, str, bool, tuple[str, str]]] = [
            ("uncontended", "p50_ms", False, ("faster", "slower")),
            ("uncontended", "p99_ms", False, ("faster", "slower")),
            ("uncontended", "cycles_per_s", True, ("faster", "slower")),
            ("uncontended", "ops_per_cycle", False, ("fewer", "more")),
            ("uncontended-fsync", "p50_ms", False, ("faster", "slower")),
            ("uncontended-fsync", "p99_ms", False, ("faster", "slower")),
            ("uncontended-fsync", "cycles_per_s", True, ("faster", "slower")),
            ("contended", "holds_per_s", True, ("faster", "slower")),
            ("contended", "wait_p50_ms", False, ("faster", "slower")),
            ("contended", "wait_p95_ms", False, ("faster", "slower")),
            ("contended", "ops_per_hold", False, ("fewer", "more")),
            ("parent", "cycle_p50_ms", False, ("faster", "slower")),
            ("parent", "scan_busy_p50_ms", False, ("cheaper", "costlier")),
            ("parent", "scan_slowdown", False, ("cheaper", "costlier")),
            ("parent", "observer_ops_per_scan", False, ("fewer", "more")),
        ]
        out: list[common.Comparison] = []
        for case, metric, higher, words in metrics:
            if case not in self.per_round:
                continue
            for a, b in pairs:
                av = self.per_round[case][a].get(metric, [])
                bv = self.per_round[case][b].get(metric, [])
                if not av or all(math.isnan(v) for v in av + bv):
                    continue
                c = common.compare(
                    f"{case} {metric}", a, av, b, bv, higher_is_better=higher, words=words
                )
                out.append(c)
        return out

    def ops_lines(self, key: str, title: str) -> list[str]:
        detail = {tree: text for tree, text in self.ops_detail.get(key, {}).items() if text}
        if not detail:
            return []
        return [f"{title}:", "", *(f"- {tree}: {text}" for tree, text in detail.items()), ""]

    def markdown(self, comps: list[common.Comparison]) -> str:
        a = self.args
        lines = [f"## Layout benchmark: {a.label or ', '.join(map(str, self.mounts))}", ""]
        for m, d in zip(self.mounts, self.dirs, strict=True):
            mi = common.mount_info(d)
            lines.append(
                f"- Mount `{m}`: {mi.get('fstype', '?')} from `{mi.get('source', '?')}` "
                f"({mi.get('options', '')[:160]})"
            )
        for run in self.runs:
            i = run.info
            commit = f" at {str(i.get('commit', '?'))[:10]}{' (dirty)' if i.get('dirty') else ''}"
            lines.append(
                f"- Tree `{run.tree.name}`{commit}: layout **{i.get('layout')}**; "
                f"lock while held: {i.get('lock_while_held')}"
            )
        counters = self.counter.describe() if self.counter is not None else {}
        lines += [
            f"- Client request counters: {counters or 'none on this file system'}",
            f"- {a.rounds} rounds, trees in alternating order; per round: {a.batch_seconds} s or "
            f"{a.max_cycles} cycles per uncontended batch after {a.warmup} warm-up cycles; "
            f"{a.contenders} contenders for {a.contend_seconds} s (hold {a.hold_ms} ms, poll "
            f"{a.poll_interval} s); {a.parent_files} files in the parent, scans for "
            f"{a.scan_seconds} s.",
            "- Cells: median over rounds [min–max over rounds]. `n`: samples in all rounds "
            "(fewest in one round).",
            "",
        ]
        tables: list[tuple[str, str, list[tuple[str, str]]]] = [
            (
                "uncontended",
                "Uncontended acquire+release, fsync off",
                [
                    ("p50_ms", "p50 ms"),
                    ("p95_ms", "p95 ms"),
                    ("p99_ms", "p99 ms"),
                    ("cycles_per_s", "cycles/s"),
                    ("ops_per_cycle", "requests/cycle"),
                ],
            ),
            (
                "uncontended-fsync",
                "Uncontended acquire+release, fsync on",
                [
                    ("p50_ms", "p50 ms"),
                    ("p95_ms", "p95 ms"),
                    ("p99_ms", "p99 ms"),
                    ("cycles_per_s", "cycles/s"),
                    ("ops_per_cycle", "requests/cycle"),
                ],
            ),
            (
                "contended",
                f"Contended, {a.contenders} processes over {len(self.mounts)} mount(s)",
                [
                    ("holds_per_s", "holds/s"),
                    ("wait_p50_ms", "wait p50 ms"),
                    ("wait_p95_ms", "wait p95 ms"),
                    ("min_worker_share", "smallest share"),
                    ("timeouts", "timeouts"),
                    ("ops_per_hold", "requests/hold"),
                ],
            ),
            (
                "parent",
                f"Parent with {a.parent_files} files; observer on "
                f"{'the other mount' if len(self.mounts) > 1 else 'the same mount'}",
                [
                    ("cycle_p50_ms", "cycle p50 ms"),
                    ("cycle_p95_ms", "cycle p95 ms"),
                    ("ops_per_cycle", "requests/cycle"),
                    ("scan_p50_ms", "idle scan p50 ms"),
                    ("scan_busy_p50_ms", "busy scan p50 ms"),
                    ("scan_busy_p95_ms", "busy scan p95 ms"),
                    ("scan_slowdown", "busy/idle"),
                    ("observer_ops_per_scan", "observer requests/scan"),
                    ("vanished_per_scan", "vanished/scan"),
                ],
            ),
        ]
        for case, title, cols in tables:
            if case not in self.per_round:
                continue
            rows: list[list[str]] = []
            keys = list(self.per_round[case])
            for tree in keys:
                metrics = self.per_round[case][tree]
                counts = self.samples.get(case, {}).get(tree, [])
                n = f"{sum(counts)} ({min(counts)})" if counts else "n/a"
                rows.append([tree, n] + [common.fmt_range(metrics.get(k, [])) for k, _ in cols])
            lines += [
                f"### {title}",
                "",
                common.md_table(["tree", "n"] + [c for _, c in cols], rows),
                "",
            ]
            lines += self.ops_lines(case, "Requests per cycle or hold, last round")
        lines += self.ops_lines("parent-observer", "Observer requests per busy scan, last round")
        rows = [
            [
                c.metric,
                f"{c.b} vs {c.a}",
                common.fmt(c.a_median),
                common.fmt(c.b_median),
                f"{common.fmt(c.ratio_median)}×",
                f"{c.rounds_b_better}/{c.rounds}",
                f"**{c.verdict}**" if c.verdict not in {"within spread", "same"} else c.verdict,
            ]
            for c in comps
        ]
        lines += [
            "### Comparisons",
            "",
            "A winner is named only when the ranges over rounds do not overlap. `B/A`: median of "
            "the per-round ratios. `B better`: rounds in which B was better.",
            "",
            common.md_table(
                ["metric", "trees", "A median", "B median", "B/A", "B better", "verdict"], rows
            ),
            "",
        ]
        return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument(
        "--tree", type=common.parse_tree, action="append", required=True, help="NAME=PATH"
    )
    ap.add_argument("--pair", action="append", default=[], help="A:B, compare B with A")
    ap.add_argument("--mount", action="append", required=True, help="directory on a mount (1-2)")
    ap.add_argument("--label", default="", help="name of the file system, for the report")
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("--cases", default=",".join(CASES), help="comma-separated subset")
    ap.add_argument("--batch-seconds", type=float, default=0.6)
    ap.add_argument("--max-cycles", type=int, default=3000)
    ap.add_argument("--warmup", type=int, default=20)
    ap.add_argument("--contenders", type=int, default=4)
    ap.add_argument("--contend-seconds", type=float, default=1.5)
    ap.add_argument("--hold-ms", type=float, default=0.0)
    ap.add_argument("--poll-interval", type=float, default=0.002)
    ap.add_argument("--parent-files", type=int, default=5000)
    ap.add_argument("--scan-seconds", type=float, default=1.0)
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--md-out", type=Path)
    ap.add_argument("--keep", action="store_true", help="keep the run directory")
    args = ap.parse_args()
    args.cases = [c for c in args.cases.split(",") if c]
    unknown = set(args.cases) - set(CASES)
    if unknown or not args.cases:
        ap.error(f"unknown cases {sorted(unknown)}; choose from {CASES}")
    if not 1 <= len(args.mount) <= 2:
        ap.error("give one or two --mount")
    common.check_distinct_trees(args.tree)

    bench = Bench(args)
    status = 0
    error = None
    try:
        bench.start()
        bench.run()
    except (common.WorkerError, OSError) as exc:
        error = f"{type(exc).__name__}: {exc}"
        print(f"FAIL: {error}", file=sys.stderr, flush=True)
        status = 1
    finally:
        bench.stop()
    comps = bench.comparisons() if status == 0 else []
    md = bench.markdown(comps) if bench.runs and bench.dirs else ""
    if error:
        md += f"\n**FAILED:** {error}\n"
    data: dict[str, Any] = {
        "tool": "layout_probe/bench.py",
        "args": {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
        "trees": [run.info for run in bench.runs],
        "environment": common.environment(),
        "mounts": {str(m): common.mount_info(m) for m in bench.mounts},
        "per_round": bench.per_round,
        "samples": bench.samples,
        "pooled_percentiles_ms": {
            case: {
                tree: {
                    series: {f"p{q}": common.percentile(v, q) for q in (50, 95, 99)} | {"n": len(v)}
                    for series, v in by_series.items()
                }
                for tree, by_series in by_tree.items()
            }
            for case, by_tree in bench.pooled.items()
        },
        "ops_detail": bench.ops_detail,
        "comparisons": [c.as_dict() for c in comps],
        "error": error,
    }
    data["args"]["tree"] = [f"{t.name}={t.src}" for t in args.tree]
    common.write_outputs(args.json_out, args.md_out, data, md)
    print(md)
    return status


if __name__ == "__main__":
    sys.exit(main())
