"""
Listing stress for Linux SMB: list a lock's directory while several processes contend for it.

    uv run --project python --locked python devtools/layout_probe/smb_list_stress.py \\
        --tree v0.2.0=/trees/v0.2.0 --tree container=. \\
        --case v0.2.0:sidecar --case container:lock --case v0.2.0:parent \\
        --mount /mnt/smba --mount /mnt/smbb

For each case `NAME:TARGET`, `--contenders` processes of build NAME (`NAME=PATH` as in
`bench.py`, spread over the mounts) cycle one lock, while one process per mount lists TARGET
`--listings` times. Targets:

- `lock`: the lock path P. In the container layout it is the permanent directory that holds
  `held`, the stages and the receipts. In today's layout it is `<lock>` itself, which
  XF-INS-05 forbids listing on Linux SMB: use it only as a positive control.
- `held`: P/held in the container layout (also forbidden by XF-INS-05).
- `sidecar`: today's `.<name>.locktmp`.
- `parent`: the directory that holds the lock.

A watch reads the state of every process from /proc every 0.25 s. A process in uninterruptible
sleep (state D) for `--dstate-seconds`, a lister without progress for `--stall-seconds`, or a
case that runs past `--time-limit` ends the run at once with a clear failure. Stuck processes
cannot be killed, so they are left as they are, and later cases are not run.
docs/xflock-notes.md records such hangs when a contended `<lock>` was listed on Linux 7.0.

The run also fails on a listing slower than `--max-call-seconds`, a crashed process, an
overlap of two holders (hold intervals on one monotonic clock), or too little contention.
`--expect-hang` makes the run a positive control: it passes only if a hang was seen.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from devtools.layout_probe import _common as common
else:  # Run as a script, with this directory first on sys.path.
    import _common as common

CONTENDER = common.HERE / "_contender.py"
LISTER = common.HERE / "_lister.py"
TARGETS = ("lock", "held", "sidecar", "parent")


@dataclass
class Proc:
    role: str
    popen: subprocess.Popen[str]
    is_lister: bool
    lines: queue.Queue[str] = field(default_factory=lambda: queue.Queue[str]())
    progress: int = 0
    last_progress: float = field(default_factory=time.monotonic)
    d_since: float | None = None
    d_longest: float = 0.0
    final: dict[str, Any] | None = None
    stderr: str = ""
    pump: threading.Thread | None = None

    def start_pump(self) -> None:
        def pump() -> None:
            assert self.popen.stdout is not None
            for line in self.popen.stdout:
                self.lines.put(line)

        self.pump = threading.Thread(target=pump, daemon=True)
        self.pump.start()

    def drain(self) -> None:
        while True:
            try:
                line = self.lines.get_nowait()
            except queue.Empty:
                return
            if line.startswith("progress "):
                self.progress = int(line.split()[1])
                self.last_progress = time.monotonic()
            elif line.strip():
                try:
                    self.final = dict(json.loads(line))
                except ValueError:
                    self.stderr += line


def proc_state(pid: int) -> tuple[str, str] | None:
    """Scheduler state letter and wait channel of a process, from /proc (Linux)."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    state = text[text.rindex(")") + 2]
    try:
        wchan = Path(f"/proc/{pid}/wchan").read_text(encoding="utf-8").strip()
    except OSError:
        wchan = "?"
    return state, wchan


def kernel_stack(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/stack").read_text(encoding="utf-8").strip().replace("\n", " < ")
    except OSError:
        return "(unreadable)"


def target_path(lock: Path, target: str) -> Path:
    if target == "lock":
        return lock
    if target == "held":
        return lock / "held"
    if target == "sidecar":
        return lock.parent / f".{lock.name}.locktmp"
    return lock.parent


class Hang(Exception):
    """A process is stuck or died, or a case ran out of time; `kind` says which."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind: str = kind
        self.report: dict[str, Any] = {}


def run_case(
    args: argparse.Namespace,
    tree: common.Tree,
    target: str,
    dirs: list[Path],
    index: int,
    stop_dir: Path,
) -> dict[str, Any]:
    case_name = f"{tree.name}:{target}"
    rel = Path(f"case{index}-{tree.name}-{target}")
    (dirs[0] / rel).mkdir()
    stop_file = stop_dir / f"stop-{index}"
    procs: list[Proc] = []
    start_at = time.time() + 1.0
    for i in range(args.contenders):
        d = dirs[i % len(dirs)]
        cmd = [
            sys.executable,
            "-I",
            "-S",
            str(CONTENDER),
            str(tree.src),
            str(d / rel / "job.lock"),
            str(args.time_limit + 60),
            str(args.hold_ms),
            str(args.gap_ms),
            "0.005",
            "10",
            str(start_at),
            str(stop_file),
        ]
        popen = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8"
        )
        procs.append(Proc(f"contender {tree.name}#{i} on {d}", popen, False))
    time.sleep(max(0.0, start_at - time.time()) + 1.0)
    listen: list[tuple[str, Path]] = [
        (f"lister of {target} on {d}", target_path(d / rel / "job.lock", target)) for d in dirs
    ]
    listen += [(f"extra lister of {p}", Path(p)) for p in args.extra_lister]
    for role, path in listen:
        cmd = [
            sys.executable,
            "-I",
            "-S",
            str(LISTER),
            str(path),
            str(args.listings),
            str(args.slow_ms),
        ]
        popen = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8"
        )
        procs.append(Proc(role, popen, True))
    for p in procs:
        p.start_pump()
    try:
        seconds = watch(args, case_name, procs, stop_file)
    except Hang as exc:
        exc.report = hang_report(str(exc))  # Before the kill below changes the states.
        # Stop what can be stopped; a process in uninterruptible sleep stays as it is.
        stop_file.touch()
        for p in procs:
            if p.popen.poll() is None:
                p.popen.kill()
        raise
    for p in procs:
        assert p.popen.stderr is not None and p.pump is not None
        p.stderr += p.popen.stderr.read()
        p.pump.join(timeout=10)
        p.drain()
    return summarize(args, case_name, target, procs, seconds)


def watch(args: argparse.Namespace, case_name: str, procs: list[Proc], stop_file: Path) -> float:
    """Wait for the listers, then stop the contenders; raise `Hang` on a stuck process."""
    have_proc = Path("/proc/self/stat").exists()
    t0 = time.monotonic()
    stopped = False
    while True:
        now = time.monotonic()
        for p in procs:
            p.drain()
        listers_done = all(p.popen.poll() is not None for p in procs if p.is_lister)
        if listers_done and not stopped:
            stop_file.touch()
            stopped = True
        if stopped and all(p.popen.poll() is not None for p in procs):
            return now - t0
        for p in procs:
            if p.popen.poll() is not None:
                p.d_since = None
                if not p.is_lister and not stopped:
                    raise Hang("crash", f"{p.role} exited early with code {p.popen.returncode}")
                continue
            st = proc_state(p.popen.pid) if have_proc else None
            if st is not None and st[0] == "D":
                p.d_since = p.d_since or now
                p.d_longest = max(p.d_longest, now - p.d_since)
                if now - p.d_since >= args.dstate_seconds:
                    raise Hang(
                        "hang",
                        f"{p.role} (pid {p.popen.pid}) has been in uninterruptible sleep (D) for "
                        f"{now - p.d_since:.0f} s, in {st[1]}",
                    )
            else:
                p.d_since = None
            if p.is_lister and now - p.last_progress > args.stall_seconds:
                raise Hang(
                    "stall",
                    f"{p.role} (pid {p.popen.pid}, state {st[0] if st else '?'}, "
                    f"wchan {st[1] if st else '?'}) made no progress for "
                    f"{now - p.last_progress:.0f} s after {p.progress} listings",
                )
        if now - t0 > args.time_limit:
            raise Hang("time limit", f"case {case_name} ran past {args.time_limit:.0f} s")
        time.sleep(0.25)


def summarize(
    args: argparse.Namespace, case_name: str, target: str, procs: list[Proc], seconds: float
) -> dict[str, Any]:
    failures: list[str] = []
    listers: list[dict[str, Any]] = []
    intervals: list[tuple[float, float, int, str]] = []
    holds = 0
    for i, p in enumerate(procs):
        if p.final is None or p.popen.returncode != 0:
            tail = " | ".join(p.stderr.strip().splitlines()[-3:])
            failures.append(f"{p.role} crashed (code {p.popen.returncode}): {tail}")
            continue
        if p.is_lister:
            listers.append({"role": p.role, "longest_d_s": round(p.d_longest, 2), **p.final})
            if p.final["listings"] != args.listings:
                failures.append(f"{p.role} made {p.final['listings']} listings")
            max_ms = float(p.final["max_ms"] or 0.0)
            if max_ms > args.max_call_seconds * 1000:
                failures.append(f"{p.role}: one listing took {max_ms / 1000:.1f} s")
        else:
            holds += len(p.final["holds"])
            intervals += [(float(a), float(b), i, p.role) for a, b in p.final["holds"]]
            if p.final["lost"] or p.final["unreleased"]:
                failures.append(
                    f"{p.role}: {p.final['lost']} releases found the lock lost, "
                    f"{p.final['unreleased']} could not release"
                )
            if p.final["errors"]:
                failures.append(f"{p.role}: exceptions {p.final['error_samples'][:2]}")
    overlaps, _, examples = common.count_overlaps(intervals)
    if overlaps:
        failures.append(f"{overlaps} overlapping holds: {examples[:2]}")
    if holds < args.min_holds:
        failures.append(f"the contenders made {holds} holds, fewer than {args.min_holds}")
    return {
        "case": case_name,
        "target": target,
        "verdict": "PASS" if not failures else "FAIL",
        "failures": failures,
        "seconds": round(seconds, 1),
        "contender_holds": holds,
        "longest_contender_d_s": round(
            max((p.d_longest for p in procs if not p.is_lister), default=0.0), 2
        ),
        "overlaps": overlaps,
        "listers": listers,
    }


def hang_report(message: str) -> dict[str, Any]:
    stuck: list[dict[str, Any]] = []
    for pid_dir in Path("/proc").glob("[0-9]*"):
        try:
            ppid = int(Path(pid_dir, "stat").read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        if ppid != os.getpid():
            continue
        pid = int(pid_dir.name)
        st = proc_state(pid)
        stuck.append(
            {
                "pid": pid,
                "state": st[0] if st else "?",
                "wchan": st[1] if st else "?",
                "stack": kernel_stack(pid),
                "cmdline": Path(pid_dir, "cmdline")
                .read_bytes()
                .replace(b"\0", b" ")
                .decode()[:300],
            }
        )
    return {"message": message, "children": stuck}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--tree", type=common.parse_tree, action="append", required=True)
    ap.add_argument("--case", action="append", required=True, help="NAME:TARGET, in order")
    ap.add_argument("--mount", action="append", required=True, help="directory on a mount (1-2)")
    ap.add_argument("--listings", type=int, default=10_000, help="per mount and case")
    ap.add_argument("--contenders", type=int, default=4)
    ap.add_argument("--hold-ms", type=float, default=1.0)
    ap.add_argument("--gap-ms", type=float, default=2.0)
    ap.add_argument("--min-holds", type=int, default=50)
    ap.add_argument("--time-limit", type=float, default=240.0, help="seconds per case")
    ap.add_argument("--dstate-seconds", type=float, default=20.0)
    ap.add_argument("--stall-seconds", type=float, default=60.0)
    ap.add_argument("--slow-ms", type=float, default=1000.0, help="count listings this slow")
    ap.add_argument("--max-call-seconds", type=float, default=10.0)
    ap.add_argument("--extra-lister", action="append", default=[], help="PATH (self-test)")
    ap.add_argument("--expect-hang", action="store_true", help="positive control")
    ap.add_argument("--label", default="")
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--md-out", type=Path)
    args = ap.parse_args()
    trees = {t.name: t for t in args.tree}
    cases: list[tuple[common.Tree, str]] = []
    for spec in args.case:
        name, _, target = spec.partition(":")
        if name not in trees or target not in TARGETS:
            ap.error(
                f"--case {spec}: expected NAME:TARGET with NAME in {list(trees)} and TARGET in {TARGETS}"
            )
        cases.append((trees[name], target))
    if not 1 <= len(args.mount) <= 2:
        ap.error("give one or two --mount")
    if not Path("/proc/self/stat").exists():
        print("warning: no /proc here, so no watch for uninterruptible sleep", flush=True)

    mounts = [Path(m).resolve() for m in args.mount]
    dirs = common.make_run_dir(mounts, "layout-list")
    stop_dir = Path(tempfile.mkdtemp(prefix="layout-list-stop-"))
    results: list[dict[str, Any]] = []
    hang: dict[str, Any] | None = None
    for i, (tree, target) in enumerate(cases):
        print(f"case {tree.name}:{target}: {args.listings} listings per mount", flush=True)
        try:
            results.append(run_case(args, tree, target, dirs, i, stop_dir))
        except Hang as exc:
            hang = exc.report or hang_report(str(exc))
            hang["kind"] = exc.kind
            hang["case"] = f"{tree.name}:{target}"
            hang["not_run"] = [f"{t.name}:{g}" for t, g in cases[i + 1 :]]
            break
        print(f"  {results[-1]['verdict']} in {results[-1]['seconds']} s", flush=True)

    failed = [r for r in results if r["verdict"] != "PASS"]
    if args.expect_hang:
        stuck = hang is not None and hang["kind"] != "crash"
        verdict = "PASS (hang reproduced)" if stuck else "NOT REPRODUCED"
    else:
        verdict = f"FAIL ({hang['kind']})" if hang else ("FAIL" if failed else "PASS")
    rows: list[list[str]] = []
    for r in results:
        for lister in r["listers"]:
            rows.append(
                [
                    r["case"],
                    lister["role"],
                    str(lister["listings"]),
                    common.fmt(float(lister["p50_ms"])),
                    common.fmt(float(lister["p99_ms"])),
                    common.fmt(float(lister["max_ms"])),
                    str(lister["slow"]),
                    str(lister["missing"]),
                    ", ".join(f"{k} {v}" for k, v in lister["errors"].items()) or "0",
                    common.fmt(float(lister["longest_d_s"])),
                    str(r["contender_holds"]),
                    r["verdict"],
                ]
            )
    lines = [
        f"## SMB listing stress: {args.label or ', '.join(map(str, mounts))}: **{verdict}**",
        "",
        f"- {args.contenders} contenders (hold {args.hold_ms} ms, pause {args.gap_ms} ms) on "
        f"{len(mounts)} mount(s); {args.listings} listings per mount and case; hang when a "
        f"process stays in D for {args.dstate_seconds:.0f} s or a lister makes no progress for "
        f"{args.stall_seconds:.0f} s; time limit {args.time_limit:.0f} s per case.",
        "",
        common.md_table(
            [
                "case",
                "process",
                "listings",
                "p50 ms",
                "p99 ms",
                "max ms",
                f"≥ {args.slow_ms:.0f} ms",
                "missing",
                "errors",
                "longest D s",
                "holds",
                "verdict",
            ],
            rows,
        ),
        "",
    ]
    for r in failed:
        lines += [f"Failures in {r['case']}:", "", *(f"- {f}" for f in r["failures"]), ""]
    if hang:
        lines += [
            f"**{hang['kind'].upper()} in {hang['case']}:** {hang['message']}. Processes in uninterruptible sleep "
            "cannot be killed; they are left as they are. Not run: "
            f"{', '.join(hang['not_run']) or 'nothing'}.",
            "",
            *(
                f"- pid {c['pid']} state {c['state']} wchan {c['wchan']}: `{c['cmdline'][-160:]}`"
                f" stack: {c['stack'][:300]}"
                for c in hang["children"]
            ),
            "",
        ]
    md = "\n".join(lines)
    data = {
        "tool": "layout_probe/smb_list_stress.py",
        "verdict": verdict,
        "results": results,
        "hang": hang,
        "trees": [common.describe_tree(t) for t in args.tree],
        "mounts": {str(m): common.mount_info(m) for m in mounts},
        "environment": common.environment(),
    }
    common.write_outputs(args.json_out, args.md_out, data, md)
    print(md, flush=True)
    if hang:
        # Do not wait for, or clean up after, processes that may never return.
        os._exit(0 if verdict.startswith("PASS") else 2)
    shutil.rmtree(dirs[0], ignore_errors=True)
    shutil.rmtree(stop_dir, ignore_errors=True)
    if args.expect_hang:
        return 3
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
