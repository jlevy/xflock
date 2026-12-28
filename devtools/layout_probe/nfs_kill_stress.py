"""
Stalls of NFS clients while processes that use a lock are killed, for two or more builds.

    uv run --project python --locked python devtools/layout_probe/nfs_kill_stress.py \\
        --tree v0.2.0=/trees/v0.2.0 --tree container=. --mount A --mount B --seconds 900

Runs the kill test of each build's own `devtools/verify_network_fs.py` (workers on both mounts
that take one lock, and get SIGKILL at random) in rounds. Each of `--lanes` lanes goes through
the builds in turn, so all builds meet the same load, and each lane has its own locks.

Every 0.1 s, a watch reads the state and context-switch count of each process of a round from
/proc. A process in state D whose count does not change is in one wait. A stall is a time during
which a process of a round has been in one wait for over `--stall-seconds`. For the first ones,
and those over 5 s, it captures the kernel stacks of all processes in state D and of the NFS
server threads, and the pending RPC tasks (through `sudo -n cat`).

Results, not failures, are: stalls, workers that did not stop within `--stop-seconds` (the same
for all builds, in place of the limit of each kill test), and EREMOTEIO, which the Linux client
reports when it gets the reply to a different request.
The run fails (exit 1) only on two holders at once, any other error of the kill test, or if a
build never ran. Linux only.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from devtools.layout_probe import _common as common
    from devtools.layout_probe import smb_list_stress as stress
else:  # Run as a script, with this directory first on sys.path.
    import _common as common
    import smb_list_stress as stress

KILL_LINE = re.compile(
    r"sigkill-stress: (PASS|FAIL) holds=(\d+) kills=(\d+) overlaps=(\d+).*?stop_ms=([\d.]+)"
)
STUCK = "still blocked"
REMOTE_IO = "[Errno 121]"
# The kill test allows 10 s plus `stall_seconds` for workers to stop.
KILL_TEST = """
import sys
sys.path.insert(0, sys.argv[1])
import verify_network_fs as v
stall, run = float(sys.argv[2]) - 10.0, v.run_sigkill_stress
v.run_sigkill_stress = lambda *a, **k: run(*a, **{**k, "stall_seconds": stall})
sys.exit(v.main(sys.argv[3:]))
"""


@dataclass
class Totals:
    rounds: int = 0
    holds: int = 0
    kills: int = 0
    overlaps: int = 0
    stuck_rounds: int = 0
    remote_io_rounds: int = 0
    stop_max_ms: float = 0.0
    seconds: float = 0.0
    stalls: list[dict[str, Any]] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)


def capture() -> dict[str, Any]:
    out = stress.capture("stall", None)
    script = (
        "for p in $(pgrep -x nfsd); do s=$(cat /proc/$p/stack | tr '\\n' '<'); "
        'case "$s" in *svc_recv*|"") ;; *) echo "nfsd $p: $s";; esac; done; '
        "for t in /sys/kernel/debug/sunrpc/rpc_clnt/*/tasks; do tail -n +2 $t; done"
    )
    out["server_and_rpc"] = stress.sudo("sh", "-c", script, timeout=20)[1]
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--tree", type=common.parse_tree, action="append", required=True)
    ap.add_argument("--mount", type=Path, action="append", required=True, help="one or two")
    ap.add_argument("--seconds", type=float, default=900.0)
    ap.add_argument("--lanes", type=int, default=3)
    ap.add_argument("--kill-seconds", type=float, default=6.0)
    ap.add_argument("--stop-seconds", type=float, default=90.0)
    ap.add_argument("--stall-seconds", type=float, default=1.0)
    ap.add_argument("--captures", type=int, default=4, help="of stalls under 5 s, per build")
    ap.add_argument("--label", default="")
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--md-out", type=Path)
    args = ap.parse_args()
    trees: list[common.Tree] = args.tree
    totals = {t.name: Totals() for t in trees}
    # The root process of each running round, by build.
    running: dict[int, str] = {}
    guard = threading.Lock()
    end = time.monotonic() + args.seconds

    def lane(number: int) -> None:
        turn = number
        while time.monotonic() < end:
            tree = trees[turn % len(trees)]
            turn += 1
            root = tree.src.parents[1]
            dirs = [m / f"kill-{os.getpid()}-{number}-{tree.name}" for m in args.mount]
            dirs[0].mkdir(exist_ok=True)
            cmd = [sys.executable, "-c", KILL_TEST, str(root / "devtools"), str(args.stop_seconds)]
            cmd += ["--impl", "python", "--holds", "1", "--sigkill-seconds", str(args.kill_seconds)]
            cmd += [str(d) for d in dirs]
            t0 = time.monotonic()
            popen = subprocess.Popen(
                cmd,
                cwd=root,
                env={**os.environ, "PYTHONPATH": str(tree.src)},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            with guard:
                running[popen.pid] = tree.name
            text = popen.communicate()[0]
            with guard:
                running.pop(popen.pid, None)
                t = totals[tree.name]
                t.rounds += 1
                t.seconds += time.monotonic() - t0
                found = KILL_LINE.search(text)
                if found is not None:
                    t.holds += int(found[2])
                    t.kills += int(found[3])
                    t.overlaps += int(found[4])
                    t.stop_max_ms = max(t.stop_max_ms, float(found[5]))
                stuck = STUCK in text
                t.stuck_rounds += stuck
                remote_io = REMOTE_IO in text
                t.remote_io_rounds += remote_io
                overlap = found is not None and int(found[4]) > 0
                if overlap or found is None or (popen.returncode != 0 and not (stuck or remote_io)):
                    t.failures.append(text[-3000:])
                    print(f"FAILURE of {tree.name}:\n{text[-3000:]}", flush=True)

    def build_of(pid: int, parents: dict[int, int]) -> str | None:
        while pid > 1:
            if pid in running:
                return running[pid]
            pid = parents.get(pid, 0)
        return None

    lanes = [threading.Thread(target=lane, args=(i,), daemon=True) for i in range(args.lanes)]
    for th in lanes:
        th.start()
    waits: dict[int, tuple[int, float]] = {}
    open_stalls: dict[int, tuple[str, dict[str, Any]]] = {}
    while any(th.is_alive() for th in lanes):
        time.sleep(0.1)
        now = time.monotonic()
        parents: dict[int, int] = {}
        for stat in Path("/proc").glob("[0-9]*/stat"):
            try:
                parents[int(stat.parent.name)] = int(
                    stat.read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()[1]
                )
            except (OSError, IndexError, ValueError):
                continue
        waiting: dict[int, tuple[int, float]] = {}
        with guard:
            builds = {pid: b for pid in parents if (b := build_of(pid, parents)) is not None}
        for pid, build in builds.items():
            state = stress.sample(pid)
            if state is None or state[0] != "D":
                continue
            before = waits.get(pid)
            since = before[1] if before is not None and before[0] == state[1] else now
            waiting[pid] = (state[1], since)
            length = now - since
            if length < args.stall_seconds:
                continue
            stalls = totals[build].stalls
            if pid not in open_stalls:
                record: dict[str, Any] = {"wchan": stress.wchan(pid), "at": round(now, 1)}
                open_stalls[pid] = (build, record)
                stalls.append(record)
                if len(stalls) <= args.captures:
                    record["capture"] = capture()
            record = open_stalls[pid][1]
            record["length_s"] = round(length, 1)
            if length > 5.0 and "late_capture" not in record:
                record["late_capture"] = capture()
        for pid in [p for p in open_stalls if p not in waiting]:
            del open_stalls[pid]
        waits = waiting

    lines = [
        f"## NFS kill stress {args.label}",
        "",
        "| build | rounds | holds | kills | overlaps | waits over 1 s | over 10 s | over 20 s "
        "| longest wait s | rounds with stuck workers | rounds with EREMOTEIO | longest stop s | holds per round |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, t in totals.items():
        lengths = [float(s.get("length_s", 0.0)) for s in t.stalls]
        lines.append(
            f"| {name} | {t.rounds} | {t.holds} | {t.kills} | {t.overlaps} | {len(lengths)} "
            f"| {sum(x > 10 for x in lengths)} | {sum(x > 20 for x in lengths)} "
            f"| {max(lengths, default=0.0):.1f} | {t.stuck_rounds} | {t.remote_io_rounds} "
            f"| {t.stop_max_ms / 1000:.1f} "
            f"| {t.holds / max(1, t.rounds):.0f} |"
        )
    for name, t in totals.items():
        kinds: dict[str, int] = {}
        for s in t.stalls:
            kinds[s["wchan"]] = kinds.get(s["wchan"], 0) + 1
        lines += ["", f"{name}, waits by kernel function: {kinds}"]
        shown = [s for s in t.stalls if "late_capture" in s or "capture" in s]
        for s in sorted(shown, key=lambda s: -float(s.get("length_s", 0.0)))[:5]:
            c = s.get("late_capture") or s["capture"]
            lines += ["", f"### {name}: {s['wchan']}, {s.get('length_s')} s", "```"]
            lines += [f"{b['pid']} {b['wchan']}: {b['stack']}"[:900] for b in c["blocked"]]
            lines += [str(c["server_and_rpc"])[:3000], "```"]
    md = "\n".join(lines)
    failed = any(t.failures or t.overlaps or not t.holds for t in totals.values())
    data = {
        "tool": "layout_probe/nfs_kill_stress.py",
        "results": {name: vars(t) for name, t in totals.items()},
        "environment": common.environment(),
    }
    common.write_outputs(args.json_out, args.md_out, data, md)
    print(md, flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
