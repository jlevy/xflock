"""
Stalls of NFS clients while processes that use a lock are killed, for two or more builds.

    uv run --project python --locked python devtools/layout_probe/nfs_kill_stress.py \\
        --tree v0.2.0=/trees/v0.2.0 --tree container=. --mount A --mount B --seconds 900

Runs the kill test of each build's own `devtools/verify_network_fs.py` (workers on both mounts
that take one lock, and get SIGKILL at random) in rounds, `--lanes` at a time, each with its own
lock. The builds take turns and never overlap: Linux runs one cross-directory rename at a time on
a mount (`s_vfs_rename_mutex`), so one stuck rename also stops programs of the other build.

Every 0.1 s, a watch reads the state and context-switch count of each process of a round from
/proc. A process in state D whose count does not change is in one wait. A stall is a time during
which a process of a round has been in one wait for over `--stall-seconds`. For the first ones,
and those over 5 s and 40 s, it captures the kernel stacks of all processes in state D and of the
NFS server threads, the pending RPC tasks, and the last errors and delegation recalls that the
NFS client and server traced (through `sudo -n`).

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


TRACING = "/sys/kernel/tracing"


def start_trace() -> None:
    """Trace errors of NFSv4 replies, and recalls and returns of delegations. Best effort."""
    events = ["nfs4/nfs4_xdr_status", "nfs4/nfs4_cb_recall", "nfs4/nfs4_delegreturn_exit"]
    events += ["nfsd/nfsd_cb_recall", "nfsd/nfsd_cb_recall_done"]
    lines = [f"echo 8192 > {TRACING}/buffer_size_kb"]
    lines += [f"echo 1 > {TRACING}/events/{event}/enable" for event in events]
    print("trace:", stress.sudo("sh", "-c", "; ".join(lines), timeout=20)[1], flush=True)


def capture() -> dict[str, Any]:
    out = stress.capture("stall", None)
    script = (
        "for p in $(pgrep -x nfsd); do s=$(cat /proc/$p/stack | tr '\\n' '<'); "
        'case "$s" in *svc_recv*|"") ;; *) echo "nfsd $p: $s";; esac; done; '
        "cat /sys/kernel/debug/sunrpc/rpc_clnt/*/tasks; echo TRACE; "
        f"grep -E 'error=-?10008|recall|delegreturn' {TRACING}/trace | tail -n 60"
    )
    out["server_and_rpc"], _, out["trace"] = stress.sudo("sh", "-c", script, timeout=20)[
        1
    ].partition("TRACE\n")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--tree", type=common.parse_tree, action="append", required=True)
    ap.add_argument("--mount", type=Path, action="append", required=True, help="one or two")
    ap.add_argument("--seconds", type=float, default=900.0)
    ap.add_argument("--lanes", type=int, default=3)
    ap.add_argument("--kill-seconds", type=float, default=6.0)
    ap.add_argument("--stop-seconds", type=float, default=240.0)
    ap.add_argument("--block", type=int, default=3, help="rounds of each lane per turn")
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

    def lane(number: int, tree: common.Tree) -> None:
        for _ in range(args.block):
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

    def take_turns() -> None:
        while time.monotonic() < end:
            for tree in trees:
                lanes = [threading.Thread(target=lane, args=(i, tree)) for i in range(args.lanes)]
                for th in lanes:
                    th.start()
                for th in lanes:
                    th.join()

    start_trace()
    turns = threading.Thread(target=take_turns, daemon=True)
    turns.start()
    waits: dict[int, tuple[int, float]] = {}
    open_stalls: dict[int, tuple[str, dict[str, Any]]] = {}
    while turns.is_alive():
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
            if length > 40.0 and "long_capture" not in record:
                record["long_capture"] = capture()
        for pid in [p for p in open_stalls if p not in waiting]:
            del open_stalls[pid]
        waits = waiting

    lines = [
        f"## NFS kill stress {args.label}",
        "",
        "| build | rounds | holds | kills | overlaps | waits over 1 s | over 10 s | over 40 s "
        "| longest wait s | rounds with stuck workers | rounds with EREMOTEIO | longest stop s | holds per round |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, t in totals.items():
        lengths = [float(s.get("length_s", 0.0)) for s in t.stalls]
        lines.append(
            f"| {name} | {t.rounds} | {t.holds} | {t.kills} | {t.overlaps} | {len(lengths)} "
            f"| {sum(x > 10 for x in lengths)} | {sum(x > 40 for x in lengths)} "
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
            c = s.get("long_capture") or s.get("late_capture") or s["capture"]
            lines += ["", f"### {name}: {s['wchan']}, {s.get('length_s')} s", "```"]
            lines += [f"{b['pid']} {b['wchan']}: {b['stack']}"[:900] for b in c["blocked"]]
            lines += [str(c["server_and_rpc"])[:3000], "trace:", str(c["trace"])[-7000:], "```"]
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
