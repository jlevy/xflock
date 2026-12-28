"""
Stalls of Linux SMB clients around a contended lock, with and without a process that lists one
of its directories.

    uv run --project python --locked python devtools/layout_probe/smb_list_stress.py \\
        --tree v0.2.0=/trees/v0.2.0 --tree container=. \\
        --case v0.2.0 --case container:lock --case container:lock@1 --samba

Each `--case NAME[+short][:TARGET[@INTERVAL]]` runs `--contenders` processes of build NAME (`NAME=PATH`
as in `bench.py`), spread over two mounts, that cycle one lock for `--seconds`. With a TARGET,
one more process per mount lists it for the same time: as fast as it can, or once every
INTERVAL seconds. Without one, the contenders run alone, so any stall comes from the lock's own
calls. With `+short`, each contender stands for a series of programs that lock once and exit
(see `_contender.py`). Targets:

- `lock`: the lock path P. In the container layout it holds `held`, the stages and the
  receipts. In today's layout it is `<lock>` itself, which XF-INS-05 forbids listing on SMB.
- `held`: P/held. `staging-dir`: P/staging, in the staging variant.
- `sidecar`: today's `.<name>.locktmp`. `parent`: the directory that holds the lock.

With `--samba`, each case gets its own private Samba server (new port, share and state) and two
new `nosharesock` mounts of it, so a stuck case cannot affect the next. Needs passwordless sudo,
smbd and mount.cifs. Without `--samba`, `--mount` names one or two directories (local tests).

Stalls: every 0.1 s the watch reads each child's state and context-switch count from /proc. A
child in state D whose count does not change is in one wait. A stall is a time during which at
least one child has been in one wait for over `--stall-seconds`. Each stall is recorded with its
start, length and children. When it starts, and again after 60 s, the watch captures every
process on the host in state D with its wchan and kernel stack (through `sudo -n cat`),
/proc/fs/cifs/DebugData, and `smbstatus -L` of the case's server. A stall that lasts
`--permanent` seconds counts as permanent: the case ends and its children get SIGKILL (cifs
waits are killable). Once `--seconds` are over, the watch waits for the children, and follows an
open stall until it ends or becomes permanent.

Stalls are results, not failures. The run fails (exit 1) only when the lock or the tool is
broken: two holders at once (hold intervals on one monotonic clock), a release that found its
lock lost, a child that crashed, a failed setup, or no hold at all in a case without a stall.
Every case runs before the run fails. The full report goes to stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, final

if TYPE_CHECKING:
    from devtools.layout_probe import _common as common
else:  # Run as a script, with this directory first on sys.path.
    import _common as common

CONTENDER = common.HERE / "_contender.py"
LISTER = common.HERE / "_lister.py"
TARGETS = ("lock", "held", "staging-dir", "sidecar", "parent")
TICK_S = 0.1
SMB_CONF = """[global]
   map to guest = Bad User
   server min protocol = SMB2
   smb ports = {port}
   bind interfaces only = yes
   interfaces = lo
   private dir = {base}/state
   lock directory = {base}/state
   state directory = {base}/state
   cache directory = {base}/state
   pid directory = {base}/state
   ncalrpc dir = {base}/state/ncalrpc
   log file = {base}/log.%m
   log level = 1
[xflocktest]
   path = {base}/share
   writable = yes
   guest ok = yes
   create mask = 0666
   directory mask = 0777
"""


def sudo(*cmd: str, timeout: float = 30, stdin: str | None = None) -> tuple[int, str]:
    """Run a command as root (directly when already root); return its code and output."""
    full = list(cmd) if os.geteuid() == 0 else ["sudo", "-n", *cmd]
    try:
        done = subprocess.run(
            full, input=stdin, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return 124, f"(timed out after {timeout:.0f} s)"
    except OSError as exc:
        return 127, f"({exc})"
    return done.returncode, (done.stdout + done.stderr).strip()


@dataclass
class Case:
    tree: common.Tree
    short: bool
    target: str | None
    interval: float

    @property
    def name(self) -> str:
        tree = self.tree.name + ("+short" if self.short else "")
        if self.target is None:
            return f"{tree} (no lister)"
        every = f" every {self.interval:g} s" if self.interval > 0 else ""
        return f"{tree}:{self.target}{every}"


@final
class Samba:
    """A private Samba server and two `nosharesock` mounts of its share, per case."""

    def __init__(self, first_port: int) -> None:
        self.first_port = first_port
        self.base: Path | None = None
        self.mounts: list[Path] = []

    @property
    def conf(self) -> Path | None:
        return None if self.base is None else self.base / "smb.conf"

    def setup(self, index: int) -> list[Path]:
        code, out = sudo("mktemp", "-d", "/var/tmp/xflock-stall-XXXXXX")
        if code != 0:
            raise RuntimeError(f"mktemp: {out}")
        base = self.base = Path(out.splitlines()[-1])
        port = self.first_port + index
        for cmd in (
            ("mkdir", str(base / "share"), str(base / "state"), str(base / "a"), str(base / "b")),
            ("chmod", "755", str(base)),  # mktemp makes it 0700; the guest user must reach share.
            ("chmod", "1777", str(base / "share")),
            ("tee", str(base / "smb.conf")),
            ("smbd", "--daemon", f"--configfile={base / 'smb.conf'}"),
        ):
            text = SMB_CONF.format(port=port, base=base) if cmd[0] == "tee" else None
            code, out = sudo(*cmd, stdin=text)
            if code != 0:
                raise RuntimeError(f"{' '.join(cmd)}: {out}")
        deadline = time.monotonic() + 15
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError(f"smbd does not listen on port {port}") from None
                time.sleep(0.2)
        opts = (
            f"guest,port={port},uid={os.getuid()},gid={os.getgid()},"
            "file_mode=0777,dir_mode=0777,vers=3.0,nosharesock"
        )
        for m in ("a", "b"):
            code, out = sudo(
                "mount", "-t", "cifs", "//127.0.0.1/xflocktest", str(base / m), "-o", opts
            )
            if code != 0:
                raise RuntimeError(f"mount {m}: {out}")
            self.mounts.append(base / m)
        if os.stat(base / "a").st_dev == os.stat(base / "b").st_dev:
            raise RuntimeError("the two mounts share one superblock, so one client cache")
        return [base / "a", base / "b"]

    def smbd_pids(self) -> list[int]:
        pids: list[int] = []
        if self.conf is None:
            return pids
        needle = f"--configfile={self.conf}".encode()
        for d in Path("/proc").glob("[0-9]*"):
            try:
                argv = (d / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if argv and argv[0].endswith(b"smbd") and needle in argv:
                pids.append(int(d.name))
        return pids

    def teardown(self) -> list[str]:
        notes: list[str] = []
        for m in self.mounts:
            code, out = sudo("umount", str(m), timeout=30)
            if code != 0:
                code, out2 = sudo("umount", "-l", str(m), timeout=30)
                notes.append(f"umount {m.name}: {out}; lazy umount: {'ok' if code == 0 else out2}")
        pids = self.smbd_pids()
        if pids:
            sudo("kill", "-TERM", *map(str, pids))
        self.mounts, self.base = [], None
        return notes


@final
class LocalDirs:
    """One or two given directories, used by every case (for tests without Samba)."""

    conf = None

    def __init__(self, mounts: list[Path]) -> None:
        self.dirs = common.make_run_dir(mounts, "layout-stall")

    def setup(self, index: int) -> list[Path]:
        del index
        return self.dirs

    def teardown(self) -> list[str]:
        return []


@dataclass
class Child:
    role: str
    popen: subprocess.Popen[str]
    is_lister: bool
    stderr: IO[str]
    lines: list[str] = field(default_factory=list)
    wait_key: int | None = None  # Context switches when the current D wait began.
    wait_since: float | None = None
    killed: bool = False
    pump: threading.Thread | None = None

    def start_pump(self) -> None:
        def pump() -> None:
            assert self.popen.stdout is not None
            for line in self.popen.stdout:
                self.lines.append(line)

        self.pump = threading.Thread(target=pump, daemon=True)
        self.pump.start()

    def final(self) -> dict[str, Any] | None:
        for line in reversed(self.lines):
            try:
                return dict(json.loads(line))
            except ValueError:
                continue
        return None


def sample(pid: int) -> tuple[str, int] | None:
    """State letter and context switches of a process, from /proc."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    switches = sum(int(line.split()[1]) for line in status.splitlines() if "ctxt_switches:" in line)
    return stat[stat.rindex(")") + 2], switches


def wchan(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/wchan").read_text(encoding="utf-8").strip() or "?"
    except OSError:
        return "?"


def capture(when: str, conf: Path | None) -> dict[str, Any]:
    """Every process in state D with wchan and stack, cifs DebugData and smbstatus -L."""
    blocked: list[dict[str, str]] = []
    for d in Path("/proc").glob("[0-9]*"):
        st = sample(int(d.name))
        if st is None or st[0] != "D":
            continue
        try:
            cmd = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
            cmd = cmd.strip() or "[" + (d / "comm").read_text().strip() + "]"
        except OSError:
            cmd = "?"
        code, stack = sudo("cat", str(d / "stack"), timeout=10)
        blocked.append(
            {
                "pid": d.name,
                "wchan": wchan(int(d.name)),
                "cmd": cmd[-160:],
                "stack": " < ".join(stack.splitlines()) if code == 0 else f"(unreadable: {stack})",
            }
        )
        if len(blocked) >= 30:
            break
    out: dict[str, Any] = {"when": when, "blocked": blocked}
    if Path("/proc/fs/cifs").exists():
        out["cifs_debugdata"] = sudo("cat", "/proc/fs/cifs/DebugData", timeout=10)[1]
    if conf is not None:
        out["smbstatus_L"] = sudo("smbstatus", "-L", f"--configfile={conf}", timeout=20)[1]
    return out


@dataclass
class Stall:
    start: float
    end: float | None = None
    children: dict[str, str] = field(default_factory=dict)  # role -> wchan
    captures: list[dict[str, Any]] = field(default_factory=list)
    permanent: bool = False
    pending: list[threading.Thread] = field(default_factory=list)

    def snapshot(self, when: str, conf: Path | None) -> None:
        """Capture in the background, so that a slow smbstatus does not pause the watch."""
        t = threading.Thread(target=lambda: self.captures.append(capture(when, conf)), daemon=True)
        t.start()
        self.pending.append(t)


def target_path(lock: Path, target: str) -> Path:
    return {
        "lock": lock,
        "held": lock / "held",
        "staging-dir": lock / "staging",
        "sidecar": lock.parent / f".{lock.name}.locktmp",
        "parent": lock.parent,
    }[target]


def spawn(cmd: list[str], role: str, is_lister: bool) -> Child:
    err = tempfile.TemporaryFile("w+", encoding="utf-8")
    popen = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, text=True, encoding="utf-8")
    child = Child(role, popen, is_lister, err)
    child.start_pump()
    return child


def run_case(
    args: argparse.Namespace, case: Case, index: int, backend: Samba | LocalDirs
) -> dict[str, Any]:
    result: dict[str, Any] = {"case": case.name, "failures": [], "notes": [], "stalls": []}
    try:
        dirs = backend.setup(index)
    except (RuntimeError, OSError) as exc:
        result["failures"].append(f"setup failed: {exc}")
        result["notes"] += backend.teardown()
        return result
    stop_dir = Path(tempfile.mkdtemp(prefix="layout-stall-"))
    children: list[Child] = []
    stalls: list[Stall] = []
    t0 = time.monotonic()
    try:
        rel = Path(f"case{index}-{case.tree.name}-{case.target or 'alone'}")
        (dirs[0] / rel).mkdir()
        start_at = time.time() + 1.0
        for i in range(args.contenders):
            d, letter = dirs[i % len(dirs)], "ab"[i % len(dirs)]
            cmd = [sys.executable, "-I", "-S", str(CONTENDER), str(case.tree.src)]
            cmd += [str(d / rel / "job.lock"), str(args.seconds), str(args.hold_ms)]
            cmd += [str(args.gap_ms), "0.005", str(args.acquire_timeout), str(start_at)]
            cmd += [str(stop_dir / "stop"), "1" if case.short else "0"]
            children.append(spawn(cmd, f"contender {i} on {letter}", False))
        time.sleep(max(0.0, start_at - time.time()))
        t0 = time.monotonic()
        listen: list[tuple[str, Path]] = []
        if case.target is not None:
            listen = [
                (f"lister on {'ab'[i]}", target_path(d / rel / "job.lock", case.target))
                for i, d in enumerate(dirs)
            ]
        listen += [(f"extra lister of {p}", Path(p)) for p in args.extra_lister]
        for role, path in listen:
            cmd = [sys.executable, "-I", "-S", str(LISTER), str(path), str(args.seconds)]
            cmd += [str(case.interval), str(args.slow_ms)]
            children.append(spawn(cmd, role, True))
        watch(args, children, stalls, t0, backend.conf, result)
    except OSError as exc:
        result["failures"].append(f"the case could not run: {exc!r}")
        kill(children, result, "after an error")
    finally:
        (stop_dir / "stop").touch()
        deadline = time.monotonic() + 30
        for t in [t for s in stalls for t in s.pending]:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        result["notes"] += backend.teardown()
        time.sleep(2)
        alive = [c.role for c in children if c.popen.poll() is None]
        if alive:
            result["notes"].append(f"still running after the teardown: {', '.join(alive)}")
        shutil.rmtree(stop_dir, ignore_errors=True)
    result["stalls"] = [
        {
            "start_s": round(s.start - t0, 2),
            "length_s": round((s.end or time.monotonic()) - s.start, 2),
            "permanent": s.permanent,
            "children": s.children,
            "captures": s.captures,
        }
        for s in stalls
    ]
    summarize(args, children, result)
    return result


def watch(
    args: argparse.Namespace,
    children: list[Child],
    stalls: list[Stall],
    t0: float,
    conf: Path | None,
    result: dict[str, Any],
) -> None:
    """Sample the children until they are done; record stalls; end a permanent one."""
    deadline = t0 + args.seconds
    open_stall: Stall | None = None
    while True:
        now = time.monotonic()
        stalled: list[Child] = []
        for c in children:
            st = sample(c.popen.pid) if c.popen.poll() is None else None
            if st is None or st[0] != "D":
                c.wait_key, c.wait_since = None, None
            elif c.wait_key != st[1]:
                c.wait_key, c.wait_since = st[1], now
            elif c.wait_since is not None and now - c.wait_since >= args.stall_seconds:
                stalled.append(c)
        if stalled and open_stall is None:
            open_stall = Stall(start=min(c.wait_since or now for c in stalled))
            stalls.append(open_stall)
            print(f"  stall at {open_stall.start - t0:.1f} s", flush=True)
            open_stall.snapshot(f"after {args.stall_seconds:g} s", conf)
        if open_stall is not None:
            for c in stalled:
                open_stall.children.setdefault(c.role, wchan(c.popen.pid))
            length = now - open_stall.start
            if not stalled:
                open_stall.end = now
                print(f"  stall ended after {length:.1f} s", flush=True)
                open_stall = None
            elif length >= 60 and len(open_stall.pending) == 1:
                open_stall.snapshot("after 60 s", conf)
            elif length >= args.permanent:
                open_stall.permanent, open_stall.end = True, now
                open_stall.captures.append(capture(f"after {args.permanent:.0f} s", conf))
                print(
                    f"  stall is permanent (over {args.permanent:.0f} s): ending the case",
                    flush=True,
                )
                kill(children, result, "after a permanent stall")
                return
        alive = [c for c in children if c.popen.poll() is None]
        if not alive and open_stall is None:
            return
        if open_stall is None and alive and now > deadline + args.grace:
            result["notes"].append(f"overran the end by {args.grace:.0f} s without a stall")
            kill(children, result, "after overrunning")
            return
        time.sleep(TICK_S)


def kill(children: list[Child], result: dict[str, Any], why: str) -> None:
    for c in children:
        if c.popen.poll() is None:
            c.killed = True
            c.popen.send_signal(signal.SIGKILL)
    time.sleep(5)
    survivors = [c.role for c in children if c.killed and c.popen.poll() is None]
    killed = [c.role for c in children if c.killed]
    result["notes"].append(
        f"SIGKILL {why}: {', '.join(killed) or 'nobody'}; still alive 5 s later: "
        f"{', '.join(survivors) or 'none'}"
    )


def summarize(args: argparse.Namespace, children: list[Child], result: dict[str, Any]) -> None:
    failures: list[str] = result["failures"]
    intervals: list[tuple[float, float, int, str]] = []
    listers: list[dict[str, Any]] = []
    totals: dict[str, Any] = {
        "holds": 0,
        "acquires": 0,
        "timeouts": 0,
        "lost": 0,
        "unreleased": 0,
        "wait_max_s": 0.0,
        "wait_p99_s": 0.0,
    }
    errors: dict[str, int] = {}
    samples: list[str] = []
    for i, c in enumerate(children):
        if c.pump is not None:
            c.pump.join(timeout=5 if c.popen.poll() is not None else 0.1)
        final = c.final()
        if final is None or (c.popen.returncode != 0 and not c.killed):
            if not c.killed:
                c.stderr.seek(0)
                tail = " | ".join(c.stderr.read().strip().splitlines()[-3:])
                failures.append(f"{c.role} crashed (code {c.popen.returncode}): {tail}")
            continue
        if c.is_lister:
            listers.append({"role": c.role, **final})
            continue
        intervals += [(float(a), float(b), i, c.role) for a, b in final["holds"]]
        totals["holds"] += len(final["holds"])
        for key in ("acquires", "timeouts", "lost", "unreleased"):
            totals[key] += int(final[key])
        for key in ("wait_max_s", "wait_p99_s"):
            totals[key] = max(totals[key], float(final[key]))
        for k, v in dict(final["errors"]).items():
            errors[k] = errors.get(k, 0) + int(v)
        samples += list(final["error_samples"])[:2]
    overlaps, _, examples = common.count_overlaps(intervals)
    if overlaps:
        failures.append(f"{overlaps} overlapping holds, e.g. {examples[:2]}")
    if totals["lost"]:
        failures.append(f"{totals['lost']} releases found their lock lost")
    if totals["holds"] == 0 and not result["stalls"]:
        failures.append("no hold at all, and no stall")
    stalls = result["stalls"]
    result.update(
        totals,
        holds_per_s=totals["holds"] / args.seconds,
        errors=errors,
        error_samples=samples[:4],
        overlaps=overlaps,
        listers=listers,
        stall_count=len(stalls),
        stall_longest_s=max((s["length_s"] for s in stalls), default=0.0),
        stall_total_s=round(sum(s["length_s"] for s in stalls), 2),
        permanent=any(s["permanent"] for s in stalls),
        verdict="FAIL" if failures else "ok",
    )


def report(args: argparse.Namespace, results: list[dict[str, Any]], verdict: str) -> str:
    rows: list[list[str]] = []
    for r in results:
        listing: list[dict[str, Any]] = r.get("listers", [])
        rows.append(
            [
                r["case"],
                common.fmt(r.get("holds_per_s", 0.0)),
                common.fmt(r.get("wait_p99_s", 0.0)),
                common.fmt(r.get("wait_max_s", 0.0)),
                str(r.get("timeouts", 0)),
                ", ".join(f"{k} {v}" for k, v in r.get("errors", {}).items()) or "0",
                str(r.get("stall_count", 0)),
                common.fmt(r.get("stall_longest_s", 0.0)),
                common.fmt(r.get("stall_total_s", 0.0)),
                "yes" if r.get("permanent") else "no",
                " / ".join(str(x.get("listings")) for x in listing) or "-",
                " / ".join(common.fmt(float(x.get("max_ms") or 0)) for x in listing) or "-",
                r.get("verdict", "FAIL"),
            ]
        )
    lines = [
        f"## SMB stalls: {args.label or 'run'}: **{verdict}**",
        "",
        f"- {args.contenders} contenders (hold {args.hold_ms} ms, pause up to {2 * args.gap_ms} ms, "
        f"acquire timeout {args.acquire_timeout:g} s) on two mounts, {args.seconds:g} s per case; "
        f"{'a new Samba server and mounts per case' if args.samba else 'given directories'}. "
        f"A stall: a child in one D wait for over {args.stall_seconds:g} s; permanent after "
        f"{args.permanent:g} s, when the case ends and its children get SIGKILL.",
        "",
        common.md_table(
            [
                "case",
                "holds/s",
                "acquire p99 s",
                "longest acquire s",
                "timeouts",
                "errors",
                "stalls",
                "longest stall s",
                "stalled s",
                "permanent",
                "listings a / b",
                "longest listing ms a / b",
                "verdict",
            ],
            rows,
        ),
        "",
    ]
    stall_rows = [
        [
            r["case"],
            common.fmt(s["start_s"]),
            ("≥ " if s["permanent"] else "") + common.fmt(s["length_s"]),
            "yes" if s["permanent"] else "no",
            "; ".join(f"{k}: {v}" for k, v in s["children"].items()),
        ]
        for r in results
        for s in r["stalls"]
    ]
    if stall_rows:
        lines += [
            "### Stalls",
            "",
            common.md_table(
                ["case", "start s", "length s", "permanent", "children: wchan"], stall_rows
            ),
            "",
        ]
    shown = 0
    for r in results:
        for n, s in enumerate(r["stalls"]):
            if n >= 2 or shown >= 10:
                break
            shown += 1
            lines += [
                f"### Stall {n + 1} of {r['case']} at {s['start_s']} s ({s['length_s']} s)",
                "",
            ]
            for cap in s["captures"]:
                lines += [f"Captured {cap['when']}: processes in D:", "", "```"]
                lines += [
                    f"{b['pid']} {b['wchan']} {b['cmd']}\n    stack: {b['stack'][:600]}"
                    for b in cap["blocked"]
                ] or ["(none)"]
                lines += ["```", ""]
                for key in ("cifs_debugdata", "smbstatus_L"):
                    if key in cap:
                        text = str(cap[key]).splitlines()
                        lines += [f"{key} ({len(text)} lines):", "", "```", *text[:80], "```", ""]
    for r in results:
        if r.get("listers") or r["notes"] or r["failures"] or r.get("error_samples"):
            lines += [f"### {r['case']}", ""]
            for x in r.get("listers", []):
                lines.append(
                    f"- {x['role']}: {x['listings']} listings, p50 {common.fmt(float(x['p50_ms'] or 0))} ms, "
                    f"p99 {common.fmt(float(x['p99_ms'] or 0))} ms, slowest {x['slowest_ms'][:5]} ms, "
                    f"missing {x['missing']}, errors {x['errors'] or 0}"
                )
            lines += [f"- note: {n}" for n in r["notes"]]
            lines += [f"- error sample: {e[:300]}" for e in r.get("error_samples", [])]
            lines += [f"- **FAILURE**: {f}" for f in r["failures"]]
            lines.append("")
    return "\n".join(lines)


def parse_case(spec: str, trees: dict[str, common.Tree]) -> Case:
    name, _, rest = spec.partition(":")
    target, _, every = rest.partition("@")
    name, plus, kind = name.partition("+")
    if name not in trees or (plus and kind != "short") or (target and target not in TARGETS):
        raise argparse.ArgumentTypeError(
            f"--case {spec}: expected NAME[+short][:TARGET[@SECONDS]], NAME in {list(trees)}, "
            f"TARGET in {TARGETS}"
        )
    return Case(trees[name], bool(plus), target or None, float(every) if every else 0.0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--tree", type=common.parse_tree, action="append", required=True)
    ap.add_argument(
        "--case", action="append", required=True, help="NAME[+short][:TARGET[@SECONDS]]"
    )
    ap.add_argument("--samba", action="store_true", help="a private Samba server per case")
    ap.add_argument("--samba-port", type=int, default=1501, help="port of the first case")
    ap.add_argument("--mount", action="append", default=[], help="without --samba: 1-2 dirs")
    ap.add_argument("--seconds", type=float, default=90.0, help="per case")
    ap.add_argument("--contenders", type=int, default=4)
    ap.add_argument("--hold-ms", type=float, default=1.0)
    ap.add_argument("--gap-ms", type=float, default=2.0)
    ap.add_argument("--acquire-timeout", type=float, default=10.0)
    ap.add_argument("--stall-seconds", type=float, default=1.0)
    ap.add_argument("--permanent", type=float, default=120.0)
    ap.add_argument("--grace", type=float, default=30.0, help="overrun allowed without a stall")
    ap.add_argument("--slow-ms", type=float, default=1000.0)
    ap.add_argument("--extra-lister", action="append", default=[], help="PATH (self-test)")
    ap.add_argument("--label", default="")
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--md-out", type=Path)
    args = ap.parse_args()
    trees = {t.name: t for t in args.tree}
    try:
        cases = [parse_case(spec, trees) for spec in args.case]
    except argparse.ArgumentTypeError as exc:
        ap.error(str(exc))
    if args.samba == bool(args.mount) or len(args.mount) > 2:
        ap.error("give either --samba or one or two --mount")
    if not Path("/proc/self/status").exists():
        ap.error("needs Linux /proc")
    backend: Samba | LocalDirs = (
        Samba(args.samba_port) if args.samba else LocalDirs([Path(m).resolve() for m in args.mount])
    )
    results: list[dict[str, Any]] = []
    for i, case in enumerate(cases):
        print(f"case {i + 1}/{len(cases)}: {case.name}, {args.seconds:g} s", flush=True)
        results.append(run_case(args, case, i, backend))
        r = results[-1]
        print(
            f"  {r.get('verdict', 'FAIL')}: {common.fmt(r.get('holds_per_s', 0.0))} holds/s, "
            f"{r.get('stall_count', 0)} stalls, longest {common.fmt(r.get('stall_longest_s', 0.0))} s",
            flush=True,
        )
    failed = [r for r in results if r.get("verdict") != "ok"]
    verdict = "FAIL" if failed else "no failure of the lock or the tool"
    md = report(args, results, verdict)
    data = {
        "tool": "layout_probe/smb_list_stress.py",
        "verdict": verdict,
        "results": results,
        "trees": [common.describe_tree(t) for t in args.tree],
        "environment": common.environment(),
    }
    common.write_outputs(args.json_out, args.md_out, data, md)
    print(md, flush=True)
    if isinstance(backend, LocalDirs):
        shutil.rmtree(backend.dirs[0], ignore_errors=True)
    # Children stuck in the kernel may never exit: do not wait for them.
    sys.stdout.flush()
    os._exit(1 if failed else 0)


if __name__ == "__main__":
    sys.exit(main())
