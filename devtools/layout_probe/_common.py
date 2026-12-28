"""
Shared helpers for the layout-probe tools. Standard library only.

The tools compare builds of the Python port that differ in their on-disk layout. A build is
given as `NAME=PATH`, where PATH is a checkout (with `python/src/xflock`) or a directory that
holds the `xflock` package itself. Every worker is its own interpreter, started with
`python -I -S` and the build's directory first on `sys.path`, so nothing installed in the
environment can stand in for the build under test.
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import os
import platform
import queue
import re
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, final

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Tree:
    """A build of the Python port: a name and the directory that holds its `xflock` package."""

    name: str
    src: Path


def parse_tree(spec: str) -> Tree:
    """Parse `NAME=PATH` into a `Tree`."""
    name, sep, raw = spec.partition("=")
    if not sep or not name or not raw:
        raise argparse.ArgumentTypeError(f"expected NAME=PATH, got {spec!r}")
    root = Path(raw).resolve()
    for candidate in (root / "python" / "src", root):
        if (candidate / "xflock" / "__init__.py").is_file():
            return Tree(name, candidate)
    raise argparse.ArgumentTypeError(f"{raw}: no xflock package in python/src or in the directory")


def check_distinct_trees(trees: list[Tree]) -> None:
    names = [t.name for t in trees]
    if len(set(names)) != len(names):
        raise SystemExit(f"error: tree names repeat: {names}")
    sources = [t.src for t in trees]
    if len(set(sources)) != len(sources):
        raise SystemExit(f"error: two trees use the same source directory: {sources}")


def describe_tree(tree: Tree) -> dict[str, Any]:
    """Name, source directory, and the git commit and dirty state where git can tell."""
    info: dict[str, Any] = {"name": tree.name, "src": str(tree.src)}
    try:
        head = subprocess.run(
            ["git", "-C", str(tree.src), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "-C", str(tree.src), "status", "--porcelain", "--", "."],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        ).stdout.strip()
        info["commit"] = head
        info["dirty"] = bool(dirty)
    except (OSError, subprocess.SubprocessError):
        pass
    return info


class WorkerError(RuntimeError):
    """A worker died, timed out, or reported an exception."""


@final
class Worker:
    """One interpreter that runs `script` and answers JSON lines on stdout."""

    def __init__(self, script: Path, args: list[str], label: str) -> None:
        self.label = label
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-S", str(script), *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            encoding="utf-8",
        )
        self._lines: queue.Queue[str | None] = queue.Queue()
        self.stderr_tail: collections.deque[str] = collections.deque(maxlen=30)
        assert self.proc.stdout is not None and self.proc.stderr is not None
        threading.Thread(target=self._pump, args=(self.proc.stdout, True), daemon=True).start()
        threading.Thread(target=self._pump, args=(self.proc.stderr, False), daemon=True).start()

    def _pump(self, stream: IO[str], is_stdout: bool) -> None:
        for line in stream:
            if is_stdout:
                self._lines.put(line)
            else:
                self.stderr_tail.append(line.rstrip("\n"))
        if is_stdout:
            self._lines.put(None)

    @property
    def pid(self) -> int:
        return self.proc.pid

    def send(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(message) + "\n")
            self.proc.stdin.flush()
        except OSError as exc:
            raise WorkerError(f"{self.label}: cannot send ({exc}); {self.tail()}") from exc

    def read(self, timeout: float) -> dict[str, Any]:
        try:
            line = self._lines.get(timeout=timeout)
        except queue.Empty:
            raise WorkerError(f"{self.label}: no answer within {timeout:.0f} s") from None
        if line is None:
            code = self.proc.poll()
            raise WorkerError(f"{self.label}: exited (code {code}); {self.tail()}")
        try:
            data = json.loads(line)
        except ValueError:
            raise WorkerError(f"{self.label}: not JSON: {line[:300]!r}") from None
        if not isinstance(data, dict):
            raise WorkerError(f"{self.label}: not a JSON object: {line[:300]!r}")
        answer: dict[str, Any] = dict(data)  # pyright: ignore[reportUnknownArgumentType]
        if "error" in answer:
            raise WorkerError(f"{self.label}: {answer['error']}")
        return answer

    def call(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        self.send(message)
        return self.read(timeout)

    def tail(self) -> str:
        return "stderr: " + (" | ".join(list(self.stderr_tail)[-8:]) or "(empty)")

    def close(self, timeout: float = 10.0) -> None:
        if self.proc.poll() is None:
            try:
                self.send({"op": "exit"})
                assert self.proc.stdin is not None
                self.proc.stdin.close()
            except (WorkerError, OSError):
                pass
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=timeout)


# ---- Statistics ----


def percentile(values: list[float], q: float) -> float:
    """Linear-interpolation percentile (as numpy's default); NaN for no values."""
    if not values:
        return math.nan
    ordered = sorted(values)
    k = (len(ordered) - 1) * q / 100.0
    lo = math.floor(k)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def median(values: list[float]) -> float:
    return percentile(values, 50.0)


@dataclass(frozen=True)
class Comparison:
    """How tree B compares with tree A on one metric, over rounds measured side by side."""

    metric: str
    a: str
    b: str
    a_median: float
    b_median: float
    a_range: tuple[float, float]
    b_range: tuple[float, float]
    ratio_median: float
    rounds: int
    rounds_b_better: int
    verdict: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "metric": self.metric,
            "a": self.a,
            "b": self.b,
            "a_median": self.a_median,
            "b_median": self.b_median,
            "a_range": list(self.a_range),
            "b_range": list(self.b_range),
            "ratio_median": self.ratio_median,
            "rounds": self.rounds,
            "rounds_b_better": self.rounds_b_better,
            "verdict": self.verdict,
        }


# With 5 rounds each, two equal distributions give disjoint ranges with probability 2/252.
MIN_ROUNDS_FOR_VERDICT = 5


def compare(
    metric: str,
    a_name: str,
    a_rounds: list[float],
    b_name: str,
    b_rounds: list[float],
    *,
    higher_is_better: bool,
    words: tuple[str, str] = ("faster", "slower"),
) -> Comparison:
    """
    Compare per-round values of B with those of A.

    The verdict names a winner only when the ranges (min to max over rounds) do not overlap,
    so a difference smaller than the round-to-round spread is reported as such. The per-round
    ratio B/A (rounds are measured side by side) is reported as well, with the number of
    rounds in which B was better, but it does not decide the verdict.
    """
    pairs = [
        (a, b)
        for a, b in zip(a_rounds, b_rounds, strict=True)
        if not (math.isnan(a) or math.isnan(b))
    ]
    av = [a for a, _ in pairs]
    bv = [b for _, b in pairs]
    ratios = [b / a for a, b in pairs if a > 0]
    better = sum(1 for a, b in pairs if (b > a if higher_is_better else b < a))
    if len(pairs) < MIN_ROUNDS_FOR_VERDICT:
        verdict = "too few rounds"
        a_range = b_range = (math.nan, math.nan)
    else:
        a_range = (min(av), max(av))
        b_range = (min(bv), max(bv))
        if a_range == b_range and a_range[0] == a_range[1]:
            verdict = "same"
        elif b_range[0] > a_range[1]:
            verdict = f"{b_name} {words[0] if higher_is_better else words[1]}"
        elif b_range[1] < a_range[0]:
            verdict = f"{b_name} {words[1] if higher_is_better else words[0]}"
        else:
            verdict = "within spread"
    return Comparison(
        metric=metric,
        a=a_name,
        b=b_name,
        a_median=median(av),
        b_median=median(bv),
        a_range=a_range,
        b_range=b_range,
        ratio_median=median(ratios),
        rounds=len(pairs),
        rounds_b_better=better,
        verdict=verdict,
    )


def fmt(value: float, digits: int = 3) -> str:
    """A short number: 3 decimals below 10, fewer above, no exponent for large values."""
    if math.isnan(value):
        return "n/a"
    if value != 0 and abs(value) < 10 ** -(digits - 1):
        return f"{value:.{digits - 1}e}"
    if abs(value) >= 100:
        return f"{value:.0f}"
    places = digits if abs(value) < 10 else digits - 1
    return f"{value:.{places}f}".rstrip("0").rstrip(".")


def fmt_range(values: list[float], digits: int = 3) -> str:
    """`median [min–max]` of per-round values."""
    clean = [v for v in values if not math.isnan(v)]
    if not clean:
        return "n/a"
    return f"{fmt(median(clean), digits)} [{fmt(min(clean), digits)}–{fmt(max(clean), digits)}]"


# ---- Overlap witness ----


def count_overlaps(
    intervals: list[tuple[float, float, int, str]],
) -> tuple[int, collections.Counter[str], list[str]]:
    """Overlapping intervals of distinct workers: count, by group pair, and a few examples."""
    ordered = sorted(intervals)
    overlaps = 0
    pairs: collections.Counter[str] = collections.Counter()
    examples: list[str] = []
    latest_leave = -math.inf
    latest: tuple[int, str] = (-1, "")
    t0 = ordered[0][0] if ordered else 0.0
    for enter, leave, worker, group in ordered:
        if enter < latest_leave and worker != latest[0]:
            overlaps += 1
            pairs["/".join(sorted((group, latest[1])))] += 1
            if len(examples) < 5:
                examples.append(
                    f"{group}#{worker} entered at {enter - t0:.4f} s while {latest[1]}#{latest[0]} "
                    f"held until {latest_leave - t0:.4f} s"
                )
        if leave > latest_leave:
            latest_leave = leave
            latest = (worker, group)
    return overlaps, pairs, examples


# ---- Mounts and kernel client counters (Linux) ----


def _unescape_mount_field(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def _longest_prefix_mount(path: Path, mountpoints: list[str]) -> str | None:
    real = os.path.realpath(path)
    best: str | None = None
    for mp in mountpoints:
        if real == mp or real.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) > len(best):
                best = mp
    return best


def mount_info(path: Path) -> dict[str, str]:
    """File system type, source and options of the mount that holds `path` (Linux only)."""
    try:
        text = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return {"platform": platform.platform()}
    rows: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        left, _, right = line.partition(" - ")
        fields = left.split()
        tail = right.split()
        if len(fields) < 6 or len(tail) < 2:
            continue
        mp = _unescape_mount_field(fields[4])
        rows[mp] = {
            "mountpoint": mp,
            "fstype": tail[0],
            "source": _unescape_mount_field(tail[1]),
            "options": fields[5] + ("," + tail[2] if len(tail) > 2 else ""),
        }
    best = _longest_prefix_mount(path, list(rows))
    return rows[best] if best is not None else {}


def _read_nfs_mountstats() -> dict[str, dict[str, int]]:
    """Per-op counts of each NFS mount, from /proc/self/mountstats, keyed by mountpoint."""
    try:
        text = Path("/proc/self/mountstats").read_text(encoding="utf-8")
    except OSError:
        return {}
    out: dict[str, dict[str, int]] = {}
    current: dict[str, int] | None = None
    in_ops = False
    for line in text.splitlines():
        if line.startswith("device "):
            m = re.match(r"device (\S+) mounted on (\S+) with fstype (\S+)", line)
            current = None
            in_ops = False
            if m and m.group(3).startswith("nfs"):
                current = {}
                out[_unescape_mount_field(m.group(2))] = current
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped == "per-op statistics":
            in_ops = True
            continue
        if in_ops:
            m = re.match(r"([A-Z_0-9]+):\s+(\d+)", stripped)
            if m:
                current[m.group(1)] = int(m.group(2))
    return out


def _read_cifs_stats() -> dict[str, dict[str, int]]:
    """Counters of each SMB tree connection, from /proc/fs/cifs/Stats, keyed by `N) share`."""
    try:
        text = Path("/proc/fs/cifs/Stats").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    out: dict[str, dict[str, int]] = {}
    current: dict[str, int] | None = None
    for line in text.splitlines():
        header = re.match(r"^(\d+\) \S.*)$", line)
        if header:
            current = {}
            out[header.group(1).strip()] = current
            continue
        if current is None:
            continue
        for m in re.finditer(r"([A-Za-z]+):\s+(\d+)", line):
            current[m.group(1)] = int(m.group(2))
    return out


Counters = dict[str, dict[str, dict[str, int]]]


def _calibrate_smb(directory: Path, rounds: int = 25) -> str | None:
    """The SMB tree connection that serves `directory`: the one whose `Creates` grow with ours."""
    before = _read_cifs_stats()
    probe = directory / f".probe-{uuid.uuid4().hex[:8]}"
    for _ in range(rounds):
        fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        os.close(fd)
        os.unlink(probe)
    after = _read_cifs_stats()
    grown = [
        (counters.get("Creates", 0) - before.get(key, {}).get("Creates", 0), key)
        for key, counters in after.items()
    ]
    grown.sort(reverse=True)
    if not grown or grown[0][0] < rounds or (len(grown) > 1 and grown[1][0] >= rounds):
        return None
    return grown[0][1]


class OpCounter:
    """
    Snapshots of client requests for each given directory: NFS per-op counts of its mount
    (/proc/self/mountstats), or SMB counters of its tree connection (/proc/fs/cifs/Stats).

    Counters are per mount, not per process, so a delta counts every process on that mount.
    """

    def __init__(self, dirs: list[Path]) -> None:
        nfs = _read_nfs_mountstats()
        self.nfs_mounts: dict[str, str] = {}
        self.smb_tcons: dict[str, str] = {}
        for directory in dirs:
            mp = _longest_prefix_mount(directory, list(nfs))
            if mp is not None:
                self.nfs_mounts[str(directory)] = mp
            elif mount_info(directory).get("fstype") in {"cifs", "smb3"} and _read_cifs_stats():
                tcon = _calibrate_smb(directory)
                if tcon is not None and tcon not in self.smb_tcons.values():
                    self.smb_tcons[str(directory)] = tcon

    @property
    def available(self) -> bool:
        return bool(self.nfs_mounts) or bool(self.smb_tcons)

    def describe(self) -> dict[str, str]:
        out = {d: f"nfs mountstats {mp}" for d, mp in self.nfs_mounts.items()}
        out.update({d: f"cifs Stats {tcon}" for d, tcon in self.smb_tcons.items()})
        return out

    def snapshot(self) -> Counters:
        snap: Counters = {"nfs": {}, "smb": {}}
        if self.nfs_mounts:
            stats = _read_nfs_mountstats()
            for directory, mp in self.nfs_mounts.items():
                snap["nfs"][directory] = dict(stats.get(mp, {}))
        if self.smb_tcons:
            stats = _read_cifs_stats()
            for directory, tcon in self.smb_tcons.items():
                snap["smb"][directory] = dict(stats.get(tcon, {}))
        return snap

    def delta(self, before: Counters, after: Counters) -> Counters:
        out: Counters = {"nfs": {}, "smb": {}}
        for kind in ("nfs", "smb"):
            for key, counters in after.get(kind, {}).items():
                old = before.get(kind, {}).get(key, {})
                out[kind][key] = {
                    k: v - old.get(k, 0) for k, v in counters.items() if v - old.get(k, 0)
                }
        return out


def ops_total(delta: Counters, directory: Path | None = None) -> float:
    """
    Client requests in a delta, for one directory's mount or for all: the sum of NFS per-op
    counts, or the SMB request count (`SMBs`). NaN where the kernel gives no counters.
    """
    total = 0
    found = False
    for kind, field in (("nfs", None), ("smb", "SMBs")):
        for key, counters in delta.get(kind, {}).items():
            if directory is not None and key != str(directory):
                continue
            found = True
            total += sum(counters.values()) if field is None else counters.get(field, 0)
    return float(total) if found else math.nan


def ops_breakdown(delta: Counters, per: float, directory: Path | None = None, top: int = 8) -> str:
    """The largest counters of a delta, divided by `per`, as `NAME 1.5, ...`."""
    merged: collections.Counter[str] = collections.Counter()
    for kind in ("nfs", "smb"):
        for key, counters in delta.get(kind, {}).items():
            if directory is None or key == str(directory):
                merged.update({k: v for k, v in counters.items() if k != "SMBs"})
    if not merged or per <= 0:
        return ""
    return ", ".join(f"{name} {count / per:.2g}" for name, count in merged.most_common(top))


# ---- Run directories and output ----


def make_run_dir(mounts: list[Path], prefix: str) -> list[Path]:
    """Create one run directory on the first mount and find it through every other mount."""
    name = f"{prefix}-{uuid.uuid4().hex[:10]}"
    first = mounts[0] / name
    first.mkdir()
    marker = first / "marker"
    marker.write_text(name, encoding="utf-8")
    dirs = [first]
    for mount in mounts[1:]:
        other = mount / name
        deadline = time.monotonic() + 10
        while True:
            try:
                if (other / "marker").read_text(encoding="utf-8") == name:
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise SystemExit(f"error: {mount} does not show {first}: the mounts differ")
            time.sleep(0.1)
        dirs.append(other)
    marker.unlink()
    return dirs


def environment() -> dict[str, Any]:
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "github_sha": os.environ.get("GITHUB_SHA"),
        "github_run": os.environ.get("GITHUB_RUN_ID"),
    }


def write_outputs(json_out: Path | None, md_out: Path | None, data: Any, markdown: str) -> None:
    """Write JSON and Markdown, and append the Markdown to the GitHub job summary if set."""
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(markdown, encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(markdown + "\n")


def md_table(header: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join(" --- " for _ in header) + "|"]
    lines += ["| " + " | ".join(cell.replace("|", "\\|") for cell in row) + " |" for row in rows]
    return "\n".join(lines)
