"""
Probe the file-system primitives that the lock layouts rely on, on Linux, macOS and Windows.

    python devtools/layout_probe/primitives.py DIR [--rounds 200] [--procs 6] [--json-out F]

Standard library only, and no xflock: it calls `rename`, `rmdir` and `open` directly. Every line
reads `VERDICT check: detail`. PASS and FAIL concern exclusion: two holders at once, or a held
lock destroyed. INFO is what this platform does where the protocol accepts either answer.
ERROR means the probe could not finish a check about exclusion, which then went untested. The
run fails only on FAIL or ERROR. `--self-test-broken-rename` replaces every rename by one that
removes its target first, to show that the checks catch a broken exclusion.

Layouts, as directory names (P is the lock directory of the container layout):

- container: `P/stage-<t>/` is renamed to `P/held`, within one directory.
- staging:   `P/staging/stage-<t>/` is renamed to `P/held`.
- sidecar:   today's `.L.locktmp/stage-<t>/` is renamed to `L`.

Checks: rename of a non-empty stage onto an absent, an empty and a non-empty target; many
processes racing one publish, round after round; rename and release while another process
has the stage, the owner file, or P open (as its working directory, or through a handle);
rmdir of P while it holds entries; and two facts for the design (a rename onto its own
ancestor, and whether a lock cycle changes the timestamps of the lock's parent).
"""

from __future__ import annotations

import argparse
import errno
import functools
import multiprocessing as mp
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, final

if TYPE_CHECKING:
    from multiprocessing.synchronize import Barrier

    from devtools.layout_probe import _common as common
else:  # Run as a script, with this directory first on sys.path.
    import _common as common

WIN = sys.platform == "win32"
MODES = ("container", "staging", "sidecar")
results: list[dict[str, str]] = []


def say(verdict: str, check: str, detail: str) -> None:
    results.append({"verdict": verdict, "check": check, "detail": detail})
    print(f"{verdict:4} {check}: {detail}", flush=True)


def err(exc: OSError) -> str:
    name = errno.errorcode.get(exc.errno or 0, str(exc.errno))
    winerror = getattr(exc, "winerror", None)
    return name + (f"/winerror {winerror}" if winerror else "")


def make_stage(path: Path, token: str) -> None:
    path.mkdir()
    (path / f"owner-{token}.json").write_text(f'{{"token": "{token}"}}\n', encoding="utf-8")


# `--self-test-broken-rename`: a rename that replaces any target, to show that the checks fail.
BROKEN = {"rename": False}


def try_rename(src: Path, dst: Path) -> OSError | None:
    try:
        if BROKEN["rename"] and dst.is_dir():
            shutil.rmtree(dst, ignore_errors=True)
        os.rename(src, dst)
    except OSError as exc:
        return exc
    return None


def names(path: Path) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError as exc:
        return [f"<{err(exc)}>"]


def layout(root: Path, mode: str) -> tuple[Path, Path]:
    """The directory that holds stages, and the publish target, of one lock in `root`."""
    if mode == "container":
        return root / "P", root / "P" / "held"
    if mode == "staging":
        return root / "P" / "staging", root / "P" / "held"
    return root / ".L.locktmp", root / "L"


def prepare(root: Path, mode: str) -> tuple[Path, Path]:
    stages, target = layout(root, mode)
    root.mkdir()
    stages.mkdir(parents=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    return stages, target


# ---- 1. Rename onto an absent, an empty and a non-empty target ----


def check_targets(base: Path, mode: str) -> None:
    root = base / f"targets-{mode}"
    stages, target = prepare(root, mode)
    make_stage(stages / "stage-1", "1")
    exc = try_rename(stages / "stage-1", target)
    if exc is not None:
        say("INFO", f"{mode}: publish onto absent target", f"refused {err(exc)}")
        return
    ok = names(target) == ["owner-1.json"]
    say(
        "PASS" if ok else "FAIL",
        f"{mode}: publish onto absent target",
        f"target has {names(target)}",
    )

    make_stage(stages / "stage-2", "2")
    exc = try_rename(stages / "stage-2", target)
    ok = (
        exc is not None
        and names(target) == ["owner-1.json"]
        and names(stages / "stage-2") == ["owner-2.json"]
    )
    say(
        "PASS" if ok else "FAIL",
        f"{mode}: publish onto non-empty target is refused and changes nothing",
        f"refused {err(exc)}" if exc else f"rename SUCCEEDED: target has {names(target)}",
    )
    if not ok:
        return

    (target / "owner-1.json").unlink()
    exc = try_rename(stages / "stage-2", target)
    if exc is None:
        ok = names(target) == ["owner-2.json"]
        say(
            "INFO" if ok else "FAIL",
            f"{mode}: publish onto empty target",
            f"replaced it (POSIX), target has {names(target)}",
        )
    else:
        ok = names(target) == [] and names(stages / "stage-2") == ["owner-2.json"]
        say(
            "INFO" if ok else "FAIL",
            f"{mode}: publish onto empty target",
            f"refused {err(exc)}: the protocol removes an empty target first",
        )


# ---- 2. Many processes racing one publish ----


def racer(
    mode: str, work: str, index: int, rounds: int, barrier: Barrier, out: Any, broken: bool
) -> None:
    BROKEN["rename"] = broken
    wins: list[int] = []
    odd: dict[str, int] = {}
    for r in range(rounds):
        stages, target = layout(Path(work) / f"r{r}", mode)
        barrier.wait()
        exc = try_rename(stages / f"stage-{index}", target)
        if exc is None:
            wins.append(r)
        elif exc.errno not in {errno.ENOTEMPTY, errno.EEXIST}:
            odd[err(exc)] = odd.get(err(exc), 0) + 1
    out.put((index, wins, odd))


def check_race(base: Path, mode: str, procs: int, rounds: int) -> None:
    work = base / f"race-{mode}"
    work.mkdir()
    for r in range(rounds):
        stages, _ = prepare(work / f"r{r}", mode)
        for i in range(procs):
            make_stage(stages / f"stage-{i}", str(i))
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(procs)
    out: Any = ctx.Queue()
    ps = [
        ctx.Process(target=racer, args=(mode, str(work), i, rounds, barrier, out, BROKEN["rename"]))
        for i in range(procs)
    ]
    t0 = time.perf_counter()
    for p in ps:
        p.start()
    got = [out.get(timeout=600) for _ in ps]
    for p in ps:
        p.join(timeout=60)
    seconds = time.perf_counter() - t0
    winners: dict[int, list[int]] = {}
    odd: dict[str, int] = {}
    for index, wins, odd_one in got:
        for r in wins:
            winners.setdefault(r, []).append(index)
        for k, v in odd_one.items():
            odd[k] = odd.get(k, 0) + v
    multiple = none = corrupt = 0
    for r in range(rounds):
        stages, target = layout(work / f"r{r}", mode)
        won = winners.get(r, [])
        if len(won) > 1:
            multiple += 1
            continue
        if not won:
            none += 1
            continue
        left = [n for n in names(stages) if n.startswith("stage-")]
        intact = all(names(stages / n) == [f"owner-{n[6:]}.json"] for n in left)
        if names(target) != [f"owner-{won[0]}.json"] or len(left) != procs - 1 or not intact:
            corrupt += 1
    ok = multiple == 0 and corrupt == 0
    say(
        "PASS" if ok else "FAIL",
        f"{mode}: {procs} processes race one publish",
        f"{rounds - multiple - none - corrupt}/{rounds} rounds with one winner, {multiple} with "
        f"several, {corrupt} with a wrong result, {none} with none; other errors {odd or 'none'}; "
        f"{seconds:.2f} s",
    )
    shutil.rmtree(work, ignore_errors=True)


# ---- 3. Rename and release while another process has something open ----

HOLDER = r"""
import os, sys
mode, path = sys.argv[1], sys.argv[2]
keep = None
if mode == "cwd":
    os.chdir(path)
elif mode == "handle":
    keep = os.scandir(path) if os.name == "nt" else os.open(path, os.O_RDONLY)
else:
    keep = open(path, "rb")
sys.stdout.write("ready\n")
sys.stdout.flush()
sys.stdin.read()
"""


@final
class Holder:
    """Another process that keeps `path` open: as its working directory, a handle, or a file."""

    def __init__(self, how: str, path: Path) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-c", HOLDER, how, str(path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if line.strip() != "ready":
            raise RuntimeError(f"holder of {path} did not start: {line!r}")

    def close(self) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        self.proc.wait(timeout=30)


def check_open(base: Path, mode: str) -> None:
    variants = [
        ("stage", "cwd"),
        ("stage", "handle"),
        ("owner file", "file"),
        ("P", "cwd"),
        ("P", "handle"),
    ]
    for what, how in variants:
        if mode == "sidecar" and what == "P":
            what = "sidecar"
        root = base / f"open-{mode}-{what.replace(' ', '-')}-{how}"
        stages, target = prepare(root, mode)
        stage = stages / "stage-1"
        make_stage(stage, "1")
        opened = {
            "stage": stage,
            "owner file": stage / "owner-1.json",
            "P": root / "P",
            "sidecar": stages,
        }[what]
        holder = Holder(how, opened)
        try:
            exc = try_rename(stage, target)
            if exc is None:
                ok = names(target) == ["owner-1.json"]
                verdict = "INFO" if ok else "FAIL"
                detail = f"publish ok, target has {names(target)}"
            else:
                ok = names(stage) == ["owner-1.json"] and not target.exists()
                verdict = "INFO" if ok else "FAIL"
                detail = f"publish refused {err(exc)}, stage {'intact' if ok else names(stage)}"
        finally:
            holder.close()
        the = what if what == "P" else f"the {what}"
        say(verdict, f"{mode}: publish while another process has {the} open ({how})", detail)


def check_release_while_open(base: Path, mode: str) -> None:
    """Release steps while another process has the published record or the target open."""
    for what, how in (("record", "file"), ("target", "cwd"), ("target", "handle")):
        root = base / f"release-{mode}-{what}-{how}"
        stages, target = prepare(root, mode)
        make_stage(stages / "stage-1", "1")
        if try_rename(stages / "stage-1", target) is not None:
            say("INFO", f"{mode}: release while {what} open ({how})", "could not publish")
            continue
        holder = Holder(how, target / "owner-1.json" if what == "record" else target)
        try:
            exc = try_rename(target / "owner-1.json", stages / "retire-1.json")
            detail = f"retire rename {err(exc) if exc else 'ok'}"
            if exc is None:
                try:
                    os.rmdir(target)
                    detail += ", rmdir ok"
                except OSError as e:
                    detail += f", rmdir {err(e)}"
        finally:
            holder.close()
        say("INFO", f"{mode}: release while another process has the {what} open ({how})", detail)


# ---- 4. rmdir of P while it holds entries ----


def check_rmdir_p(base: Path) -> None:
    cases: list[tuple[str, list[str]]] = [
        ("a held lock", ["held/", "held/owner-1.json"]),
        ("an empty held", ["held/"]),
        ("a waiting stage", ["stage-2/", "stage-2/owner-2.json"]),
        ("a release receipt", ["retire-3.json"]),
        ("a staging directory", ["staging/"]),
    ]
    for label, entries in cases:
        p = base / f"rmdir-{uuid.uuid4().hex[:6]}" / "P"
        p.mkdir(parents=True)
        for e in entries:
            if e.endswith("/"):
                (p / e[:-1]).mkdir()
            else:
                (p / e).write_text("x", encoding="utf-8")
        try:
            os.rmdir(p)
            say("FAIL", f"rmdir of P that holds {label}", "rmdir SUCCEEDED")
        except OSError as exc:
            ok = names(p) == sorted({e.split("/")[0].rstrip("/") for e in entries})
            say("PASS" if ok else "FAIL", f"rmdir of P that holds {label}", f"refused {err(exc)}")
    p = base / "rmdir-open" / "P"
    p.mkdir(parents=True)
    holder = Holder("cwd", p)
    try:
        os.rmdir(p)
        detail = "removed"
    except OSError as exc:
        detail = f"refused {err(exc)}"
    finally:
        holder.close()
    say("INFO", "rmdir of an empty P that another process has as working directory", detail)


# ---- 5. Two facts for the design ----


def check_facts(base: Path) -> None:
    lock = base / "ancestor" / "job.lock"
    (lock / "staging").mkdir(parents=True)
    make_stage(lock / "staging" / "stage-1", "1")
    exc = try_rename(lock / "staging" / "stage-1", lock)
    say(
        "PASS" if exc is not None else "FAIL",
        "a stage inside today's <lock> cannot be published onto <lock> (its own ancestor)",
        f"refused {err(exc)}" if exc else "rename SUCCEEDED",
    )

    def stamp(path: Path) -> tuple[int, int]:
        st = os.stat(path)
        return st.st_mtime_ns, st.st_ctime_ns

    changed: dict[str, bool] = {}
    for mode in MODES:
        parent = base / f"stamp-{mode}"
        stages, target = prepare(parent, mode)
        time.sleep(2.1)  # More than the 2 s timestamp resolution of FAT.
        before = stamp(parent)
        make_stage(stages / "stage-9", "9")
        os.rename(stages / "stage-9", target)
        os.rename(target / "owner-9.json", stages / "retire-9.json")
        os.rmdir(target)
        os.unlink(stages / "retire-9.json")
        changed[mode] = stamp(parent) != before
    say(
        "INFO",
        "a lock cycle changes the timestamps of the lock's parent",
        ", ".join(f"{m}: {'yes' if c else 'no'}" for m, c in changed.items()),
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("directory", type=Path)
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--procs", type=int, default=6)
    ap.add_argument("--label", default="")
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--md-out", type=Path)
    ap.add_argument(
        "--self-test-broken-rename",
        action="store_true",
        help="negative control: rename replaces any target, so the exclusion checks must fail",
    )
    args = ap.parse_args()
    BROKEN["rename"] = args.self_test_broken_rename
    base = Path(tempfile.mkdtemp(prefix="layout-prim-", dir=args.directory)).resolve()
    t0 = time.monotonic()
    checks: list[tuple[str, bool, Callable[[], None]]] = []
    for mode in MODES:
        checks.append((f"{mode}: targets", True, functools.partial(check_targets, base, mode)))
    for mode in MODES:
        race = functools.partial(check_race, base, mode, args.procs, args.rounds)
        checks.append((f"{mode}: race", True, race))
    for mode in MODES:
        checks.append((f"{mode}: open", False, functools.partial(check_open, base, mode)))
        release = functools.partial(check_release_while_open, base, mode)
        checks.append((f"{mode}: release while open", False, release))
    checks.append(("rmdir of P", True, functools.partial(check_rmdir_p, base)))
    checks.append(("facts", False, functools.partial(check_facts, base)))
    try:
        for name, exclusion, check in checks:
            try:
                check()
            except Exception as exc:  # noqa: BLE001 - reported; the remaining checks still run
                tb = " | ".join(traceback.format_exc().strip().splitlines()[-3:])
                # The probe could not finish a check: that fails the run only where the check
                # was about exclusion, since then exclusion went untested.
                say("ERROR" if exclusion else "INFO", name, f"probe stopped: {exc!r} [{tb}]")
    finally:
        shutil.rmtree(base, ignore_errors=True)
    failed = [r for r in results if r["verdict"] in {"FAIL", "ERROR"}]
    mi = common.mount_info(args.directory)
    where = args.label or f"{sys.platform} {mi.get('fstype', '')}".strip()
    md = "\n".join(
        [
            f"## File-system primitives: {where}: **{'FAIL' if failed else 'PASS'}**",
            "",
            f"- Directory `{args.directory}` ({mi.get('fstype', sys.platform)}), "
            f"{args.procs} racers x {args.rounds} rounds, {time.monotonic() - t0:.1f} s.",
            "- FAIL only where exclusion breaks (ERROR: such a check could not finish); INFO is a "
            "platform fact the protocol tolerates.",
            "",
            common.md_table(
                ["verdict", "check", "detail"],
                [[r["verdict"], r["check"], r["detail"]] for r in results],
            ),
            "",
        ]
    )
    data = {
        "tool": "layout_probe/primitives.py",
        "results": results,
        "directory": str(args.directory),
        "mount": mi,
        "environment": common.environment(),
    }
    common.write_outputs(args.json_out, args.md_out, data, md)
    print(f"RESULT {'FAIL' if failed else 'PASS'} ({len(failed)} failures)", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
