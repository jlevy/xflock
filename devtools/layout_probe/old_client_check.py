"""
One-time confirmation that the container layout and an older release refuse each other.

    uv run --project python --locked python devtools/layout_probe/old_client_check.py \\
        --old v0.2.0=/trees/v0.2.0 --new container=. --mount DIR [--mount DIR2]

`--old` is a release with today's layout (v0.2.0 or v0.1.1), `--new` the container layout; both
are `NAME=PATH` as in `bench.py`, and every client is its own interpreter. With two mounts, the
old client uses the second. Not a suite: it confirms the behaviour of rule 9 once per release.

(a) The old client holds the lock. Inspection by the new client must report `invalid` with
    reason `unsupported_format` and the documented text as detail. An acquire by the new client
    (timeout 30 s) must fail at once with `XfLockError` and exactly that text, and leave the
    directories as they were. The old holder must still hold and release normally. Then its
    record is put back, as after a crash of the old client: the new client must fail again, and
    must acquire once that file alone is deleted, as the text says.
(b) The new client holds the lock, first alone, then with a second new client waiting. An
    acquire by the old client (timeout 2 s) must not get the lock; its exact error is printed.
    The holder's record must stay, the holder must release normally, and the waiter must then
    acquire.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from devtools.layout_probe import _common as common
else:  # Run as a script, with this directory first on sys.path.
    import _common as common

WORKER = common.HERE / "_worker.py"
IMMEDIATE_S = 3.0


def expected_texts(lock: str, token: str) -> list[str]:
    """The documented error text; on Windows, either separator may precede the file names."""
    p = Path(lock)
    seps = list(dict.fromkeys(["/", os.sep]))
    return [
        f"lock {p} is held by xflock 0.2 or earlier ({p}{s1}owner-{token}.json names its "
        "process), and this version cannot share a lock with it: stop every program that uses "
        f"xflock 0.2 or earlier on this lock, delete {p}{s1}owner-{token}.json if it is still "
        "there, upgrade those programs to xflock 0.3 or later, and run this again"
        for s1 in seps
    ]


def names(path: Path) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except FileNotFoundError:
        return ["<absent>"]
    except OSError as exc:
        return [f"<{type(exc).__name__}>"]


def stages(lock: Path) -> list[str]:
    """Stages in the lock directory, or in its `staging/` (the staging variant)."""
    return [n for d in (lock, lock / "staging") for n in names(d) if n.startswith("stage-")]


class Check:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.failures: list[str] = []

    def note(self, text: str) -> None:
        self.lines.append(f"- {text}")
        print(text, flush=True)

    def expect(self, ok: bool, text: str) -> bool:
        self.note(("ok: " if ok else "FAIL: ") + text)
        if not ok:
            self.failures.append(text)
        return ok


def scenario_a(
    c: Check, old: common.Worker, new: common.Worker, lock_new: Path, lock_old: Path
) -> None:
    c.lines.append(f"\n### (a) {old.label} holds, the container version arrives\n")
    got = old.call({"op": "acquire", "lock": str(lock_old), "timeout": 10}, 60)
    if not c.expect(got["ok"], f"{old.label} acquires: {got.get('token') or got.get('message')}"):
        return
    token = str(got["token"])
    before = (names(lock_new), names(lock_new.parent))
    c.note(f"lock directory while {old.label} holds: {before[0]}; its parent: {before[1]}")
    info = new.call({"op": "inspect", "lock": str(lock_new)}, 60)
    lock_path = str(info.get("lock_path") or lock_new)
    texts = expected_texts(lock_path, token)
    c.expect(
        info.get("status") == "invalid" and info.get("reason") == "unsupported_format",
        f"inspection by the container version: status={info.get('status')} "
        f"reason={info.get('reason')}"
        + ("" if info["ok"] else f" raised {info['type']}: {info['message']}"),
    )
    c.expect(
        info.get("detail") in texts, f"its detail is the documented text: {info.get('detail')!r}"
    )
    got = new.call({"op": "acquire", "lock": str(lock_new), "timeout": 30}, 120)
    if got["ok"]:
        c.expect(False, f"the container version ACQUIRED while {old.label} holds ({got['token']})")
        new.call({"op": "release"}, 60)
    else:
        c.note(f"the container version raised {got['type']} after {got['elapsed_s']:.2f} s:")
        c.lines.append(f"\n  ```\n  {got['message']}\n  ```\n")
        print(got["message"], flush=True)
        c.expect(got["type"] == "XfLockError", f"the exception is XfLockError ({got['mro']})")
        c.expect(got["elapsed_s"] < IMMEDIATE_S, f"it failed at once ({got['elapsed_s']:.2f} s)")
        c.expect(got["message"] in texts, "the text is the documented one")
        if got["message"] not in texts:
            c.lines.append(f"\n  expected:\n  ```\n  {texts[0]}\n  ```\n")
    after = (names(lock_new), names(lock_new.parent))
    c.expect(after == before, f"the directories are unchanged: {after[0]}; {after[1]}")
    c.expect(f"owner-{token}.json" in after[0], f"the {old.label} record is still in place")
    record = lock_new / f"owner-{token}.json"
    content = record.read_bytes()
    rel = old.call({"op": "release"}, 60)
    c.expect(rel["ok"] and rel.get("released") is True, f"{old.label} releases normally: {rel}")
    lock_new.mkdir(exist_ok=True)
    record.write_bytes(content)
    got = new.call({"op": "acquire", "lock": str(lock_new), "timeout": 10}, 60)
    c.expect(not got["ok"], f"with a record left by a crash, it fails again: {got.get('type')}")
    record.unlink()
    c.note(f"cleanup as the text says: deleted {record.name}; left: {names(lock_new.parent)}")
    got = new.call({"op": "acquire", "lock": str(lock_new), "timeout": 10}, 60)
    if c.expect(got["ok"], f"the container version then acquires: {got.get('message', 'ok')}"):
        c.note(f"lock directory while held: {names(lock_new)}")
        rel = new.call({"op": "release"}, 60)
        c.expect(rel["ok"] and rel.get("released") is True, f"and releases: {rel}")


def scenario_b(
    c: Check,
    old: common.Worker,
    new: common.Worker,
    waiter: common.Worker | None,
    lock_new: Path,
    lock_old: Path,
) -> None:
    title = "with a waiter" if waiter else "alone"
    c.lines.append(f"\n### (b) the container version holds, {title}; {old.label} arrives\n")
    got = new.call({"op": "acquire", "lock": str(lock_new), "timeout": 10}, 60)
    if not c.expect(got["ok"], f"the container version acquires: {got.get('message', 'ok')}"):
        return
    record = f"owner-{got['token']}.json"
    if waiter is not None:
        waiter.send({"op": "acquire", "lock": str(lock_new), "timeout": 60})
        deadline = time.monotonic() + 15
        while not stages(lock_new) and time.monotonic() < deadline:
            time.sleep(0.05)
        c.expect(bool(stages(lock_new)), f"the waiter has staged: {stages(lock_new)}")
    before = (names(lock_new), names(lock_new / "held"))
    got = old.call({"op": "acquire", "lock": str(lock_old), "timeout": 2}, 120)
    if got["ok"]:
        c.expect(False, f"{old.label} ACQUIRED while the container version holds ({got['token']})")
        c.note(f"lock directory then: {names(lock_new)}; held: {names(lock_new / 'held')}")
        old.call({"op": "release"}, 60)
    else:
        c.expect(
            True,
            f"{old.label} did not get the lock; it raised {got['type']} "
            f"after {got['elapsed_s']:.2f} s:",
        )
        c.lines.append(f"\n  ```\n  {got['message']}\n  ```\n")
        print(got["message"], flush=True)
    after = (names(lock_new), names(lock_new / "held"))
    c.expect(record in after[1], f"the holder's record is still in held: {after[1]}")
    c.expect(after == before, f"{old.label} changed nothing: {after[0]}")
    rel = new.call({"op": "release"}, 60)
    c.expect(rel["ok"] and rel.get("released") is True, f"the holder releases normally: {rel}")
    if waiter is not None:
        got = waiter.read(90)
        if c.expect(got["ok"], f"the waiter then acquires: {got.get('message', 'ok')}"):
            rel = waiter.call({"op": "release"}, 60)
            c.expect(rel["ok"] and rel.get("released") is True, f"and releases: {rel}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--old", type=common.parse_tree, required=True, help="NAME=PATH, old release")
    ap.add_argument("--new", type=common.parse_tree, required=True, help="NAME=PATH, container")
    ap.add_argument("--mount", action="append", required=True, help="directory (1-2)")
    ap.add_argument("--label", default="")
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--md-out", type=Path)
    args = ap.parse_args()
    common.check_distinct_trees([args.old, args.new])
    if not 1 <= len(args.mount) <= 2:
        ap.error("give one or two --mount")
    mounts = [Path(m).resolve() for m in args.mount]
    dirs = common.make_run_dir(mounts, "layout-old")
    old = common.Worker(WORKER, [str(args.old.src)], args.old.name)
    new = common.Worker(WORKER, [str(args.new.src)], args.new.name)
    waiter = common.Worker(WORKER, [str(args.new.src)], f"{args.new.name}-waiter")
    c = Check()
    status = 1
    try:
        for w in (old, new, waiter):
            hello = w.call({"op": "hello"}, 60)
            c.note(f"{w.label}: xflock from {hello['xflock_file']}")
        for name in ("a", "b1", "b2"):
            (dirs[0] / name).mkdir()

        def at(d: Path, name: str) -> Path:
            return d / name / "job.lock"

        scenario_a(c, old, new, at(dirs[0], "a"), at(dirs[-1], "a"))
        scenario_b(c, old, new, None, at(dirs[0], "b1"), at(dirs[-1], "b1"))
        scenario_b(c, old, new, waiter, at(dirs[0], "b2"), at(dirs[-1], "b2"))
        status = 0 if not c.failures else 1
    except common.WorkerError as exc:
        c.failures.append(f"worker failed: {exc}")
        c.note(f"FAIL: worker failed: {exc}")
    finally:
        for w in (old, new, waiter):
            w.close()
    verdict = "PASS" if status == 0 else "FAIL"
    fstypes = ", ".join(f"`{m}` ({common.mount_info(m).get('fstype', '?')})" for m in mounts)
    md = "\n".join(
        [
            f"## {args.old.name} and the container layout: {args.label or fstypes}: **{verdict}**",
            "",
            f"Mounts: {fstypes}; {args.old.name} uses the last. "
            f"{args.old.name} from `{args.old.src}`, container from `{args.new.src}`.",
            *c.lines,
            "",
            *(["Failures:", "", *(f"- {f}" for f in c.failures), ""] if c.failures else []),
        ]
    )
    data: dict[str, Any] = {
        "tool": "layout_probe/old_client_check.py",
        "verdict": verdict,
        "failures": c.failures,
        "log": c.lines,
        "trees": [common.describe_tree(t) for t in (args.old, args.new)],
        "mounts": {str(m): common.mount_info(m) for m in mounts},
        "environment": common.environment(),
    }
    common.write_outputs(args.json_out, args.md_out, data, md)
    shutil.rmtree(dirs[0], ignore_errors=True)
    print(f"RESULT {verdict}", flush=True)
    return status


if __name__ == "__main__":
    sys.exit(main())
