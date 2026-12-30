"""
Look for lock operations that get stuck because one mount trusts a stale cached directory.

    uv run --project python --locked python devtools/netfs/stale_cache_fuzz.py [--seconds N] [--seed N] DIR_A DIR_B

DIR_A and DIR_B are the same directory seen through two mounts with separate client caches.
Each step runs one operation through one of them: lock and release, die while holding, die
halfway through acquiring or releasing, or just look. Steps never overlap, so the lock is
always free or held by a dead process, and every step must finish quickly.

This reaches states that concurrent stress rarely does. On Linux 7.0 it found the NFSv4
directory-delegation stall (strif-67ga) in under a minute.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import random
import sys
import time
import uuid
from pathlib import Path
from typing import Any, NoReturn

import xflock

STEPS = ["cycle", "cycle", "live", "live", "die", "die", "die-acquiring", "die-releasing", "look"]
CRASH_STEPS = frozenset({"die", "die-acquiring", "die-releasing"})
INJECTED_CRASH_EXIT_CODE = 42
TIMEOUT_S = 8.0


def look(directory: Path) -> None:
    """Fill this mount's cache: attributes, listings, and owner records."""
    for path in (directory, directory / "x", directory / "x" / "held"):
        with contextlib.suppress(OSError):
            os.lstat(path)
            for name in os.listdir(path):
                if name.startswith("owner-"):
                    (path / name).read_bytes()


def die(*_args: object, **_kwargs: object) -> NoReturn:
    os._exit(INJECTED_CRASH_EXIT_CODE)


def lock_step(step: str, directory: Path, mounts: list[Path]) -> str | None:
    """Run one lock operation. Return a problem, or None."""
    try:
        held = xflock.acquire_xflock(directory / "x", timeout=TIMEOUT_S, poll_interval=0.01)
        if step == "die":
            die()
        if step == "live":
            for mount in mounts * 3:
                look(mount / directory.name)
        if step == "die-releasing":
            os.unlink = die  # The first unlink follows the rename that gives up the lock.
        return None if held.release() else "release() returned False"
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"


def run_in_child(step: str, directory: Path, mounts: list[Path]) -> str | None:
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        exit_code = 0
        try:
            os.close(reader)
            if step == "die-acquiring":
                real_rename: Any = os.rename

                def die_on_publish_rename(src: Any, dst: Any, **kwargs: Any) -> None:
                    if os.path.basename(os.fsdecode(dst)) == "held":
                        die()
                    real_rename(src, dst, **kwargs)

                os.rename = die_on_publish_rename
            problem = lock_step(step, directory, mounts)
            payload = "OK" if problem is None else f"FAIL:{problem}"
            os.write(writer, payload.encode("utf-8"))
        except BaseException as exc:
            exit_code = 1
            with contextlib.suppress(OSError):
                os.write(writer, f"FAIL:{type(exc).__name__}: {exc}".encode())
        finally:
            with contextlib.suppress(OSError):
                os.close(writer)
            os._exit(exit_code)
    os.close(writer)
    with os.fdopen(reader, encoding="utf-8", errors="replace") as result:
        raw = result.read()
    _, status = os.waitpid(pid, 0)
    exited = os.WIFEXITED(status)
    code = os.WEXITSTATUS(status) if exited else None
    if raw.startswith("FAIL:"):
        return raw.removeprefix("FAIL:")
    if step in CRASH_STEPS:
        if code == INJECTED_CRASH_EXIT_CODE and not raw:
            return None
        if raw == "OK":
            return f"step {step!r} completed without triggering injected crash"
        return f"child failed unexpectedly during {step!r} (status={status}, output={raw!r})"
    if code == 0 and raw == "OK":
        return None
    return f"child failed unexpectedly during {step!r} (status={status}, output={raw!r})"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("dirs", nargs=2, type=Path, metavar="DIR")
    parser.add_argument("--seconds", type=float, default=30)
    parser.add_argument("--seed", type=int, default=random.randrange(10**6))
    args = parser.parse_args()
    mounts: list[Path] = args.dirs
    rng = random.Random(args.seed)
    deadline = time.monotonic() + args.seconds
    steps_run = 0
    print(f"seed={args.seed}", flush=True)
    while time.monotonic() < deadline:
        name = f"fuzz-{uuid.uuid4().hex[:8]}"
        (mounts[0] / name).mkdir()
        history: list[str] = []
        for _ in range(rng.randint(8, 30)):
            index, step = rng.randrange(2), rng.choice(STEPS)
            directory = mounts[index] / name
            history.append(f"{'AB'[index]}:{step}")
            steps_run += 1
            if step == "look":
                look(directory)
                continue
            # "live" runs here, so its old record names a process that is still running.
            run = lock_step if step == "live" else run_in_child
            if problem := run(step, directory, mounts):
                print(f"FAIL {name} after {' '.join(history)}\n  {problem}")
                return 1
    print(f"PASS steps={steps_run}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
