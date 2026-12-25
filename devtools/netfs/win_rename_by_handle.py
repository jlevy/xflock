"""
Show what a rename does on Windows while a second handle is open on the same directory.

    python devtools/netfs/win_rename_by_handle.py [--rounds 2000] DIR [DIR ...]

Each DIR is tested by itself. Give a directory on a local disk and, to test a server, a UNC
path to a share (`\\\\localhost\\share` is enough).

Why: a waiter prunes an expired `stage-<token>` by renaming it to `clean-<id>`. On Windows a
rename is two steps, an open and a rename through the handle, and the second step acts on the
directory that was opened, whatever its name is by then. If the owner publishes the stage
between the two steps (`rename(stage, lock)`), the pruner's rename moves the published lock
away, and the name is free while the owner still believes that it holds the lock.

The script prints one line for each of four checks:

1. `hole-steps`: a second handle is opened as `MoveFileExW` opens it (all three share modes),
   the owner publishes, then the rename goes through the handle. Shown if the lock is gone.
2. `hole-race`: two processes call `os.rename` on one stage at the same moment, many times.
   Counts the rounds in which both calls succeeded. For information: the gap is small.
3. `fix-steps`: the pruner opens the stage without `FILE_SHARE_DELETE`. Expected: while that
   handle is open, the owner's rename fails with a sharing violation; and while the owner's
   handle is open, the pruner's open fails with one.
4. `fix-race`: as 2, but the pruner renames through a handle opened without
   `FILE_SHARE_DELETE`. Expected: never two successes.

Exit status 1 if check 1 does not show the hole or if check 3 or 4 fails; else 0.
Diagnostic, not a test. `verify-windows-rename.yml` runs it.
"""

from __future__ import annotations

import argparse
import collections
import ctypes
import multiprocessing
import os
import shutil
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

DELETE = 0x0001_0000
SYNCHRONIZE = 0x0010_0000
SHARE_READ_WRITE = 0x1 | 0x2
SHARE_ALL = 0x1 | 0x2 | 0x4
OPEN_EXISTING = 3
FILE_FLAG_OPEN_REPARSE_POINT = 0x0020_0000
# Without this flag `CreateFileW` does not open a directory.
FILE_FLAG_BACKUP_SEMANTICS = 0x0200_0000
FILE_RENAME_INFO_CLASS = 3
ERROR_SHARING_VIOLATION = 32
# Each round of a race has this much time; both processes start it at the same moment.
SLOT_S = 0.003
NO_ANSWER = -2


def load_kernel32() -> Any:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise SystemExit("error: this script runs on Windows only")
    k32 = win_dll("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.SetFileInformationByHandle.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    k32.SetFileInformationByHandle.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    k32.GetVolumeInformationByHandleW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
    ]
    k32.GetVolumeInformationByHandleW.restype = ctypes.c_int
    return k32


def last_error(path: Path) -> OSError:
    """The last Win32 error as the `OSError` that Python would raise for it."""
    code: int = getattr(ctypes, "get_last_error", lambda: 0)()
    make: Any = getattr(ctypes, "WinError", None)
    error: OSError = make(code) if make is not None else OSError(code, "Win32 error")
    error.filename = str(path)
    return error


def open_dir(k32: Any, path: Path, share: int) -> int:
    """Open a directory for a rename. `share` says what other handles may do meanwhile."""
    handle = k32.CreateFileW(
        str(path),
        DELETE | SYNCHRONIZE,
        share,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if not handle or handle == ctypes.c_void_p(-1).value:
        raise last_error(path)
    return int(handle)


def rename_by_handle(k32: Any, handle: int, target: Path) -> None:
    """The second step of a rename: `FileRenameInfo` through the handle, no replacing."""
    name = str(target).encode("utf-16-le")
    # Through `Any`, as in `xflock._fs`: the type checker knows no layout for this structure.
    ct: Any = ctypes

    class FileRenameInfo(ct.Structure):
        _fields_: list[tuple[str, Any]] = [
            ("ReplaceIfExists", ct.c_uint32),
            ("RootDirectory", ct.c_void_p),
            ("FileNameLength", ct.c_uint32),
            ("FileName", ct.c_uint16 * (len(name) // 2 + 1)),
        ]

    info = FileRenameInfo()
    info.ReplaceIfExists = 0
    info.RootDirectory = None
    info.FileNameLength = len(name)
    ct.memmove(ct.addressof(info.FileName), name, len(name))
    if not k32.SetFileInformationByHandle(
        handle, FILE_RENAME_INFO_CLASS, ct.byref(info), ct.sizeof(info)
    ):
        raise last_error(target)


def rename_exclusive(k32: Any, source: Path, target: Path) -> None:
    """The fix: a rename whose handle does not share delete access with any other handle."""
    handle = open_dir(k32, source, SHARE_READ_WRITE)
    try:
        rename_by_handle(k32, handle, target)
    finally:
        k32.CloseHandle(handle)


def file_system_name(k32: Any, directory: Path) -> str:
    handle = open_dir(k32, directory, SHARE_ALL)
    try:
        name = ctypes.create_unicode_buffer(64)
        ok = k32.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, name, 64)
        return name.value if ok else "unknown"
    finally:
        k32.CloseHandle(handle)


def outcome(call: Callable[[], None]) -> str:
    """`ok`, or the kind of the error with its Win32 code."""
    try:
        call()
    except OSError as exc:
        return f"{type(exc).__name__}({getattr(exc, 'winerror', None)})"
    return "ok"


def make_stage(base: Path, name: str) -> Path:
    stage = base / name
    stage.mkdir()
    (stage / "owner-T.json").write_bytes(b"{}")
    return stage


def make_settled_stage(base: Path, name: str) -> Path:
    """A stage for a check in steps. Waits a moment, so that a virus scanner has let go of it."""
    stage = make_stage(base, name)
    time.sleep(0.3)
    return stage


def hole_steps(k32: Any, base: Path) -> bool:
    base.mkdir()
    stage, lock, clean = make_settled_stage(base, "stage-T"), base / "lock", base / "clean-X"
    pruner = open_dir(k32, stage, SHARE_ALL)
    try:
        owner = outcome(lambda: os.rename(stage, lock))
        moved = outcome(lambda: rename_by_handle(k32, pruner, clean))
    finally:
        k32.CloseHandle(pruner)
    shown = owner == "ok" and moved == "ok" and not lock.exists() and clean.exists()
    print(
        f"  hole-steps: owner's publish {owner}, then the pruner's rename through its handle "
        f"{moved}; now {sorted(os.listdir(base))}: "
        + ("the published lock was moved away" if shown else "NOT shown"),
        flush=True,
    )
    return shown


def fix_steps(k32: Any, base: Path) -> bool:
    base.mkdir()
    violation = f"PermissionError({ERROR_SHARING_VIOLATION})"

    # The pruner comes first.
    stage, lock, clean = make_settled_stage(base, "stage-A"), base / "lock-A", base / "clean-A"
    pruner = open_dir(k32, stage, SHARE_READ_WRITE)
    try:
        refused = outcome(lambda: os.rename(stage, lock))
        moved = outcome(lambda: rename_by_handle(k32, pruner, clean))
    finally:
        k32.CloseHandle(pruner)
    late = outcome(lambda: os.rename(stage, lock))
    first = (
        refused == violation
        and moved == "ok"
        and late.startswith("FileNotFoundError")
        and not lock.exists()
    )
    print(
        f"  fix-steps: pruner's handle open: owner's publish {refused}; pruner's rename "
        f"{moved}; owner's publish after that {late}"
    )

    # The owner comes first: its handle is the one that `MoveFileExW` opens.
    stage, lock, clean = make_settled_stage(base, "stage-B"), base / "lock-B", base / "clean-B"
    owner = open_dir(k32, stage, SHARE_ALL)
    try:
        refused = outcome(lambda: rename_exclusive(k32, stage, clean))
        published = outcome(lambda: rename_by_handle(k32, owner, lock))
    finally:
        k32.CloseHandle(owner)
    second = refused == violation and published == "ok" and lock.exists() and not clean.exists()
    print(
        f"  fix-steps: owner's handle open: pruner's rename {refused}; owner's publish "
        f"{published}; lock-B {'exists' if lock.exists() else 'is gone'}: "
        + ("the two exclude each other" if first and second else "NOT as expected"),
        flush=True,
    )
    return first and second


def race_worker(
    base: str, rounds: int, role: str, exclusive: bool, ready: Any, begin: Any, codes: Any
) -> None:
    """Rename `stage-<n>` at the moment of round n. Stores 0 or the Win32 error of each call."""
    k32 = load_kernel32() if exclusive else None
    with ready.get_lock():
        ready.value += 1
    while begin.value == 0.0:
        time.sleep(0.001)
    for number in range(rounds):
        stage = Path(base) / f"stage-{number}"
        target = Path(base) / f"{'lock' if role == 'owner' else 'clean'}-{number}"
        moment = begin.value + number * SLOT_S
        while time.perf_counter() < moment:
            pass
        try:
            if k32 is None:
                os.rename(stage, target)
            else:
                rename_exclusive(k32, stage, target)
            codes[number] = 0
        except OSError as exc:
            codes[number] = getattr(exc, "winerror", None) or -1


def race(base: Path, rounds: int, exclusive: bool) -> int:
    """
    Owner and pruner rename the same stage at the same moment, once per round. Returns the
    number of rounds in which both succeeded.
    """
    base.mkdir()
    for number in range(rounds):
        make_stage(base, f"stage-{number}")
    context = multiprocessing.get_context("spawn")
    ready, begin = context.Value("i", 0), context.Value("d", 0.0)
    codes = [context.Array("i", [NO_ANSWER] * rounds) for _ in range(2)]
    workers = [
        context.Process(
            target=race_worker,
            args=(str(base), rounds, role, exclusive and role == "pruner", ready, begin, answers),
        )
        for role, answers in zip(("owner", "pruner"), codes, strict=True)
    ]
    for process in workers:
        process.start()
    waited_since = time.monotonic()
    while ready.value < 2:
        if time.monotonic() - waited_since > 60 or any(not p.is_alive() for p in workers):
            for process in workers:
                process.kill()
            raise SystemExit("error: the processes of the race did not start")
        time.sleep(0.01)
    begin.value = time.perf_counter() + 0.05
    for process in workers:
        process.join()

    def word(code: int) -> str:
        return "ok" if code == 0 else "no answer" if code == NO_ANSWER else f"error {code}"

    results: collections.Counter[str] = collections.Counter()
    both = lost_locks = 0
    for number in range(rounds):
        owner, pruner = codes[0][number], codes[1][number]
        results[f"owner {word(owner)} / pruner {word(pruner)}"] += 1
        if owner == 0 and pruner == 0:
            both += 1
            lost_locks += not (base / f"lock-{number}").exists()
    counts = ", ".join(f"{count} x {kind}" for kind, count in sorted(results.items()))
    print(
        f"  {base.name}: {rounds} rounds: {counts}; both succeeded in {both}, "
        f"and the published lock was gone in {lost_locks} of them",
        flush=True,
    )
    if NO_ANSWER in codes[0][:] or NO_ANSWER in codes[1][:]:
        raise SystemExit("error: a process of the race ended early")
    return both


def check(k32: Any, directory: Path, rounds: int) -> bool:
    base = Path(os.path.abspath(directory)) / f"xf-rename-{uuid.uuid4().hex[:8]}"
    base.mkdir(parents=True)
    try:
        print(f"{directory} ({file_system_name(k32, base)}):", flush=True)
        # A check in steps is repeated if something else disturbed it, a virus scanner for one.
        shown = any(hole_steps(k32, base / f"hole-steps-{attempt}") for attempt in range(3))
        race(base / "hole-race", rounds, exclusive=False)
        excluded = any(fix_steps(k32, base / f"fix-steps-{attempt}") for attempt in range(3))
        both = race(base / "fix-race", rounds, exclusive=True)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return shown and excluded and both == 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--rounds", type=int, default=2000)
    parser.add_argument("dirs", nargs="+", type=Path)
    args = parser.parse_args()
    k32 = load_kernel32()
    print(f"Python {sys.version.split()[0]} on {sys.platform}, {os.cpu_count()} CPUs")
    as_expected = [check(k32, directory, args.rounds) for directory in args.dirs]
    return 0 if all(as_expected) else 1


if __name__ == "__main__":
    sys.exit(main())
