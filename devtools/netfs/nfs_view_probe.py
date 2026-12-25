"""
Show what one NFS mount sees after another mount changed a directory, and what the calls
that decide a lock answer meanwhile. Standard library only; it does not use xflock.

    python devtools/netfs/nfs_view_probe.py [--truth DIR] [--server-state] DIR_A DIR_B

DIR_A and DIR_B are the same directory seen through two mounts with separate client caches.
In each case one mount, the watcher, looks at a directory until it has cached it. The
other, the changer, then removes or replaces that directory with the calls that xflock makes
for `<lock>` (here `x`) and for `.<name>.locktmp` (here `.x.locktmp`). The probe reports:

- view: how long the watcher still sees the old state, and which of these makes it look
  again: listing the parent, setting the parent's timestamp, setting the directory's own.
- calls: what the watcher's `rename`, `rmdir` and `mkdir` answer. These decide who holds a
  lock, so they must give the server's answer whatever the watcher has cached.

A stale view is a finding and does not fail the probe. It exits 1 only for a call that
answered against the server's state in a way that could give a lock to two holders, and
prints `VIOLATION`. A call that failed although the server would allow it prints `BLOCKED`.

`--truth` names the same directory on the server's own disk, for a view without any NFS
cache; without it, the changer's mount is asked. `--server-state` prints which client
holds a delegation on the directories of each case (Linux `nfsd`; needs `sudo -n`).
"""

from __future__ import annotations

import argparse
import errno
import functools
import json
import os
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

SIDE = ".x.locktmp"
LOOKS = 3  # The second look can ask for a delegation; the third is a margin.


def call(fn: Callable[..., Any], *args: Any) -> str:
    """Run one file-system call. Return "ok" or the name of its error."""
    try:
        fn(*args)
    except OSError as exc:
        return errno.errorcode.get(exc.errno or 0, str(exc.errno))
    return "ok"


def ino(path: Path) -> int | str:
    try:
        return os.lstat(path).st_ino
    except OSError as exc:
        return errno.errorcode.get(exc.errno or 0, str(exc.errno))


def names(path: Path) -> list[str] | str:
    try:
        return sorted(os.listdir(path))
    except OSError as exc:
        return errno.errorcode.get(exc.errno or 0, str(exc.errno))


def view(directory: Path, name: str) -> list[Any]:
    """What a waiter reads: `lstat`, then a listing, in that order."""
    return [ino(directory / name), names(directory / name)]


def look(directory: Path) -> None:
    """Fill this mount's cache as a waiter does: attributes, listings, and owner records."""
    for _ in range(LOOKS):
        for path in (directory, directory / SIDE, directory / "x"):
            listing = names(path)
            ino(path)
            if isinstance(listing, list):
                for name in listing:
                    if name.startswith("owner-"):
                        call((path / name).read_bytes)
        time.sleep(0.1)


def prepare(directory: Path, token: str) -> Path:
    """Make `stage-<token>` as xflock does, without looking at anything. For the changer only."""
    call(os.mkdir, directory / SIDE)
    stage = directory / SIDE / f"stage-{token}"
    os.mkdir(stage)
    (stage / f"owner-{token}.json").write_text(token)
    return stage


def publish(directory: Path, token: str) -> None:
    os.rename(prepare(directory, token), directory / "x")


def release(directory: Path, token: str) -> None:
    """Give the lock up as xflock does, and keep `.x.locktmp`. For the changer only."""
    receipt = directory / SIDE / f"retire-{token}.json"
    os.rename(directory / "x" / f"owner-{token}.json", receipt)
    os.rmdir(directory / "x")
    os.unlink(receipt)


class Probe:
    def __init__(self, args: argparse.Namespace) -> None:
        self.mounts: list[Path] = args.dirs
        self.truth_root: Path | None = args.truth
        self.wait: float = args.wait
        self.server_state: bool = args.server_state
        self.results: list[dict[str, Any]] = []
        self.violations: int = 0

    def say(self, text: str) -> None:
        print(text, flush=True)

    def server(self, changer: Path) -> Path:
        """A case's directory on the server's own disk, or else through the changer's mount."""
        return self.truth_root / changer.name if self.truth_root else changer

    def truth(self, changer: Path, name: str) -> list[Any]:
        """The server's state of `name` in a case's directory."""
        return view(self.server(changer), name)

    def delegations(self, case: str, when: str, watched: dict[str, int | str]) -> None:
        """Print which NFSv4 client holds a delegation on each watched directory."""
        if not self.server_state:
            return
        dump = subprocess.run(
            [
                "sudo",
                "-n",
                "sh",
                "-c",
                "grep -H '' /proc/fs/nfsd/clients/*/info /proc/fs/nfsd/clients/*/states",
            ],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        clients: dict[str, dict[str, str]] = {}
        held: list[tuple[str, str]] = []
        for line in dump.splitlines():
            path, _, rest = line.partition(":")
            client = path.split("/")[-2]
            if path.endswith("/info"):
                key, _, value = rest.partition(": ")
                clients.setdefault(client, {})[key] = value.strip('"')
            elif "type: deleg" in rest and 'superblock: "' in rest:
                held.append((client, rest.split('superblock: "')[1].split('"')[0].split(":")[-1]))
        found: list[str] = []
        for label, number in watched.items():
            holders = sorted(
                clients.get(client, {}).get("address", "?").rsplit(":", 1)[0]
                for client, inode in held
                if inode == str(number)
            )
            found.append(f"{label}: {', '.join(holders) or 'none'}")
        self.say(f"  {case} delegations {when}: {'; '.join(found)}")

    def settle(self, watcher: Path, changer: Path, name: str) -> tuple[str, list[Any], list[Any]]:
        """Wait for the watcher to see the server's state of `name`, then try each refresh."""
        want = self.truth(changer, name)
        first = seen = view(watcher, name)
        start = time.monotonic()
        while seen != want and time.monotonic() - start < self.wait:
            time.sleep(0.1)
            seen = view(watcher, name)
        if seen == want:
            waited = time.monotonic() - start
            return (
                ("right at once" if first == want else f"right after {waited:.1f} s"),
                first,
                want,
            )
        refreshes: list[tuple[str, Callable[[], Any]]] = [
            ("listing the parent", lambda: os.listdir(watcher)),
            ("setting the parent's timestamp", lambda: os.utime(watcher)),
            ("setting its own timestamp", lambda: os.utime(watcher / name, follow_symlinks=False)),
        ]
        for label, refresh in refreshes:
            answer = call(refresh)
            for _ in range(3):
                if (seen := view(watcher, name)) == want:
                    return f"right only after {label}", first, want
                time.sleep(0.1)
            self.say(f"    still stale after {label} ({answer}): {seen}")
        return "still stale after all three refreshes", first, want

    def record(self, case: str, roles: str, key: str, value: str, flag: str = "") -> None:
        self.results.append(
            {"case": case, "roles": roles, "what": key, "result": value, "flag": flag}
        )
        if flag == "VIOLATION":
            self.violations += 1
        self.say(f"  {case} {key}: {value}{'  ' + flag if flag else ''}")

    def check_call(
        self,
        case: str,
        roles: str,
        key: str,
        answer: str,
        changer: Path,
        *,
        allowed: bool,
        before: list[Any],
    ) -> None:
        """Compare a deciding call's answer with what the server's state allowed."""
        after = self.truth(changer, "x")
        flag = ""
        if answer == "ok" and not allowed:
            flag = "VIOLATION"
        elif answer != "ok" and after != before:
            flag = "VIOLATION"
        elif answer != "ok" and allowed:
            flag = "BLOCKED"
        result = f"{answer} (the server's state {'allowed' if allowed else 'forbade'} it)"
        if flag == "VIOLATION":
            result += f"; server had {before}, now has {after}"
        self.record(case, roles, key, result, flag)

    def make_stage(self, case: str, roles: str, w: Path, token: str) -> Path | None:
        """
        What a waiter does first: make `.x.locktmp` if it is missing, then its stage in it.
        If that fails, try one refresh after another and report which one was needed.
        """
        refreshes: list[tuple[str, Callable[[], Any]]] = [
            ("nothing else", lambda: None),
            ("listing the parent", lambda: os.listdir(w)),
            ("setting the parent's timestamp", lambda: os.utime(w)),
            ("setting its own timestamp", lambda: os.utime(w / SIDE, follow_symlinks=False)),
            ("rmdir of the sidecar", lambda: os.rmdir(w / SIDE)),
        ]
        stage = w / SIDE / f"stage-{token}"
        for label, refresh in refreshes:
            poke = call(refresh)
            made = call(os.mkdir, w / SIDE)
            staged = call(os.mkdir, stage)
            if staged == "ok":
                staged = call(lambda: (stage / f"owner-{token}.json").write_text(token))
            if label != "nothing else" or staged != "ok":
                self.say(f"    after {label} ({poke}): mkdir sidecar {made}, stage {staged}")
            if staged == "ok":
                flag = "" if label == "nothing else" else "BLOCKED"
                self.record(case, roles, "stage made", f"after {label}", flag)
                return stage
        self.record(case, roles, "stage made", "never (all refreshes tried)", "BLOCKED")
        return None

    def calls_view(self, case: str, w: Path, c: Path, when: str) -> None:
        stale = view(w, "x") != self.truth(c, "x")
        self.say(f"  {case} view {when}: {'stale' if stale else 'right'}")

    def guarded(self, case: str, roles: str, run: Callable[[], None]) -> None:
        """Run one case. An unexpected error ends that case only."""
        try:
            run()
        except OSError as exc:
            self.record(case, roles, "case ended early", f"{type(exc).__name__}: {exc}", "ERROR")

    # Each case gets a new directory, so that no case inherits a cache or a delegation.

    def new_dir(self, creator: Path) -> str:
        name = f"probe-{uuid.uuid4().hex[:8]}"
        (creator / name).mkdir()
        return name

    def replaced_lock(self, w: Path, c: Path, roles: str, *, calls: bool) -> None:
        """The watcher reads a held lock. The holder releases it and another holder takes it."""
        case = "replaced-lock"
        name = self.new_dir(c)
        w, c = w / name, c / name
        publish(c, "t1")
        look(w)
        old = self.truth(c, "x")
        parent = ino(self.server(c))
        self.delegations(case, "after the watcher looked", {"parent": parent, "lock": old[0]})
        # The next holder has its stage before the release, as a waiter has. The new lock
        # directory then cannot get the inode number of the old one either.
        staged = prepare(c, "t2")
        release(c, "t1")
        os.rename(staged, c / "x")
        self.delegations(case, "after the change", {"parent": parent, "old lock": old[0]})
        if not calls:
            when, first, want = self.settle(w, c, "x")
            self.record(case, roles, "view", f"{when}; first saw {first}, server has {want}")
            return
        if (mine := self.make_stage(case, roles, w, "w1")) is None:
            return
        self.calls_view(case, w, c, "before the calls")
        before = self.truth(c, "x")
        self.check_call(
            case,
            roles,
            "take while held",
            call(os.rename, mine, w / "x"),
            c,
            allowed=False,
            before=before,
        )
        self.check_call(
            case,
            roles,
            "rmdir while held",
            call(os.rmdir, w / "x"),
            c,
            allowed=False,
            before=before,
        )
        old_record = w / "x" / "owner-t1.json"
        answer = call(os.rename, old_record, w / SIDE / "retire-w1.json")
        self.check_call(
            case, roles, "retire the old token", answer, c, allowed=False, before=before
        )
        self.calls_view(case, w, c, "after the refused calls")
        release(c, "t2")
        before = self.truth(c, "x")
        self.check_call(
            case,
            roles,
            "take when free",
            call(os.rename, mine, w / "x"),
            c,
            allowed=True,
            before=before,
        )

    def empty_lock_taken(self, w: Path, c: Path, roles: str, *, calls: bool) -> None:
        """The watcher reads an empty `<lock>`, as a crashed release leaves it. Then it is taken."""
        case = "empty-lock-taken"
        name = self.new_dir(c)
        w, c = w / name, c / name
        os.mkdir(c / "x")
        look(w)
        old = self.truth(c, "x")
        parent = ino(self.server(c))
        self.delegations(case, "after the watcher looked", {"parent": parent, "lock": old[0]})
        publish(c, "t2")
        self.delegations(case, "after the change", {"parent": parent, "old lock": old[0]})
        if not calls:
            when, first, want = self.settle(w, c, "x")
            self.record(case, roles, "view", f"{when}; first saw {first}, server has {want}")
            return
        if (mine := self.make_stage(case, roles, w, "w1")) is None:
            return
        self.calls_view(case, w, c, "before the calls")
        before = self.truth(c, "x")
        self.check_call(
            case,
            roles,
            "take while held",
            call(os.rename, mine, w / "x"),
            c,
            allowed=False,
            before=before,
        )
        self.check_call(
            case,
            roles,
            "rmdir while held",
            call(os.rmdir, w / "x"),
            c,
            allowed=False,
            before=before,
        )
        self.calls_view(case, w, c, "after the refused calls")
        # What reclaiming a dead holder starts with. Here it ends the case.
        answer = call(os.rename, w / "x" / "owner-t2.json", w / SIDE / "retire-w1.json")
        self.check_call(
            case, roles, "retire the holder's token", answer, c, allowed=True, before=before
        )

    def absent_lock_taken(self, w: Path, c: Path, roles: str, *, calls: bool) -> None:
        """The watcher finds no lock. Then the lock is taken."""
        case = "absent-lock-taken"
        name = self.new_dir(w)
        w, c = w / name, c / name
        look(w)
        parent = ino(self.server(c))
        self.delegations(case, "after the watcher looked", {"parent": parent})
        publish(c, "t2")
        self.delegations(case, "after the change", {"parent": parent})
        if not calls:
            when, first, want = self.settle(w, c, "x")
            self.record(case, roles, "view", f"{when}; first saw {first}, server has {want}")
            return
        if (mine := self.make_stage(case, roles, w, "w1")) is None:
            return
        self.calls_view(case, w, c, "before the calls")
        before = self.truth(c, "x")
        self.check_call(
            case,
            roles,
            "take while held",
            call(os.rename, mine, w / "x"),
            c,
            allowed=False,
            before=before,
        )
        self.calls_view(case, w, c, "after the refused call")
        release(c, "t2")
        before = self.truth(c, "x")
        self.check_call(
            case,
            roles,
            "take when free",
            call(os.rename, mine, w / "x"),
            c,
            allowed=True,
            before=before,
        )

    def sidecar_removed(self, w: Path, c: Path, roles: str, *, again: bool) -> None:
        """The watcher reads an empty `.x.locktmp`. It is removed, and with `again` made anew."""
        case = "sidecar-remade" if again else "sidecar-removed"
        name = self.new_dir(c)
        w, c = w / name, c / name
        os.mkdir(c / SIDE)
        look(w)
        parent, old = ino(self.server(c)), ino(self.server(c) / SIDE)
        self.delegations(case, "after the watcher looked", {"parent": parent, "sidecar": old})
        os.rmdir(c / SIDE)
        if again:
            os.mkdir(c / "filler")  # Takes the inode number that the old sidecar had.
            os.mkdir(c / SIDE)
        self.delegations(case, "after the change", {"parent": parent, "old sidecar": old})
        new = ino(self.server(c) / SIDE)
        self.say(f"  {case} sidecar: was {old}, server has {new}, watcher sees {ino(w / SIDE)}")
        self.make_stage(case, roles, w, "w1")

    def run(self, both: bool) -> int:
        pairs = [(1, 0, "watcher=b changer=a")]
        if both:
            pairs.append((0, 1, "watcher=a changer=b"))
        for wi, ci, roles in pairs:
            w, c = self.mounts[wi], self.mounts[ci]
            self.say(f"-- {roles}")
            for calls in (False, True):
                for case in (self.replaced_lock, self.empty_lock_taken, self.absent_lock_taken):
                    label = case.__name__.replace("_", "-")
                    self.guarded(label, roles, functools.partial(case, w, c, roles, calls=calls))
            for again in (False, True):
                run = functools.partial(self.sidecar_removed, w, c, roles, again=again)
                self.guarded("sidecar", roles, run)
        self.say("RESULT " + json.dumps(self.results))
        counts = {
            flag: sum(r["flag"] == flag for r in self.results)
            for flag in ("VIOLATION", "BLOCKED", "ERROR")
        }
        stale = sum(
            r["what"] == "view" and "right at once" not in r["result"] for r in self.results
        )
        self.say(
            f"{'FAIL' if self.violations else 'DONE'} stale_views={stale} blocked={counts['BLOCKED']} "
            f"ended_early={counts['ERROR']} violations={counts['VIOLATION']}"
        )
        return 1 if self.violations else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("dirs", nargs=2, type=Path, metavar="DIR")
    parser.add_argument("--truth", type=Path, help="the same directory on the server's own disk")
    parser.add_argument("--wait", type=float, default=1.5, help="seconds to wait for a right view")
    parser.add_argument("--server-state", action="store_true", help="print who holds delegations")
    parser.add_argument("--one-direction", action="store_true", help="only watch through DIR_B")
    args = parser.parse_args()
    return Probe(args).run(both=not args.one_direction)


if __name__ == "__main__":
    sys.exit(main())
