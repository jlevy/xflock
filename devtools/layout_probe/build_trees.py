"""
Build the comparison trees for the layout probe, as git worktrees of this repository.

    python devtools/layout_probe/build_trees.py --out DIR

Each tree is a detached worktree, checked out without line-ending conversion:

- `v0.2.0`: today's layout, the release v0.2.0, pinned by commit (checked against the tag).
- `v0.1.1`: the release 0.1.1 (tag `v0.1.1`), for `old_client_check.py`.
- `container-proto`: v0.2.0 plus `patches/container-proto.diff`, the container prototype.
- `staging`: `container-proto` plus `patches/staging-subdir.diff`, the same with `P/staging/`.
- `container-throttle`: this checkout plus `patches/smb-prune-throttle.diff`. On Linux SMB, all
  processes that use a lock share one throttle for pruning.

The container layout under test is this checkout itself; `container-proto` is the flat twin of
`staging`, so the two differ only in where the stages are. Prints `NAME=PATH` per tree, ready
for `--tree`. Rerunning with the same `--out` removes the old worktrees first.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
# Today's layout: the commit of v0.2.0, pinned so that results stay comparable.
V020_COMMIT = "4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb"
TREES: dict[str, tuple[str, list[str]]] = {
    "v0.2.0": (V020_COMMIT, []),
    "v0.1.1": ("v0.1.1", []),
    "container-proto": (V020_COMMIT, ["container-proto.diff"]),
    "container-throttle": ("HEAD", ["smb-prune-throttle.diff"]),
    "staging": (V020_COMMIT, ["container-proto.diff", "staging-subdir.diff"]),
}


def git(*args: str, cwd: Path = REPO) -> str:
    done = subprocess.run(
        ["git", "-c", "core.autocrlf=false", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed ({done.returncode}):\n{done.stderr}")
    return done.stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--out", type=Path, required=True, help="directory for the trees")
    ap.add_argument("--only", action="append", choices=sorted(TREES), help="build only these")
    args = ap.parse_args()
    out: Path = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    for name in args.only or list(TREES):
        rev, patches = TREES[name]
        dest = out / name
        if dest.exists():
            git("worktree", "remove", "--force", str(dest))
            shutil.rmtree(dest, ignore_errors=True)
        git("worktree", "prune")
        commit = git("rev-parse", "--verify", f"{rev}^{{commit}}")
        if name.startswith("v") and not patches:
            tagged = git("rev-parse", "--verify", f"{name}^{{commit}}")
            if tagged != commit:
                raise SystemExit(f"tag {name} is {tagged}, not the pinned {commit}")
        git("worktree", "add", "--detach", str(dest), commit)
        for patch in patches:
            # Read as text so that a checkout with CRLF line ends still applies cleanly.
            text = (HERE / "patches" / patch).read_text(encoding="utf-8").replace("\r\n", "\n")
            done = subprocess.run(
                ["git", "apply", "--whitespace=nowarn", "-"],
                cwd=dest,
                input=text.encode(),
                capture_output=True,
                check=False,
            )
            if done.returncode != 0:
                raise SystemExit(f"{patch} does not apply to {name}:\n{done.stderr.decode()}")
        if not (dest / "python" / "src" / "xflock" / "__init__.py").is_file():
            raise SystemExit(f"{dest} has no python/src/xflock")
        print(f"{name}={dest}", flush=True)
        print(f"  {commit[:12]}{' + ' + ' + '.join(patches) if patches else ''}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
