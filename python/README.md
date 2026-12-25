# `xflock` (Python)

Zero-dependency, cross-platform, `flock`-free advisory directory mutex safe across local
disks, VM/container volumes, SMB, FAT/exFAT, and default-option NFSv3/v4.

## Installation

There is no published release yet.
Until the first release, install from a commit of this repository that you have looked at,
because the branch can change (this needs Git, and builds the package on your machine):

```shell
uv add "git+https://github.com/jlevy/xflock@<commit-sha>#subdirectory=python"
# or:
pip install "git+https://github.com/jlevy/xflock@<commit-sha>#subdirectory=python"
```

<!-- Restore `uv add xflock` and `pip install xflock` here with the first release
(xf-01ll). -->

Requires Python 3.11 or newer.

## Usage

```python
import json
from pathlib import Path

from xflock import acquire_xflock, xflock

# Portable cross-process lock:
index_path = Path("state/index.json")
with xflock("state/index.lock", timeout=15.0, make_parents=True) as held:
    assert not held.released
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {"count": 0}
    data["count"] += 1
    index_path.write_text(json.dumps(data), encoding="utf-8")

# Split acquire/release with a bound XfLock handle (Git-style operator-only mode):
lock = acquire_xflock("state/index.lock", timeout=15.0, reclaim_dead=False)
try:
    data = json.loads(index_path.read_text(encoding="utf-8"))
    data["count"] += 1
    index_path.write_text(json.dumps(data), encoding="utf-8")
finally:
    lock.release()
```

## Public API

Top-level `xflock` exports:

- `xflock(lock_path, *, timeout=30.0, poll_interval=0.05, reclaim_dead=True, make_parents=False, fsync=True)`
- `acquire_xflock(...) -> XfLock`
- `release_xflock(lock_path, *, token: str) -> bool`
- `XfLock` (`lock_path`, `token`, `released`, `release()`)
- `LockTimeoutError` (`lock_path`, `holder_token`, `holder_state`)
- `LockLostError` (`lock_path`, `token`)
- `LockHolderState` (`Literal["running", "contended", "unknown", "dead", "invalid"]`)

For the full design rationale, operational boundaries, normative wire specification,
and implementation notes, see the [xflock repository](https://github.com/jlevy/xflock),
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md),
[wire specification](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md),
and [implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
