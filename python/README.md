# `xflock` (Python)

Zero-dependency, cross-platform, `flock`-free advisory directory mutex safe across local
disks, VM/container volumes, SMB, FAT/exFAT, and default-option NFSv3/v4.

## Installation

```shell
uv add xflock
# or:
pip install xflock
```

Requires Python 3.11 or newer.

## Usage

```python
import json
from pathlib import Path

from xflock import acquire_mkdir_lock, mkdir_lock

# Portable cross-process lock:
index_path = Path("state/index.json")
with mkdir_lock("state/index.lock", timeout=15.0, make_parents=True) as held:
    assert not held.released
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {"count": 0}
    data["count"] += 1
    index_path.write_text(json.dumps(data), encoding="utf-8")

# Split acquire/release with a bound MkdirLock handle (Git-style operator-only mode):
lock = acquire_mkdir_lock("state/index.lock", timeout=15.0, reclaim_dead=False)
try:
    data = json.loads(index_path.read_text(encoding="utf-8"))
    data["count"] += 1
    index_path.write_text(json.dumps(data), encoding="utf-8")
finally:
    lock.release()
```

## Public API

Top-level `xflock` exports:

- `mkdir_lock(lock_path, *, timeout=30.0, poll_interval=0.05, reclaim_dead=True, make_parents=False, fsync=True)`
- `acquire_mkdir_lock(...) -> MkdirLock`
- `release_mkdir_lock(lock_path, *, token: str) -> bool`
- `MkdirLock` (`lock_path`, `token`, `released`, `release()`)
- `LockTimeoutError` (`lock_path`, `holder_token`, `holder_state`)
- `LockLostError` (`lock_path`, `token`)
- `LockHolderState` (`Literal["running", "contended", "unknown", "dead", "invalid"]`)

For the full design rationale, normative wire contract, operational boundaries, and
network-filesystem QA runbook, see the
[xflock repository](https://github.com/jlevy/xflock) and
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/mkdir-lock-reference.md).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
