# `xflock` (Python)

Zero-dependency, cross-platform, `flock`-free advisory directory mutex safe across local
disks (also in VMs and containers), SMB, FAT/exFAT, and default-option NFSv3/v4.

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

The last component of a lock path is its name: up to 128 ASCII letters, digits, `_`, `-`,
and `.`, not starting with `-`, not ending with `.` or `.locktmp`, and not a Windows device
name such as `NUL`.

## Public API

Top-level `xflock` exports:

- `xflock(lock_path, *, timeout=30.0, poll_interval=0.05, reclaim_dead=True, make_parents=False, fsync=True)`
- `acquire_xflock(...) -> XfLock`
- `release_xflock(lock_path, *, token: str) -> bool`
- `XfLock` (`lock_path`, `token`, `released`, `release()`)
- `LockTimeoutError` (`lock_path`, `holder_token`, `holder_state`)
- `LockLostError` (`lock_path`, `token`)
- `ForeignEntriesLeftoverError` (`lock_path`, `entries`)
- `LockHolderState` (`Literal["running", "contended", "unknown", "dead", "invalid"]`)

## Known Limits

- **One hidden directory stays:** `.<name>.locktmp/` stays, empty, next to an unlocked lock.
  Use a fixed set of lock names, not a new one for each job.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs` in `v0.1`), `9p` (`v9fs`, including WSL2 `/mnt/c`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `ENOTSUP` as a best-effort guardrail; other platforms and unsupported
  mount types are not refused automatically. Local block-device disks and named volumes
  inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Linux SMB mounts:** The lock of a crashed holder stays held, and a timeout does not name
  the holder. An operator finds the token and releases the lock with `release_xflock`; see
  [Operator Recovery](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operator-recovery).
- **Paths on Windows:** A path relative to a drive (`C:name`, `\name`), on a non-letter
  drive (`1:\name`), or naming a device (`\\.\C:\name`) is refused. Paths whose staged
  record exceeds `MAX_PATH` (260 characters) need Windows `LongPathsEnabled` or a `\\?\`
  path; see
  [Lock Paths on Windows](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md#lock-paths-on-windows)
  for cross-language path details.

See [Operational Boundaries](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operational-boundaries)
for all limits.

## References

For the full design rationale, operational boundaries, normative wire specification,
and implementation notes, see the [xflock repository](https://github.com/jlevy/xflock),
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md),
[wire specification](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md),
and [implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
