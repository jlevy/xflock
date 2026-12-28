# `xflock` (Python)

Zero-dependency, cross-platform, `flock`-free advisory directory mutex safe across local
disks (also in VMs and containers), SMB, FAT/exFAT, and default-option NFSv3/v4.

## Installation

```shell
uv add xflock
# or install the standalone CLI tool:
uv tool install xflock
# or run without installing:
uvx xflock --version
# or with pip:
pip install xflock
```

Requires Python 3.11 or newer.

## Command-Line Interface

The Python package installs the `xflock` console script (also runnable as `uvx xflock` or
`python -P -m xflock`; pass `-P` so files in the current directory cannot shadow stdlib
modules):

```shell
# Acquire a lock, run a command, and release on exit:
xflock run -p -w 15 state/index.lock -- ./update-index.sh

# Read-only inspection (text or structured xflock-cli/v1 JSON):
xflock inspect --json state/index.lock

# Safe ABA-proof operator release by exact token:
xflock release --token <TOKEN> state/index.lock
```

See the [CLI reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-cli.md) for
all flags, exit codes (`0`, `1`, `64`, `73`–`76`, `126`, `127`), signal forwarding, and
the self-re-exec Bash script pattern.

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

### Inspection, Error Handling, and Safe Lock Names

```python
import hashlib
import re

from xflock import (
    XfLockError,
    inspect_xflock,
    is_valid_lock_name,
    xflock,
)


def lock_name_for_key(key: str) -> str:
    """Map a bounded application key onto a collision-resistant XF-NAM-02 lock name."""
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", key).strip(".-")[:64] or "key"
    name = f"k_{stem}_{digest}.lock"
    assert is_valid_lock_name(name)
    return name


lock_path = f"state/{lock_name_for_key('worker/job:42')}"
try:
    with xflock(lock_path, timeout=5.0, make_parents=True):
        info = inspect_xflock(lock_path)
        assert info.status == "locked"
        assert info.holder_state == "running"
        assert info.owner is not None
except (XfLockError, OSError) as exc:
    raise SystemExit(f"Lock operation failed: {exc}") from exc
```

The last component of a lock path is its name: up to 128 ASCII letters, digits, `_`, `-`,
and `.`, not starting with `-`, not ending with `.` or `.locktmp`, and not a Windows device
name such as `NUL`. Check candidate names with `is_valid_lock_name()`.

## Public API

Top-level `xflock` exports:

- `xflock(lock_path, *, timeout=30.0, poll_interval=0.05, reclaim_dead=True, make_parents=False, fsync=True)`
- `acquire_xflock(...) -> XfLock`
- `release_xflock(lock_path, *, token: str) -> bool`
- `inspect_xflock(lock_path) -> LockInfo` (strictly read-only; never creates directories, modifies timestamps, or reclaims)
- `is_valid_lock_name(name: str) -> bool`
- `XfLock` (`lock_path`, `token`, `released`, `release()`)
- `XfLockError` (common base class for all protocol exceptions; carries `lock_path`)
- `LockTimeoutError(XfLockError)` (`lock_path`, `holder_token`, `holder_state`)
- `LockLostError(XfLockError)` (`lock_path`, `token`)
- `ForeignEntriesLeftoverError(XfLockError)` (`lock_path`, `token`, `entries`)
- `LockWrongProcessError(XfLockError)` (`lock_path`, `token`, `owner_pid`, `current_pid`)
- `LockInfo` (`lock_path`, `status`, `holder_state`, `invalid_reason`, `owner`, `token`, `record_token`, `foreign_entries`, `detail`)
- `LockOwner` (`format`, `token`, `host`, `pid`, `machine_id`, `boot_id`, `pidns`, `timens`, `start`)
- `LockHolderState` (`Literal["running", "contended", "unknown", "dead", "invalid"]`)
- `LockStatus` (`Literal["unlocked", "empty", "locked", "unlisted", "contended", "invalid"]`)
- `LockOwnerLiveness` (`Literal["running", "dead", "unknown"]`)
- `LockInvalidReason` (`Literal["foreign_entries", "unsupported_format", "unreadable_record", "multiple_owners", "not_a_lock"]`)

All protocol exceptions inherit directly from `XfLockError(Exception)` rather than
`RuntimeError` or `OSError`; catch `(XfLockError, OSError)` in teardown or retry code that
handles both protocol failures and filesystem errors.

## Known Limits

- **The lock directory stays:** the lock path is a directory that stays, empty, once the
  lock is unlocked. While the lock is held it contains `held/owner-<token>.json`, and waiters
  stage in it. Use a fixed set of lock names, not a new one for each job.
- **No sharing with xflock 0.2 or earlier:** those versions keep the record in the lock
  directory itself. Acquiring a lock that one of them holds fails at once with an
  `XfLockError` that says what to do: stop those programs, delete that record if it is still
  there, and upgrade them. Never delete the lock directory itself, as a program of this
  version may hold the lock by then. The hidden `.<name>.locktmp/` that those versions left
  beside the lock is no longer used, and can be deleted afterwards.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs`), `9p` (`v9fs`, including WSL2 `/mnt/c`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `ENOTSUP` as a best-effort guardrail; other platforms and unsupported
  mount types are not refused automatically. Local block-device disks and named volumes
  inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Linux SMB mounts:** The lock of a crashed holder stays held, and a timeout does not name
  the holder. An operator finds the token and releases the lock with `release_xflock`; see
  [Operator Recovery](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operator-recovery).
  The lock directory there also keeps an empty `.xflock` file, so that not every
  acquire has to list the directory: a listing while another client changes it can stall that client for
  5 to 9 seconds. To remove an unused lock, delete `.xflock` first, then the directory, and
  never delete a lock that may be in use.
- **Paths on Windows:** A path relative to a drive (`C:name`, `\name`), on a non-letter
  drive (`1:\name`), or naming a device (`\\.\C:\name`) is refused. Paths whose staged
  record exceeds `MAX_PATH` (260 characters) need Windows `LongPathsEnabled` or a `\\?\`
  path; see
  [Lock Paths on Windows](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md#lock-paths-on-windows)
  for cross-language path details.

See [Operational Boundaries](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operational-boundaries)
for all limits.

## References

For the full CLI contract, design rationale, operational boundaries, normative wire
specification, and implementation notes, see the
[xflock repository](https://github.com/jlevy/xflock),
[CLI reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-cli.md),
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md),
[wire specification](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md),
and [implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
