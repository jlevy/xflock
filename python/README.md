# `xflock` (Python)

Zero-dependency, cross-platform, `flock`-free advisory directory mutex safe across local
disks (also in VMs and containers), Windows and Linux SMB, FAT/exFAT, and default-option
NFSv3/v4 (macOS SMB `smbfs` is unsupported).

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
xflock run -p -w 15 state/example.lock -- ./update-state.sh

# Read-only inspection (text or structured xflock-cli/v1 JSON):
xflock inspect --json state/example.lock

# Safe ABA-proof operator release by exact token:
xflock release --token <TOKEN> state/example.lock

# Safe offline cleanup of an idle lock container:
xflock clean state/example.lock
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
counter_path = Path("state/counter.json")
with xflock("state/example.lock", timeout=15.0, make_parents=True) as held:
    assert not held.released
    try:
        data = json.loads(counter_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {"count": 0}
    data["count"] += 1
    counter_path.write_text(json.dumps(data), encoding="utf-8")

# Split acquire/release with context-managed XfLock (map LockTimeoutError only on acquire)
# and a server-validated pre-publish ownership check (`assert_owned()`):
lock = acquire_xflock("state/example.lock", timeout=15.0, reclaim_dead=False, private=True)
with lock:
    data = json.loads(counter_path.read_text(encoding="utf-8"))
    data["count"] += 1
    lock.assert_owned()
    counter_path.write_text(json.dumps(data), encoding="utf-8")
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
and `.`, not starting with `-`, not ending with `.`, and not a Windows device name such as
`NUL`. Check candidate names with `is_valid_lock_name()`.

## Public API

Top-level `xflock` exports:

- `xflock(lock_path, *, timeout=30.0, poll_interval=0.05, reclaim_dead=True, make_parents=False, fsync=True, private=False, on_foreign_entries="raise", cancel_event=None, on_contention=None)`
  (`timeout=None` waits indefinitely; use `poll_interval` of `0.25`–`1.0` for long-wait NFS locks)
- `acquire_xflock(..., private=False, cancel_event=None, on_contention=None) -> XfLock`
- `release_xflock(lock_path, *, token: str) -> bool`
- `clean_xflock(lock_path) -> bool` (offline removal of an idle `f02` container)
- `inspect_xflock(lock_path) -> LockInfo` (strictly read-only; never creates containers, modifies timestamps, or reclaims)
- `is_valid_lock_name(name: str) -> bool`
- `format_release_command(lock_path, *, token: str) -> str`
- `XfLock` (`lock_path`, `token`, `released`, `is_acquiring_process()`, `assert_owned()`, `release(on_foreign_entries="raise")`, `release_command()`, context manager `with lease:`)
- `XfLockError` (common base class for all protocol exceptions; carries `lock_path`)
- `LockNameError(XfLockError, ValueError)` (`lock_path`; raised on `XF-NAM-02`/`XF-NAM-04` invalid lock names/paths)
- `LockTimeoutError(XfLockError)` (`lock_path`, `holder_token`, `holder_state`, `holder_owner`)
- `LockLostError(XfLockError)` (`lock_path`, `token`)
- `ForeignEntriesLeftoverError(XfLockError)` (`lock_path`, `token`, `entries`)
- `LockWrongProcessError(XfLockError)` (`lock_path`, `token`, `owner_pid`, `current_pid`)
- `InvalidLockContainerError(XfLockError)` (`lock_path`, `reason`, `record_token`, `entries`)
- `LockCancelledError(XfLockError)` (`lock_path`)
- `LockInfo` (`lock_path`, `status`, `holder_state`, `invalid_reason`, `owner`, `token`, `record_token`, `foreign_entries`, `detail`, `release_command()`)
- `LockOwner` (`format`, `token`, `host`, `pid`, `machine_id`, `boot_id`, `pidns`, `timens`, `start`)
- `ForeignEntriesPolicy` (`Literal["raise", "warn"]`)
- `LockHolderState` (`Literal["running", "contended", "unknown", "dead", "invalid"]`)
- `LockStatus` (`Literal["unlocked", "empty", "locked", "unlisted", "contended", "invalid"]`)
- `LockOwnerLiveness` (`Literal["running", "dead", "unknown"]`)
- `LockInvalidReason` (`Literal["foreign_entries", "unsupported_format", "unreadable_record", "multiple_owners", "not_a_lock", "legacy_f01_lock"]`)
- `LockContainerInvalidReason` (`Literal["legacy_f01_lock", "not_a_lock", "not_empty"]`)

All protocol exceptions inherit directly from `XfLockError(Exception)` rather than
`RuntimeError` or `OSError`; catch `(XfLockError, OSError)` in teardown or retry code that
handles both protocol failures and filesystem errors.

## Known Limits

- **Idle container stays on disk:** `<lock>/` (containing the immutable 0-byte
  `.xflock-f02` marker) stays on disk when unlocked so the parent directory stays quiet
  after first use. Use a fixed set of distinct lock names rather than a new name per job,
  and remove an idle container offline with `clean_xflock()` or `xflock clean` when no
  process uses the lock.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs`), `9p` (`v9fs`, including WSL2 `/mnt/c`), macOS SMB (`smbfs`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `ENOTSUP` as a best-effort guardrail; other platforms and unsupported
  mount types are not refused automatically. Local block-device disks and named volumes
  inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Pre-publish ownership checks (`assert_owned()`):** Performs a point-in-time
  server-validated ownership check (not a storage-enforced fencing token) and fails closed
  on remote or unverified mounts if timestamp revalidation is unsupported or denied.
- **Linux 7.0+ NFSv4.1/v4.2 `SIGKILL` directory-delegation stalls
  ([#31](https://github.com/jlevy/xflock/issues/31)):** An upstream Linux 7.0+ client bug
  can stall conflicting mutations on NFSv4.1/v4.2 mounts with default
  `directory_delegations=Y` for ~90–120 s when a contender is `SIGKILL`ed mid-RPC
  (`overlaps=0`; does not affect NFSv3, Linux `< 7.0`, non-Linux clients, local disks, or
  normal exits). Set `nfsv4.directory_delegations=N` before mounting on affected Linux
  clients.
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

For the full CLI contract, design rationale, operational boundaries, normative wire
specification, and implementation notes, see the
[xflock repository](https://github.com/jlevy/xflock),
[CLI reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-cli.md),
[lock reference](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md),
[design guide](https://github.com/jlevy/xflock/blob/main/docs/xflock-design.md),
[wire specification](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md),
and [implementation notes](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
