# `xflock` (Rust)

Cross-platform, `flock`-free advisory directory mutex implementing the
[`xflock f01`](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md) wire
specification. Safe across local disks (also in VMs and containers), SMB, FAT/exFAT, and
default-option NFSv3/v4, and
wire-interoperable with the Python and TypeScript implementations.

## Installation

There is no published release yet.
Until the first release, use a commit of this repository that you have looked at:

```shell
cargo add xflock --git https://github.com/jlevy/xflock --rev <commit-sha>
```

<!-- Restore `cargo add xflock` here with the first release (xf-01ll). -->

## Requirements and Dependencies

- **MSRV:** Rust `1.85` (`edition = "2024"`).
- **Runtime dependencies:** Only `libc` on Unix targets and narrow `windows-sys`
  features on Windows targets. Zero other runtime crates (SHA-256, HMAC-SHA256,
  OS CSPRNG, and the reader and writer of the owner record are implemented
  directly in `xflock`).

## Usage

```rust
use std::time::Duration;
use xflock::{LockOptions, acquire_xflock, with_xflock};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(15))
        .make_parents(true);

    // Scoped critical section with automatic release and lock-loss detection:
    with_xflock("state/index.lock", &opts, |held| -> std::io::Result<()> {
        assert!(!held.is_released());
        Ok(())
    })?;

    // Split acquire/release with a bound XfLock handle (operator-only mode):
    let operator_opts = LockOptions::new()
        .timeout(Duration::from_secs(15))
        .reclaim_dead(false);
    let lock = acquire_xflock("state/index.lock", &operator_opts)?;
    let released = lock.release()?;
    assert!(released);
    Ok(())
}
```

The last component of a lock path is its name: up to 128 ASCII letters, digits, `_`, `-`,
and `.`, not starting with `-`, not ending with `.` or `.locktmp`, and not a Windows device
name such as `NUL`.

## Public API

Top-level `xflock` exports:

- `acquire_xflock(lock_path, &options) -> Result<XfLock, LockError>`
- `release_xflock(lock_path, token) -> Result<bool, LockError>`
- `with_xflock(lock_path, &options, f) -> Result<T, WithLockError<E>>`
- `XfLock` (`lock_path()`, `token()`, `is_released()`, `release()`, panic-safe `Drop`)
- `LockOptions` (built with `LockOptions::new()` and the methods `timeout`,
  `poll_interval`, `reclaim_dead`, `make_parents`, `fsync`)
- `LockHolderState` (`Running`, `Contended`, `Unknown`, `Dead`, `Invalid`)
- `LockError` (`Timeout`, `Lost`, `InvalidInput`, `ParentNotFound`, `NotADirectory`,
  `WrongProcess`, `ForeignEntriesLeftover`, `Io`; methods `lock_path()` and `token()`)
- `WithLockError<E>` (`Acquire(LockError)`, `Body { error, release }`,
  `Release(LockError)`)

The enums and their struct variants are `#[non_exhaustive]`: match them with a `_` arm and
`..`.

## When a Release Fails

A handle counts as released only when its own release retired the owner record.
After `Ok(false)` or an error, `release()` can be called again.
The exception is `LockError::ForeignEntriesLeftover`: the lock is released, but entries
that `xflock` did not create still occupy the lock path, and the next acquirer waits until
someone removes them.

`with_xflock` makes one release attempt when the closure returns.
If it fails, the `lock_path()` and `token()` of the error are the arguments for
`release_xflock`.

Dropping a handle that still holds its lock is a best-effort release that reports nothing.
Use `release()` or `with_xflock` when the result matters.

## Known Limits

- **One hidden directory stays:** `.<name>.locktmp/` stays, empty, next to an unlocked lock.
  Use a fixed set of lock names, not a new one for each job.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs` in `v0.1`), `9p` (`v9fs`, including WSL2 `/mnt/c`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `LockError::Io` (`ErrorKind::Unsupported`) as a best-effort guardrail;
  other platforms and unsupported mount types are not refused automatically. Local
  block-device disks and named volumes inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Linux SMB mounts:** The lock of a crashed holder stays held, and a timeout does not name
  the holder. An operator finds the token and releases the lock with `release_xflock`; see
  [Operator Recovery](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operator-recovery).

See [Operational Boundaries](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#operational-boundaries)
for all limits.

## Lock Paths on Windows

A path that is relative to a drive (`C:name`, `\name`), one with a `:` that does not follow a
drive letter from A to Z (`1:\name`), and one that names a device (`\\.\C:\name`) are refused
with `LockError::InvalidInput`. See
[Lock Paths on Windows](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md#lock-paths-on-windows)
for how the implementations differ.

## Architecture and References

`xflock` uses a four-layer acyclic module layout mirroring the Python reference
implementation:

1. `protocol` (`#![forbid(unsafe_code)]`): wire constants, token/name/path validation,
   the reader and writer of the owner record, HMAC-SHA256 `machine_id`,
   `/proc` and `mountinfo` parsers, and the two-stage pure Rule 6 liveness evaluator.
2. `fs`: narrow OS/filesystem primitives (`MoveFileExW(..., 0)` directory commit and
   `CreateFileW` without `FILE_SHARE_DELETE` and `SetFileInformationByHandle(FileRenameInfo)`
   exclusive Rule 4 retirement on Windows, checked `libc::fsync` and single `libc::close`
   on Unix, `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` bounded reads, verified
   local-only filesystem gates, and Linux SMB anomaly handling).
3. `liveness`: fork-safe per-process identity cache (`pthread_atfork` generation counter)
   and lazy OS process/boot probes.
4. `locking` (`#![forbid(unsafe_code)]`): platform-neutral Rules 1–6 state machine.

See also:

- **Normative wire specification:**
  [docs/xflock-spec.md](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md)
- **Design rationale and boundaries:**
  [docs/xflock-reference.md](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md)
- **Implementation notes:**
  [docs/xflock-notes.md](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md)
- **OS syscall policy matrix:**
  [conformance/fs-policy-matrix.md](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
