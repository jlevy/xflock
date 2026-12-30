# `xflock` (Rust)

Cross-platform, `flock`-free advisory directory mutex implementing the
[`xflock`](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md) wire
specification. Safe across local disks (also in VMs and containers), Windows and Linux SMB,
FAT/exFAT, and default-option NFSv3/v4 (macOS SMB `smbfs` is unsupported), and
wire-interoperable with the Python and TypeScript implementations.

## Installation

```shell
cargo add xflock
```

## Requirements and Dependencies

- **MSRV:** Rust `1.85` (`edition = "2024"`).
- **Runtime dependencies:** Only `libc` on Unix targets and narrow `windows-sys`
  features on Windows targets. Zero other runtime crates (SHA-256, HMAC-SHA256,
  OS CSPRNG, and the reader and writer of the owner record are implemented
  directly in `xflock`).

## Usage

```rust
use std::time::Duration;
use xflock::{
    LockOptions, LockStatus, acquire_xflock, inspect_xflock, is_valid_lock_name, with_xflock,
};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    assert!(is_valid_lock_name("example.lock"));
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(15))
        .make_parents(true);

    // Scoped critical section with automatic release and lock-loss detection:
    with_xflock("state/example.lock", &opts, |held| -> std::io::Result<()> {
        assert!(!held.is_released());
        let info = inspect_xflock("state/example.lock").unwrap();
        assert_eq!(info.status, LockStatus::Locked);
        Ok(())
    })?;

    // Split acquire/release with a bound XfLock handle (operator-only mode):
    let operator_opts = LockOptions::new()
        .timeout(Duration::from_secs(15))
        .reclaim_dead(false);
    let lock = acquire_xflock("state/example.lock", &operator_opts)?;
    let released = lock.release()?;
    assert!(released);
    Ok(())
}
```

The last component of a lock path is its name: up to 128 ASCII letters, digits, `_`, `-`,
and `.`, not starting with `-`, not ending with `.`, and not a Windows device name such as
`NUL`. Check candidate names with `is_valid_lock_name()`.

## Public API

Top-level `xflock` exports:

- `acquire_xflock(lock_path, &options) -> Result<XfLock, LockError>`
- `release_xflock(lock_path, token) -> Result<bool, LockError>`
- `clean_xflock(lock_path) -> Result<bool, LockError>` (offline removal of an idle `f02`
  container)
- `with_xflock(lock_path, &options, f) -> Result<T, WithLockError<E>>`
- `inspect_xflock(lock_path) -> Result<LockInfo, LockError>` (strictly read-only; never
  creates containers, modifies timestamps, or reclaims)
- `is_valid_lock_name(name) -> bool`
- `XfLock` (`lock_path()`, `token()`, `is_released()`, `is_acquiring_process()`,
  `assert_owned()`, `release()`, panic-safe `Drop`)
- `LockOptions` (built with `LockOptions::new()` and the methods `timeout`,
  `no_timeout`, `poll_interval`, `reclaim_dead`, `make_parents`, `fsync`, `private`)
- `LockInfo` (`lock_path`, `status`, `holder_state`, `invalid_reason`, `owner`, `token()`,
  `record_token`, `foreign_entries`, `detail`)
- `LockOwner` (`format`, `token`, `host`, `pid`, `machine_id`, `boot_id`, `pidns`,
  `timens`, `start`)
- `LockStatus` (`Unlocked`, `Empty`, `Locked`, `Unlisted`, `Contended`, `Invalid`)
- `LockOwnerLiveness` (`Running`, `Dead`, `Unknown`)
- `LockInvalidReason` (`ForeignEntries`, `UnsupportedFormat`, `UnreadableRecord`,
  `MultipleOwners`, `NotALock`, `LegacyF01Lock`)
- `ContainerInvalidReason` (`LegacyF01Lock`, `NotALock`, `NotEmpty`)
- `LockHolderState` (`Running`, `Contended`, `Unknown`, `Dead`, `Invalid`)
- `LockError` (`Timeout` with `holder_token`, `holder_state`, `holder_owner`; `Lost`;
  `InvalidInput`; `InvalidContainer`; `ParentNotFound`; `NotADirectory`; `WrongProcess`;
  `ForeignEntriesLeftover`; `Io`; methods `lock_path()` and `token()`)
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

- **Idle container stays on disk:** `<lock>/` (containing the immutable 0-byte
  `.xflock-f02` marker) stays on disk when unlocked so the parent directory stays quiet
  after first use. Use a fixed set of distinct lock names rather than a new name per job,
  and remove an idle container offline with `clean_xflock()` when no process uses the lock.
- **Unsupported filesystems:** FUSE mounts (`gcsfuse`, `s3fs`, `sshfs`, `fuse-overlayfs`,
  macOS and Windows FUSE), closed or unverified host-to-VM/container folder shares
  (including `virtiofs`), `9p` (`v9fs`, including WSL2 `/mnt/c`), macOS SMB (`smbfs`), NFS
  `soft`/`softerr` mounts and `async` exports, and object-store NFS/SMB gateways are
  unsupported. On Linux, acquisition refuses `FUSE_SUPER_MAGIC` mounts (including
  `virtiofs`) with `LockError::Io` (`ErrorKind::Unsupported`) as a best-effort guardrail;
  other platforms and unsupported mount types are not refused automatically. Local
  block-device disks and named volumes inside VMs and containers are supported; see
  [Supported, Planned, and Unsupported Filesystems](https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md#supported-planned-and-unsupported-filesystems).
- **Pre-publish ownership checks (`assert_owned()`):** Performs a point-in-time
  server-validated ownership check (not a storage-enforced fencing token) and fails closed
  on remote or unverified mounts if timestamp revalidation is unsupported or denied.
- **Indefinite waits (`LockOptions::no_timeout()`):** `no_timeout()` blocks until the lock
  is acquired and cannot be cancelled externally. For cancellable long waits, loop with a
  finite `timeout` and check an `AtomicBool` or channel between calls.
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
- **First-principles protocol design:**
  [docs/xflock-design.md](https://github.com/jlevy/xflock/blob/main/docs/xflock-design.md)
- **Implementation notes:**
  [docs/xflock-notes.md](https://github.com/jlevy/xflock/blob/main/docs/xflock-notes.md)
- **OS syscall policy matrix:**
  [conformance/fs-policy-matrix.md](https://github.com/jlevy/xflock/blob/main/conformance/fs-policy-matrix.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
