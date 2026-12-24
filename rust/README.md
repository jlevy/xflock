# `xflock` (Rust)

Cross-platform, `flock`-free advisory directory mutex implementing the
[`xflock/v1.0`](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md) wire
specification. Safe across local disks,
VM and container volumes, SMB, FAT/exFAT, and default-option NFSv3/v4, and
wire-interoperable with the Python and TypeScript implementations.

## Requirements and Dependencies

- **MSRV:** Rust `1.85` (`edition = "2024"`).
- **Runtime dependencies:** Only `libc` on Unix targets and narrow `windows-sys`
  features on Windows targets. Zero other runtime crates (SHA-256, HMAC-SHA256,
  OS CSPRNG, and strict RFC 8259 JSON parsing/serialization are implemented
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

## Public API

Top-level `xflock` exports:

- `acquire_xflock(lock_path, &options) -> Result<XfLock, LockError>`
- `release_xflock(lock_path, token) -> Result<bool, LockError>`
- `with_xflock(lock_path, &options, f) -> Result<T, WithLockError<E>>`
- `XfLock` (`lock_path()`, `token()`, `is_released()`, `try_release()`, `release(self)`,
  panic-safe `Drop`)
- `LockOptions` (`timeout`, `poll_interval`, `reclaim_dead`, `make_parents`, `fsync`)
- `LockHolderState` (`Running`, `Contended`, `Unknown`, `Dead`, `Invalid`)
- `LockError` (`Timeout`, `Lost`, `InvalidInput`, `ParentNotFound`, `NotADirectory`,
  `WrongProcess`, `ForeignEntriesLeftover`, `Io`)
- `WithLockError<E>` (`Body { error, release_error, lock_lost }`, `Lock(LockError)`)

## Architecture and References

`xflock` uses a four-layer acyclic module layout mirroring the Python reference
implementation:

1. `protocol` (`#![forbid(unsafe_code)]`): wire constants, token/name/path validation,
   strict RFC 8259 JSON parser and deterministic serializer, HMAC-SHA256 `machine_id`,
   `/proc` and `mountinfo` parsers, and the two-stage pure Rule 6 liveness evaluator.
2. `fs`: narrow OS/filesystem primitives (`MoveFileExW(..., 0)` directory commit and
   `CreateFileW` without `FILE_SHARE_DELETE` + `SetFileInformationByHandle(FileRenameInfo)`
   exclusive Rule 4 retirement on Windows, checked `libc::fsync` + single `libc::close`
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
