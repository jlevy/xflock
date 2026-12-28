// Port of Python: python/src/xflock/__init__.py

//! Cross-platform, `flock`-free atomic directory mutex implementing the
//! [`xflock`](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md)
//! wire and interoperability specification.
//!
//! Independent `xflock` implementations in Python, Rust, and TypeScript interoperate safely
//! on local disks (including inside VMs and containers), SMB, FAT/exFAT, and default-option
//! NFSv3/v4 lock directories. FUSE mounts (including `virtiofs` host-folder shares and
//! rootless container `fuse-overlayfs`) are unsupported in `v0.1` and refused on Linux.
//!
//! # Quick Start
//!
//! ```rust
//! use std::time::Duration;
//! use xflock::{LockOptions, with_xflock};
//!
//! let dir = tempfile::tempdir().expect("tempdir");
//! let lock_path = dir.path().join("resource.lock");
//! let opts = LockOptions::new().timeout(Duration::from_secs(5));
//!
//! let result: Result<u32, xflock::WithLockError<std::io::Error>> =
//!     with_xflock(&lock_path, &opts, |lock| {
//!         assert!(!lock.is_released());
//!         Ok(42)
//!     });
//! assert_eq!(result.expect("lock acquired"), 42);
//! // The lock directory stays, free: the record was in `held`.
//! assert!(lock_path.is_dir() && !lock_path.join("held").exists());
//! ```
//!
//! # When a Release Fails
//!
//! [`XfLock::release`] can be called again after an error: the handle still holds the lock.
//! The one exception is [`LockError::ForeignEntriesLeftover`]. [`with_xflock`] makes one
//! attempt and returns the error, whose [`LockError::lock_path`] and [`LockError::token`] are
//! the arguments for [`release_xflock`]. Dropping a handle that still holds its lock is a
//! best-effort release that reports nothing: use [`XfLock::release`] or [`with_xflock`] when
//! the result matters.

mod fs;
mod liveness;
mod locking;
mod protocol;

pub use locking::{XfLock, acquire_xflock, inspect_xflock, release_xflock, with_xflock};
pub use protocol::{
    DEFAULT_LOCK_POLL_INTERVAL, DEFAULT_LOCK_TIMEOUT, LOCK_OWNER_FILE_PREFIX, LockError,
    LockHolderState, LockInfo, LockInvalidReason, LockOptions, LockOwner, LockOwnerLiveness,
    LockStatus, WithLockError, is_valid_lock_name,
};
