// Port of Python: python/src/xflock/__init__.py

//! Cross-platform, `flock`-free atomic directory mutex implementing the
//! [`xflock/v1.0`](https://github.com/jlevy/xflock/blob/main/docs/xflock-spec.md)
//! wire and interoperability specification.
//!
//! Independent `xflock` implementations in Python, Rust, and TypeScript interoperate safely
//! on shared local, virtualized, NFS, and SMB lock directories.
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
//! assert!(!lock_path.exists());
//! ```

mod fs;
mod liveness;
mod locking;
mod protocol;

pub use locking::{XfLock, acquire_xflock, release_xflock, with_xflock};
pub use protocol::{
    DEFAULT_LOCK_POLL_INTERVAL, DEFAULT_LOCK_POLL_INTERVAL_S, DEFAULT_LOCK_TIMEOUT,
    DEFAULT_LOCK_TIMEOUT_S, LOCK_FORMAT_VERSION, LOCK_OWNER_FILE_PREFIX, LockError,
    LockHolderState, LockOptions, WithLockError,
};
