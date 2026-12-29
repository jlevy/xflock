// Port of Python: python/src/xflock/_protocol.py

#![forbid(unsafe_code)]

//! Layer 0 (`xflock` wire protocol): public types, constants, owner record
//! reader and writer, token grammar, path/name validation, keyed HMAC-SHA256 `machine_id`, `/proc`
//! and `mountinfo` parsers, and the two-stage lazy pure Rule 6 liveness evaluator.
//!
//! Zero OS bindings and zero internal dependencies.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default maximum time to wait for lock acquisition before returning [`LockError::Timeout`].
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Default interval to sleep between contention retries (`50ms`).
pub const DEFAULT_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Filename prefix of the token-named owner record `<lock>/held/owner-<token>.json`.
pub const LOCK_OWNER_FILE_PREFIX: &str = "owner-";

pub(crate) const SIDECAR_RETENTION_S: f64 = 3600.0;
pub(crate) const MARKER_FILE_NAME: &str = ".xflock-f02";
pub(crate) const HELD_DIR_NAME: &str = "held";
pub(crate) const UNSUPPORTED_FORMAT_DETAIL: &str = "unsupported lock format";
pub(crate) const MAX_OWNER_BYTES: usize = 4096;
pub(crate) const MAX_INSPECT_FOREIGN_ENTRIES: usize = 64;

pub(crate) const CROSS_USER_HINT: &str = "every process sharing a lock must run as the same user, \
or share a group with umask 002 on a setgid, non-sticky parent directory";
pub(crate) const REFERENCE_URL: &str =
    "https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md";

pub(crate) const MAX_POSIX_PID: u32 = 0x7FFF_FFFF;

/// How far two readings of a start time on macOS or Windows may differ.
const START_TOLERANCE_MS: u64 = 1000;
pub(crate) const EARLIER_BOOT_MARGIN_S: f64 = 60.0;
pub(crate) const INITIAL_PIDNS: &str = "pid:[4026531836]";
pub(crate) const TIMENS_UNSUPPORTED: &str = "";

pub(crate) const MACHINE_ID_HMAC_MESSAGE: &[u8] = b"xflock machine_id";
pub(crate) const MACHINE_ID_HEX_CHARS: usize = 32;

// Strict allow-lists of verified local, non-shared filesystems for earlier-boot reclaim (Rule 6.2).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const LINUX_LOCAL_FS_MAGICS: &[u64] = &[
    0xEF53,      // ext2 / ext3 / ext4
    0x5846_5342, // xfs
    0x9123_683E, // btrfs
    0x0102_1994, // tmpfs
    0x2FC1_2FC1, // zfs
    0xF2F5_2010, // f2fs
    0xCA45_1A4E, // bcachefs
    0x5265_4973, // reiserfs
    0x3153_464A, // jfs
    0x3434,      // nilfs2
    0x4253_5041, // apfs
];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const LINUX_LOCAL_FSTYPES: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "zfs", "f2fs", "bcachefs", "reiserfs", "jfs",
    "nilfs2", "apfs",
];

pub(crate) const LINUX_SMB_FS_MAGICS: &[u64] = &[
    0x517B,      // SMB_SUPER_MAGIC
    0xFF53_4D42, // CIFS_SUPER_MAGIC
    0xFE53_4D42, // SMB2_SUPER_MAGIC
];

pub(crate) const LINUX_FUSE_FS_MAGIC: u64 = 0x6573_5546; // FUSE_SUPER_MAGIC, also of virtiofs

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) const MACOS_MNT_LOCAL: u32 = 0x0000_1000;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) const MACOS_LOCAL_FS_TYPES: &[&[u8]] =
    &[b"apfs", b"hfs", b"ufs", b"msdos", b"exfat", b"tmpfs"];

const GENERIC_HOST_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "localhost6",
    "localhost6.localdomain6",
];

const BASE36_CHARS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const MAX_TIMEOUT_SECS: f64 = 9_223_372_036.0;
const MAX_DIAGNOSTIC_PATH_CHARS: usize = 4096;

// ---- Public Types ----

/// Diagnostic state of the lock path reported on [`LockError::Timeout`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum LockHolderState {
    /// A live process on this machine with matching start identity holds the lock.
    Running,
    /// The lock path is absent, empty, or changing hands concurrently.
    Contended,
    /// The holder is remote, out of scope, unverified, or inspection hit a transient I/O error.
    Unknown,
    /// The holder was strictly proven dead, but was not reclaimed before timeout.
    Dead,
    /// The lock path holds unexpected, corrupt, non-protocol, or unsupported-major-version data.
    Invalid,
}

impl LockHolderState {
    /// Wire-standard lowercase label for this holder state.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Contended => "contended",
            Self::Unknown => "unknown",
            Self::Dead => "dead",
            Self::Invalid => "invalid",
        }
    }
}

impl fmt::Display for LockHolderState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structural state of `<lock>` returned by [`crate::inspect_xflock`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum LockStatus {
    /// `<lock>` (or its parent directory) does not exist (`ENOENT`).
    Unlocked,
    /// `<lock>/` exists as a directory with zero entries (unlocked or mid-transition).
    Empty,
    /// `<lock>/` holds one sole valid `owner-<token>.json` record.
    Locked,
    /// `<lock>/` exists on a mount where directory listing is prohibited (`XF-INS-05`).
    Unlisted,
    /// `<lock>/` changed concurrently across all bounded inspection retries.
    Contended,
    /// `<lock>/` holds foreign entries, corrupt or unsupported records, or multiple owners.
    Invalid,
}

impl LockStatus {
    /// Wire-standard lowercase label for this lock status.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::Empty => "empty",
            Self::Locked => "locked",
            Self::Unlisted => "unlisted",
            Self::Contended => "contended",
            Self::Invalid => "invalid",
        }
    }
}

impl fmt::Display for LockStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evaluated Rule 6 liveness of a parsed owner record returned by [`crate::inspect_xflock`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum LockOwnerLiveness {
    /// A live process on this machine with matching start identity holds the lock.
    Running,
    /// The holder was strictly proven dead under Rule 6.
    Dead,
    /// The holder is remote, out of scope, or could not be verified on this host.
    Unknown,
}

impl LockOwnerLiveness {
    /// Wire-standard lowercase label for this liveness state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Dead => "dead",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for LockOwnerLiveness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable cause when [`crate::inspect_xflock`] reports [`LockStatus::Invalid`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum LockInvalidReason {
    /// A sole valid owner record sits alongside foreign non-owner entries (`XF-INS-02`).
    ForeignEntries,
    /// A sole regular owner record uses an unsupported format tag (for example `f01` or `f03+`).
    UnsupportedFormat,
    /// A sole owner entry is 0-byte, truncated, corrupt, oversized, or non-regular.
    UnreadableRecord,
    /// Two or more `owner-*.json` entries exist inside `<lock>/held`.
    MultipleOwners,
    /// `<lock>` has no `.xflock-f02` marker with unexpected entries, `.xflock-f02` or `held` is
    /// non-regular/non-directory, or `<lock>/held` contains non-owner entries with no owner record.
    NotALock,
    /// `<lock>` is an existing legacy `xflock` `f01` lock directory (`owner-*.json` at root without
    /// `.xflock-f02`).
    LegacyF01Lock,
}

impl LockInvalidReason {
    /// Wire-standard lowercase label for this invalid reason.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ForeignEntries => "foreign_entries",
            Self::UnsupportedFormat => "unsupported_format",
            Self::UnreadableRecord => "unreadable_record",
            Self::MultipleOwners => "multiple_owners",
            Self::NotALock => "not_a_lock",
            Self::LegacyF01Lock => "legacy_f01_lock",
        }
    }
}

impl fmt::Display for LockInvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable cause when [`LockError::InvalidContainer`] is returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum ContainerInvalidReason {
    /// `<lock>/` is an existing legacy `xflock` `f01` lock directory (`owner-*.json` at root
    /// without `.xflock-f02`).
    LegacyF01Lock,
    /// `<lock>/` is a non-empty directory without `.xflock-f02`, or `.xflock-f02` is not a regular
    /// non-symlink file.
    NotALock,
    /// `<lock>/` is an `f02` container that still contains entries besides `.xflock-f02` (refused
    /// by [`crate::clean_xflock`]).
    NotEmpty,
}

impl ContainerInvalidReason {
    /// Wire-standard lowercase label for this container invalid reason.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LegacyF01Lock => "legacy_f01_lock",
            Self::NotALock => "not_a_lock",
            Self::NotEmpty => "not_empty",
        }
    }
}

impl fmt::Display for ContainerInvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed owner record snapshot returned inside [`LockInfo::owner`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LockOwner {
    /// Format tag of the record (for example `"f02"`).
    pub format: String,
    /// Acquisition token matching the filename `owner-<token>.json`.
    pub token: String,
    /// Hostname recorded by the holder, if present.
    pub host: Option<String>,
    /// Process ID recorded by the holder.
    pub pid: u32,
    /// Keyed HMAC-SHA256 machine identifier digest, if present.
    pub machine_id: Option<String>,
    /// Kernel boot UUID, if present.
    pub boot_id: Option<String>,
    /// Linux PID namespace identifier, if present.
    pub pidns: Option<String>,
    /// Linux time namespace identifier, if present.
    pub timens: Option<String>,
    /// Process start timestamp (Linux clock ticks since boot; milliseconds since Unix epoch elsewhere).
    pub start: Option<u64>,
}

/// Read-only diagnostic snapshot of a lock path returned by [`crate::inspect_xflock`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LockInfo {
    /// Anchored absolute lock path.
    pub lock_path: PathBuf,
    /// Structural state of the lock directory.
    pub status: LockStatus,
    /// Evaluated Rule 6 liveness when [`Self::owner`] was parsed, otherwise `None`.
    pub holder_state: Option<LockOwnerLiveness>,
    /// Machine-readable reason when [`Self::status`] is [`LockStatus::Invalid`], otherwise `None`.
    pub invalid_reason: Option<LockInvalidReason>,
    /// Parsed owner metadata when a sole valid record exists (including `ForeignEntries` dirty locks).
    pub owner: Option<LockOwner>,
    /// Filename token when `<lock>/held/` (or a legacy `f01` `<lock>/`) contains a sole regular
    /// `owner-<token>.json` (even if unreadable or an unsupported format such as `f01` or `f03+`),
    /// otherwise `None`.
    pub record_token: Option<String>,
    /// Sorted non-owner entry names (Unicode scalar order, capped at 64).
    pub foreign_entries: Vec<String>,
    /// Optional human-readable diagnostic detail.
    pub detail: Option<String>,
}

impl LockInfo {
    /// Verified owner token (`owner.token` when [`Self::owner`] is `Some`, otherwise `None`).
    #[must_use]
    pub fn token(&self) -> Option<&str> {
        self.owner.as_ref().map(|o| o.token.as_str())
    }
}

/// Configuration for [`crate::acquire_xflock`] and [`crate::with_xflock`], built with
/// [`LockOptions::new`] and the methods named after each option.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Public builder options struct exposing four independent boolean knobs"
)]
#[derive(Clone, Debug, PartialEq)]
pub struct LockOptions {
    pub(crate) timeout: Option<Duration>,
    pub(crate) poll_interval: Duration,
    pub(crate) reclaim_dead: bool,
    pub(crate) make_parents: bool,
    pub(crate) fsync: bool,
    pub(crate) private: bool,
}

impl Default for LockOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl LockOptions {
    /// Create options with the specification defaults (`timeout = Some(30s)`,
    /// `poll_interval = 50ms`, `reclaim_dead = true`, `make_parents = false`, `fsync = true`,
    /// `private = false`).
    pub fn new() -> Self {
        Self {
            timeout: Some(DEFAULT_LOCK_TIMEOUT),
            poll_interval: DEFAULT_LOCK_POLL_INTERVAL,
            reclaim_dead: true,
            make_parents: false,
            fsync: true,
            private: false,
        }
    }

    /// Maximum duration to wait in the contention loop before returning [`LockError::Timeout`].
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Wait indefinitely in the contention loop until the lock is acquired.
    ///
    /// Cannot be cancelled externally while waiting; for cancellable long waits, loop with a
    /// finite [`Self::timeout`] and check an `AtomicBool` or channel between calls.
    #[must_use]
    pub fn no_timeout(mut self) -> Self {
        self.timeout = None;
        self
    }

    /// Mean duration to sleep between contention retries (jittered to `0.5x..=1.5x`).
    ///
    /// For long-wait NFS locks, consider `250ms..=1s` to avoid unnecessary metadata RPC load.
    #[must_use]
    pub fn poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Whether to reclaim locks whose holder is strictly proven dead under Rule 6. On a Linux SMB
    /// mount, no lock is reclaimed.
    #[must_use]
    pub fn reclaim_dead(mut self, reclaim_dead: bool) -> Self {
        self.reclaim_dead = reclaim_dead;
        self
    }

    /// Whether to create missing parent directories before staging the lock.
    #[must_use]
    pub fn make_parents(mut self, make_parents: bool) -> Self {
        self.make_parents = make_parents;
        self
    }

    /// Whether to flush `owner-<token>.json` (and `stage-<token>/` on POSIX) before committing
    /// `rename`.
    #[must_use]
    pub fn fsync(mut self, fsync: bool) -> Self {
        self.fsync = fsync;
        self
    }

    /// When `true`, create newly created parent directories (`make_parents`), `<lock>/`, and
    /// `stage-<token>/` (`<lock>/held/`) with mode `0o700`, and newly created protocol files
    /// (`.xflock-f02`, `.init-<token>`, `owner-<token>.json`) with mode `0o600` on Unix (masked
    /// by `umask`; ignored on Windows). Pre-existing directories are never `chmod`ed.
    #[must_use]
    pub fn private(mut self, private: bool) -> Self {
        self.private = private;
        self
    }

    /// Validate that `timeout` (when set) and `poll_interval` fall within finite non-negative bounds.
    pub fn validate(&self) -> Result<(), LockError> {
        validate_timing_opt(
            self.timeout.map(|d| d.as_secs_f64()),
            self.poll_interval.as_secs_f64(),
        )
    }
}

/// Errors returned by [`crate::acquire_xflock`], [`crate::release_xflock`],
/// [`crate::XfLock::release`], and [`crate::with_xflock`].
///
/// After an error from a release call the lock is still held and the call may be repeated,
/// except after [`LockError::ForeignEntriesLeftover`]. [`LockError::lock_path`] and
/// [`LockError::token`] give the arguments for [`crate::release_xflock`]. An error has neither if
/// the call did not reach the lock: it refused its arguments ([`LockError::InvalidInput`]), or
/// could not make a relative lock path absolute ([`LockError::Io`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum LockError {
    /// Could not acquire the lock within the configured timeout.
    #[non_exhaustive]
    Timeout {
        /// Absolute lock path that timed out.
        lock_path: PathBuf,
        /// Token of the valid holder observed at timeout, if any. Always `None` on a Linux SMB
        /// mount.
        holder_token: Option<String>,
        /// Diagnostic classification of the lock path at timeout.
        holder_state: LockHolderState,
        /// Parsed owner metadata of the valid holder observed at timeout, if any. Always `None`
        /// on a Linux SMB mount.
        holder_owner: Option<Box<LockOwner>>,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Lock was no longer held by this acquisition on normal [`crate::with_xflock`] exit.
    #[non_exhaustive]
    Lost {
        /// Absolute lock path that was lost.
        lock_path: PathBuf,
        /// Token of the acquisition that was lost.
        token: String,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Invalid lock path, lock basename, token grammar, or timing parameter.
    #[non_exhaustive]
    InvalidInput {
        /// Explanation of the invalid input.
        message: String,
    },
    /// Parent directory of the lock path does not exist and `make_parents` is `false`.
    #[non_exhaustive]
    ParentNotFound {
        /// Missing parent directory path.
        parent: PathBuf,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Lock container `<lock>` or `<lock>/held` is a symlink, reparse point, or non-directory, or
    /// `make_parents` could not create a parent directory below something that is not one.
    #[non_exhaustive]
    NotADirectory {
        /// Path that failed the real-directory check, or the parent that could not be created.
        path: PathBuf,
        /// Absolute lock path of the call that failed.
        lock_path: Option<PathBuf>,
        /// Token of the acquisition that a failed release left on disk.
        token: Option<String>,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Refused to release an [`crate::XfLock`] handle from a process other than its acquirer
    /// (for example, a forked child).
    #[non_exhaustive]
    WrongProcess {
        /// Lock path owned by the parent process.
        lock_path: PathBuf,
        /// Token of the parent's acquisition.
        token: String,
        /// PID of the process that acquired the lock.
        owner_pid: u32,
        /// Current PID attempting release.
        current_pid: u32,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// The owner record was retired, so the lock and its handle are released, but entries that
    /// xflock did not create prevented removing the `<lock>/held` directory.
    ///
    /// The lock path stays blocked for the next acquirer until someone removes those entries.
    #[non_exhaustive]
    ForeignEntriesLeftover {
        /// Lock container path whose `<lock>/held` directory still contains foreign entries.
        lock_path: PathBuf,
        /// Token of the acquisition that was released.
        token: String,
        /// Sorted names of the leftover foreign entries observed.
        entries: Vec<String>,
        /// Underlying `rmdir` I/O error.
        source: io::Error,
        /// Human-readable diagnostic message listing leftover entries.
        message: String,
    },
    /// `<lock>` is a legacy `f01` lock directory, a non-lock directory without `.xflock-f02`,
    /// has a non-regular `.xflock-f02`, or is non-empty when passed to [`crate::clean_xflock`].
    #[non_exhaustive]
    InvalidContainer {
        /// Anchored absolute lock path.
        lock_path: PathBuf,
        /// Machine-readable reason why the container was refused.
        reason: ContainerInvalidReason,
        /// Legacy `f01` owner token when `reason == ContainerInvalidReason::LegacyF01Lock` and
        /// exactly one `owner-<token>.json` entry exists at root, otherwise `None`.
        record_token: Option<String>,
        /// Sorted unexpected entry names (Unicode scalar order, capped at 64).
        entries: Vec<String>,
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Operational filesystem or OS I/O error.
    #[non_exhaustive]
    Io {
        /// Contextual diagnostic message.
        message: String,
        /// Underlying OS I/O error.
        source: io::Error,
        /// Absolute lock path of the call that failed.
        lock_path: Option<PathBuf>,
        /// Token of the acquisition that a failed release left on disk.
        token: Option<String>,
    },
}

impl LockError {
    pub(crate) fn invalid_input(message: impl Into<String>) -> Self {
        Self::InvalidInput {
            message: message.into(),
        }
    }

    pub(crate) fn not_a_directory(path: PathBuf, message: impl Into<String>) -> Self {
        Self::NotADirectory {
            path,
            lock_path: None,
            token: None,
            message: message.into(),
        }
    }

    pub(crate) fn io(source: io::Error) -> Self {
        let message = source.to_string();
        Self::io_with_message(source, message)
    }

    pub(crate) fn io_with_message(source: io::Error, message: impl Into<String>) -> Self {
        Self::Io {
            message: message.into(),
            source,
            lock_path: None,
            token: None,
        }
    }

    /// Fill the lock path and token of an error that does not name them yet.
    pub(crate) fn with_lock_context(mut self, path: &Path, own_token: Option<&str>) -> Self {
        if let Self::Io {
            lock_path, token, ..
        }
        | Self::NotADirectory {
            lock_path, token, ..
        } = &mut self
        {
            lock_path.get_or_insert_with(|| path.to_path_buf());
            if token.is_none() {
                *token = own_token.map(str::to_owned);
            }
        }
        self
    }

    /// The lock path of the call that failed, for every error about the state of a lock.
    pub fn lock_path(&self) -> Option<&Path> {
        match self {
            Self::Timeout { lock_path, .. }
            | Self::Lost { lock_path, .. }
            | Self::WrongProcess { lock_path, .. }
            | Self::ForeignEntriesLeftover { lock_path, .. }
            | Self::InvalidContainer { lock_path, .. } => Some(lock_path),
            Self::Io { lock_path, .. } | Self::NotADirectory { lock_path, .. } => {
                lock_path.as_deref()
            }
            Self::InvalidInput { .. } | Self::ParentNotFound { .. } => None,
        }
    }

    /// The token of the acquisition that a call failed to release, or released with
    /// [`LockError::ForeignEntriesLeftover`]. An error of acquire has none.
    pub fn token(&self) -> Option<&str> {
        match self {
            Self::Lost { token, .. }
            | Self::WrongProcess { token, .. }
            | Self::ForeignEntriesLeftover { token, .. } => Some(token),
            Self::Io { token, .. } | Self::NotADirectory { token, .. } => token.as_deref(),
            Self::Timeout { .. }
            | Self::InvalidContainer { .. }
            | Self::InvalidInput { .. }
            | Self::ParentNotFound { .. } => None,
        }
    }
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout { message, .. }
            | Self::Lost { message, .. }
            | Self::InvalidInput { message }
            | Self::ParentNotFound { message, .. }
            | Self::WrongProcess { message, .. }
            | Self::ForeignEntriesLeftover { message, .. }
            | Self::InvalidContainer { message, .. } => f.write_str(message),
            Self::Io {
                message,
                lock_path,
                token,
                ..
            }
            | Self::NotADirectory {
                message,
                lock_path,
                token,
                ..
            } => {
                f.write_str(message)?;
                if let Some(path) = lock_path {
                    write!(f, " (lock {}", path.display())?;
                    if let Some(token) = token {
                        write!(f, ", token={token}")?;
                    }
                    f.write_str(")")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for LockError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ForeignEntriesLeftover { source, .. } | Self::Io { source, .. } => Some(source),
            Self::Timeout { .. }
            | Self::Lost { .. }
            | Self::InvalidInput { .. }
            | Self::ParentNotFound { .. }
            | Self::NotADirectory { .. }
            | Self::WrongProcess { .. }
            | Self::InvalidContainer { .. } => None,
        }
    }
}

/// Error returned by [`crate::with_xflock`], which says whether the closure ran and failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum WithLockError<E> {
    /// The lock was not acquired, so the closure did not run.
    Acquire(LockError),
    /// The closure returned an error, which takes precedence over a failed release.
    #[non_exhaustive]
    Body {
        /// Error returned by the closure.
        error: E,
        /// Why the release after the closure failed, if it did ([`LockError::Lost`] if this
        /// acquisition no longer held the lock).
        release: Option<LockError>,
    },
    /// The closure returned `Ok`, but the release failed ([`LockError::Lost`] if this acquisition
    /// no longer held the lock) and the closure's value is dropped, as in the Python and
    /// TypeScript ports, so a closure whose value must survive that stores it in captured state.
    Release(LockError),
}

impl<E: fmt::Display> fmt::Display for WithLockError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Acquire(err) | Self::Release(err) => fmt::Display::fmt(err, f),
            Self::Body { error, release } => {
                fmt::Display::fmt(error, f)?;
                if let Some(rel) = release {
                    write!(f, " (and failed to release lock: {rel})")?;
                }
                Ok(())
            }
        }
    }
}

impl<E: Error + 'static> Error for WithLockError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Acquire(err) | Self::Release(err) => Some(err),
            Self::Body { error, .. } => Some(error),
        }
    }
}

// ---- Wire Protocol Structures ----

/// The members of an owner record that describe the process which holds the lock.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OwnerIdentity {
    pub host: Option<String>,
    pub pid: u32,
    pub machine_id: Option<String>,
    pub boot_id: Option<String>,
    pub pidns: Option<String>,
    pub timens: Option<String>,
    /// Clock ticks since boot on Linux, milliseconds since 1970 elsewhere.
    pub start: Option<u64>,
}

/// An owner record that a reader accepted.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OwnerRecord {
    pub format: String,
    pub token: String,
    pub owner: OwnerIdentity,
}

impl OwnerRecord {
    pub(crate) fn to_public(&self) -> LockOwner {
        LockOwner {
            format: self.format.clone(),
            token: self.token.clone(),
            host: self.owner.host.clone(),
            pid: self.owner.pid,
            machine_id: self.owner.machine_id.clone(),
            boot_id: self.owner.boot_id.clone(),
            pidns: self.owner.pidns.clone(),
            timens: self.owner.timens.clone(),
            start: self.owner.start,
        }
    }
}

/// Classification of `<lock>/` produced by inspection (Rule 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InspectionKind {
    Absent,
    Empty,
    Valid,
    /// A directory on a Linux SMB mount, whose content is not known.
    Unlisted,
    NotADir,
    Unexpected,
    IoError,
}

/// Result of inspecting `<lock>/`.
#[derive(Clone, Debug)]
pub(crate) struct LockInspection {
    pub kind: InspectionKind,
    pub mtime: f64,
    pub record: Option<OwnerRecord>,
    pub owner_file: Option<String>,
    pub detail: String,
}

impl LockInspection {
    pub(crate) fn absent() -> Self {
        Self {
            kind: InspectionKind::Absent,
            mtime: 0.0,
            record: None,
            owner_file: None,
            detail: String::new(),
        }
    }

    pub(crate) fn not_a_dir(detail: impl Into<String>) -> Self {
        Self {
            kind: InspectionKind::NotADir,
            mtime: 0.0,
            record: None,
            owner_file: None,
            detail: detail.into(),
        }
    }

    pub(crate) fn io_error(mtime: f64, detail: String) -> Self {
        Self {
            kind: InspectionKind::IoError,
            mtime,
            detail,
            ..Self::absent()
        }
    }

    /// The token in the name of the record that was found.
    pub(crate) fn token(&self) -> Option<&str> {
        self.owner_file.as_deref().and_then(match_owner_file)
    }

    pub(crate) fn owner(&self) -> Option<&OwnerIdentity> {
        self.record.as_ref().map(|r| &r.owner)
    }
}

/// Target operating system classification for Rule 6 liveness evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(crate) enum PlatformOs {
    Linux,
    Darwin,
    Win32,
    Other,
}

impl PlatformOs {
    pub(crate) const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::Darwin
        }
        #[cfg(windows)]
        {
            Self::Win32
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Self::Other
        }
    }
}

/// Pure snapshot of local scope inputs for Stage 1 Rule 6 evaluation.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LocalLivenessScope<'a> {
    pub platform: PlatformOs,
    pub host: &'a str,
    pub machine_id: Option<&'a str>,
    pub pidns: Option<&'a str>,
    pub boot_id: Option<&'a str>,
    /// Linux only: `Some("time:[...]")` | `Some("")` (`TIMENS_UNSUPPORTED` on ENOENT) | `None` on error/EACCES.
    pub timens: Option<&'a str>,
}

/// Action returned by Stage 1 pure Rule 6 scope evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LivenessAction {
    Unknown,
    NeedEarlierBootCheck,
    NeedPidProbe,
}

/// What the OS says about a PID, passed to Stage 2b [`evaluate_pid_probe`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PidProbeState {
    Alive,
    Dead,
    Unknown,
}

/// Stage 2b PID-identity verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PidIdentityVerdict {
    Verified,
    Unverified,
    Dead,
    Unknown,
}

/// Stage 2a earlier-boot verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EarlierBootVerdict {
    Dead,
    Unknown,
}

// ---- Path & Timing Helpers ----

pub(crate) fn owner_filename(token: &str) -> String {
    format!("{LOCK_OWNER_FILE_PREFIX}{token}.json")
}

pub(crate) fn held_dir(lock_path: &Path) -> PathBuf {
    lock_path.join(HELD_DIR_NAME)
}

pub(crate) fn marker_file(lock_path: &Path) -> PathBuf {
    lock_path.join(MARKER_FILE_NAME)
}

pub(crate) fn validate_timing_opt(
    timeout_s: Option<f64>,
    poll_interval_s: f64,
) -> Result<(), LockError> {
    if let Some(t) = timeout_s {
        if !t.is_finite() || t < 0.0 || t > MAX_TIMEOUT_SECS {
            return Err(LockError::invalid_input(format!(
                "timeout must be a finite non-negative number <= {MAX_TIMEOUT_SECS}, got {t}"
            )));
        }
    }
    if !poll_interval_s.is_finite() || poll_interval_s < 0.0 || poll_interval_s > MAX_TIMEOUT_SECS {
        return Err(LockError::invalid_input(format!(
            "poll_interval must be a finite non-negative number <= {MAX_TIMEOUT_SECS}, got {poll_interval_s}"
        )));
    }
    Ok(())
}

// ---- Token Grammar, Generation, and UTC Timestamp Extraction ----

pub(crate) fn is_valid_token(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    // YYYYMMDD T HHMMSS Z - ffffff - <1..=24 base36>
    // Indices:
    // 0..8   : digits (YYYYMMDD)
    // 8      : 'T'
    // 9..15  : digits (HHMMSS)
    // 15     : 'Z'
    // 16     : '-'
    // 17..23 : digits (ffffff)
    // 23     : '-'
    // 24..   : 1..=24 lowercase ASCII alphanumeric [0-9a-z]
    if bytes.len() < 25 || bytes.len() > 48 {
        return false;
    }
    if bytes[8] != b'T' || bytes[15] != b'Z' || bytes[16] != b'-' || bytes[23] != b'-' {
        return false;
    }
    if !bytes[0..8].iter().all(u8::is_ascii_digit)
        || !bytes[9..15].iter().all(u8::is_ascii_digit)
        || !bytes[17..23].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    bytes[24..]
        .iter()
        .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

pub(crate) fn match_owner_file(filename: &str) -> Option<&str> {
    let rest = filename.strip_prefix(LOCK_OWNER_FILE_PREFIX)?;
    let token = rest.strip_suffix(".json")?;
    is_valid_token(token).then_some(token)
}

pub(crate) fn match_stage_entry(filename: &str) -> Option<&str> {
    let token = filename.strip_prefix("stage-")?;
    is_valid_token(token).then_some(token)
}

pub(crate) fn match_retire_entry(filename: &str) -> Option<&str> {
    let rest = filename.strip_prefix("retire-")?;
    let token = rest.strip_suffix(".json")?;
    is_valid_token(token).then_some(token)
}

pub(crate) fn match_clean_entry(filename: &str) -> Option<&str> {
    let token = filename.strip_prefix("clean-")?;
    is_valid_token(token).then_some(token)
}

pub(crate) fn match_init_entry(filename: &str) -> Option<&str> {
    let token = filename.strip_prefix(".init-")?;
    is_valid_token(token).then_some(token)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's proleptic Gregorian days-since-1970-01-01 conversion.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's inverse conversion: Unix days since 1970-01-01 -> `(year, month, day)`.
fn civil_from_days(unix_days: i64) -> (i64, u32, u32) {
    let z = unix_days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "civil month is 1..=12 and day is 1..=31"
    )]
    (year, m as u32, d as u32)
}

/// Parse the UTC Unix timestamp embedded in a normative lock token, or `None`.
pub(crate) fn parse_token_timestamp_utc(token: &str) -> Option<f64> {
    if !is_valid_token(token) {
        return None;
    }
    let year: i64 = token[0..4].parse().ok()?;
    let month: u32 = token[4..6].parse().ok()?;
    let day: u32 = token[6..8].parse().ok()?;
    let hour: u32 = token[9..11].parse().ok()?;
    let minute: u32 = token[11..13].parse().ok()?;
    let second: u32 = token[13..15].parse().ok()?;
    let usec: u32 = token[17..23].parse().ok()?;

    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
        || usec > 999_999
    {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    #[expect(
        clippy::cast_precision_loss,
        reason = "Unix seconds in years 1..=9999 fit cleanly within f64 53-bit significand"
    )]
    let whole = secs as f64;
    Some(whole + f64::from(usec) / 1_000_000.0)
}

/// Encode 96 bits of entropy (12 big-endian bytes) as lowercase base36.
pub(crate) fn encode_base36_96(rand_bytes: [u8; 12]) -> String {
    let mut n: u128 = 0;
    for b in rand_bytes {
        n = (n << 8) | u128::from(b);
    }
    if n == 0 {
        return String::from("0");
    }
    let mut digits = Vec::with_capacity(20);
    while n > 0 {
        let rem = (n % 36) as usize;
        n /= 36;
        digits.push(BASE36_CHARS[rem]);
    }
    digits.reverse();
    // SAFETY-free: digits contains only ASCII bytes from BASE36_CHARS.
    String::from_utf8(digits).expect("BASE36_CHARS is valid ASCII UTF-8")
}

/// Format a normative `xflock` token from UTC Unix seconds, microseconds, and 96 random bits.
pub(crate) fn format_token(unix_secs: i64, micros: u32, rand_bytes: [u8; 12]) -> String {
    // Clamp before civil_from_days so out-of-range synthetic clocks always emit a valid UTC date
    // in 1970-01-01T00:00:00Z..=9999-12-31T23:59:59Z (never e.g. 19700229 or 99990229).
    const MAX_UTC_SECS_9999: i64 = 253_402_300_799;
    let clamped_secs = unix_secs.clamp(0, MAX_UTC_SECS_9999);
    let unix_days = clamped_secs.div_euclid(86_400);
    let secs_of_day = clamped_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(unix_days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let clamped_micros = micros % 1_000_000;
    let b36 = encode_base36_96(rand_bytes);
    format!(
        "{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z-{clamped_micros:06}-{b36}"
    )
}

// ---- Bounded Text, Name, and Path Validation ----

pub(crate) const fn is_forbidden_text_codepoint(cp: u32) -> bool {
    matches!(
        cp,
        0x0000..=0x001F
            | 0x007F..=0x009F
            | 0xD800..=0xDFFF
            | 0x061C
            | 0x200E
            | 0x200F
            | 0x2028
            | 0x2029
            | 0x202A..=0x202E
            | 0x2066..=0x2069
    )
}

/// Return whether `name` is a valid final lock filename component under `XF-NAM-02`.
///
/// Validates a single filename component (not a path; `/` and `\` return `false`): 1 to 128 ASCII
/// letters, digits, `.`, `_`, or `-`, not starting with `-`, not ending with `.`, and whose stem
/// before the first `.` is not a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
/// `LPT1`–`LPT9`).
#[must_use]
pub fn is_valid_lock_name(name: &str) -> bool {
    let raw = name;
    let stem = raw.split('.').next().unwrap_or_default();
    let is_windows_device = match stem.to_ascii_uppercase().as_bytes() {
        b"CON" | b"PRN" | b"AUX" | b"NUL" => true,
        [b'C', b'O', b'M', digit] | [b'L', b'P', b'T', digit] => matches!(digit, b'1'..=b'9'),
        _ => false,
    };
    (1..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !raw.starts_with('-')
        && !raw.ends_with('.')
        && !is_windows_device
}

/// Return `lock_path` without trailing separators and its final name, or `None` if it has a NUL
/// or no final name that is text. The parent may have any other bytes.
#[cfg(unix)]
fn split_lock_path(lock_path: &Path) -> Option<(PathBuf, &str)> {
    use std::os::unix::ffi::OsStrExt;

    let raw = lock_path.as_os_str().as_bytes();
    let end = raw.iter().rposition(|&byte| byte != b'/')? + 1;
    let trimmed = &raw[..end];
    let name_start = trimmed.iter().rposition(|&byte| byte == b'/');
    let name = std::str::from_utf8(&trimmed[name_start.map_or(0, |at| at + 1)..]).ok()?;
    (!trimmed.contains(&0)).then(|| (std::ffi::OsStr::from_bytes(trimmed).into(), name))
}

#[cfg(not(unix))]
fn split_lock_path(lock_path: &Path) -> Option<(PathBuf, &str)> {
    split_win_lock_path(lock_path.to_str()?)
}

/// Return a Windows path without trailing separators and its final name, or `None` if it has a NUL
/// or ends in the middle of a share.
///
/// Drives and shares are split off as in `ntpath.splitroot` of Python, for which any one character
/// before `:` is a drive. The name is empty for a bare drive or share.
#[cfg(any(not(unix), test))]
fn split_win_lock_path(raw: &str) -> Option<(PathBuf, &str)> {
    let trimmed = raw.trim_end_matches(['/', '\\']);
    let path = trimmed.replace('/', r"\");
    let root = win_drive_len(&path)?;
    let name = path[root..].rfind('\\').map_or(root, |at| root + at + 1);
    (!raw.contains('\0')).then(|| (PathBuf::from(&path), &trimmed[name..]))
}

/// Return the length of the drive or share of a Windows path written with `\`, or `None` if the
/// path ends in the middle of a share.
#[cfg(any(not(unix), test))]
fn win_drive_len(path: &str) -> Option<usize> {
    if path.starts_with(r"\\") {
        let is_unc = |prefix: &str| prefix.eq_ignore_ascii_case(r"\\?\UNC\");
        let server = if path.get(..8).is_some_and(is_unc) {
            8
        } else {
            2
        };
        let share = server + path[server..].find('\\')? + 1;
        return Some(path[share..].find('\\').map_or(path.len(), |at| share + at));
    }
    Some(match path.char_indices().nth(1) {
        Some((at, ':')) if !path.starts_with('\\') => at + 1,
        _ => 0,
    })
}

/// Whether a Windows path written with `\` has a `:` only after the letter of its drive, does not
/// name a device (`\\.\`), and has both a drive or share and a root, or neither. `C:name` depends on
/// a working directory that Windows keeps for each drive, and `\name` on the current drive.
#[cfg(any(not(unix), test))]
fn is_supported_win_path(path: &str) -> bool {
    let (drive, rest) = path.split_at(win_drive_len(path).unwrap_or(0));
    let letter = drive.strip_prefix(r"\\?\").unwrap_or(drive);
    let is_drive = matches!(letter.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':']);
    let is_device = path.starts_with(r"\\") && path.trim_start_matches('\\').starts_with(r".\");
    let is_drive_relative = drive.is_empty() == rest.starts_with('\\');
    !is_device && !is_drive_relative && (is_drive || !drive.contains(':')) && !rest.contains(':')
}

/// Validate and anchor a lock path against the current working directory without resolving a final
/// symlink (`XF-NAM-04`).
pub(crate) fn validate_lock_path(lock_path: &Path) -> Result<PathBuf, LockError> {
    let split = split_lock_path(lock_path).filter(|(_, name)| is_valid_lock_name(name));
    let Some((path, _)) = split else {
        return Err(LockError::invalid_input(format!(
            "invalid lock path name: {} (the path must not contain a NUL character, and its final \
             component must be 1 to 128 ASCII letters, digits, '_', '-' or '.', not start with \
             '-', not end with '.', and not be a Windows device name such as NUL)",
            escape_diagnostic_str(&lock_path.to_string_lossy(), MAX_DIAGNOSTIC_PATH_CHARS)
        )));
    };
    #[cfg(windows)]
    {
        // `std::path::absolute` calls `GetFullPathNameW` on Windows: anchors a relative path and
        // collapses `.`/`..` before `\\?\` verbatim normalization without dereferencing a final
        // symlink/reparse point.
        let anchored = std::path::absolute(&path).map_err(LockError::io)?;
        // The second check is for the working directory. The first sees what `..` removes.
        for path in [&path, &anchored] {
            if !path.to_str().is_some_and(is_supported_win_path) {
                return Err(LockError::invalid_input(format!(
                    "unsupported lock path: {} (it is relative to a drive, names a device, or has \
                     a ':' that does not follow a drive letter from A to Z)",
                    escape_diagnostic_str(&path.to_string_lossy(), MAX_DIAGNOSTIC_PATH_CHARS)
                )));
            }
        }
        Ok(anchored)
    }
    #[cfg(not(windows))]
    {
        if path.is_absolute() {
            Ok(path)
        } else {
            let cwd = std::env::current_dir().map_err(LockError::io)?;
            Ok(cwd.join(path))
        }
    }
}

/// Format a string safely for diagnostic messages: bounded to `max_chars` and strictly printable.
pub(crate) fn escape_diagnostic_str(raw: &str, max_chars: usize) -> String {
    let truncated: String = if raw.chars().count() <= max_chars {
        raw.to_owned()
    } else {
        let keep = max_chars.saturating_sub(3);
        let mut s: String = raw.chars().take(keep).collect();
        s.push_str("...");
        s
    };
    let mut out = String::with_capacity(truncated.len() + 2);
    out.push('\'');
    for ch in truncated.chars() {
        if ch == '\'' {
            out.push_str("\\'");
        } else if ch == '\\' {
            out.push_str("\\\\");
        } else if is_forbidden_text_codepoint(u32::from(ch)) {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

// ---- Owner Record: a Flat JSON Object, Then One Check per Field ----

const RECORD_FORMAT: &str = "f02";
const RECORD_FORMAT_NUM: u16 = 2;
const MIN_RECORD_FORMAT_NUM: u16 = 2;
const MAX_RECORD_INT: u64 = (1 << 53) - 1;

/// Parse a canonical `xflock` format identifier (`^f(0[1-9]|[1-9][0-9]{1,3})$`) into `1..=9999`.
fn parse_record_format(raw: &str) -> Option<u16> {
    let digits = raw.strip_prefix('f')?.as_bytes();
    let valid = match digits {
        [b'0', b'1'..=b'9'] => true,
        [b'1'..=b'9', rest @ ..] if (1..=3).contains(&rest.len()) => {
            rest.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    };
    valid.then(|| {
        digits
            .iter()
            .fold(0u16, |n, &b| n * 10 + u16::from(b - b'0'))
    })
}

/// A value of a record: a string of printable ASCII, an integer below 2^53, or null.
#[derive(Clone, Debug, PartialEq)]
enum FlatValue {
    Str(String),
    Int(u64),
    Null,
}

fn skip_json_ws(src: &[u8], at: &mut usize) {
    while matches!(src.get(*at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        *at += 1;
    }
}

/// A string of printable ASCII without escapes. Every writer writes only such strings.
fn flat_string(src: &[u8], at: &mut usize) -> Option<String> {
    if src.get(*at) != Some(&b'"') {
        return None;
    }
    let start = *at + 1;
    let len = src[start..].iter().position(|&b| b == b'"')?;
    let body = &src[start..start + len];
    if body
        .iter()
        .any(|&b| !(0x20..=0x7E).contains(&b) || b == b'\\')
    {
        return None;
    }
    *at = start + len + 1;
    Some(String::from_utf8_lossy(body).into_owned())
}

fn flat_value(src: &[u8], at: &mut usize) -> Option<FlatValue> {
    match src.get(*at)? {
        b'"' => flat_string(src, at).map(FlatValue::Str),
        b'n' => {
            let rest = src[*at..].strip_prefix(b"null")?;
            *at = src.len() - rest.len();
            Some(FlatValue::Null)
        }
        b'0'..=b'9' => {
            let len = src[*at..].iter().take_while(|b| b.is_ascii_digit()).count();
            let digits = &src[*at..*at + len];
            if len > 16 || (len > 1 && digits[0] == b'0') {
                return None;
            }
            *at += len;
            let value = digits
                .iter()
                .fold(0u64, |n, &b| n * 10 + u64::from(b - b'0'));
            Some(FlatValue::Int(value))
        }
        _ => None,
    }
}

/// Read the grammar of a record in every version (`XF-JSN-01`): a JSON object of at most 4096
/// bytes whose values are strings of printable ASCII without escapes, integers without a sign of
/// at most 16 digits, and null. So the crate needs no JSON library. Any other input is
/// unreadable. Of a repeated name the last value counts, as in `json.loads` and `JSON.parse`, and
/// no integer that counts may exceed 2^53 - 1.
fn parse_flat_object(src: &[u8]) -> Option<BTreeMap<String, FlatValue>> {
    if src.len() > MAX_OWNER_BYTES {
        return None;
    }
    let mut map = BTreeMap::new();
    let mut at = 0;
    skip_json_ws(src, &mut at);
    if src.get(at) != Some(&b'{') {
        return None;
    }
    at += 1;
    skip_json_ws(src, &mut at);
    if src.get(at) == Some(&b'}') {
        at += 1;
    } else {
        loop {
            skip_json_ws(src, &mut at);
            let key = flat_string(src, &mut at)?;
            skip_json_ws(src, &mut at);
            if src.get(at) != Some(&b':') {
                return None;
            }
            at += 1;
            skip_json_ws(src, &mut at);
            map.insert(key, flat_value(src, &mut at)?);
            skip_json_ws(src, &mut at);
            at += 1;
            match src.get(at - 1)? {
                b',' => {}
                b'}' => break,
                _ => return None,
            }
        }
    }
    skip_json_ws(src, &mut at);
    let exact = map
        .values()
        .all(|value| !matches!(value, FlatValue::Int(n) if *n > MAX_RECORD_INT));
    (at == src.len() && exact).then_some(map)
}

fn all_hex_lower(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `<prefix>:[<1 to 10 digits>]`, the form of a namespace link.
fn is_ns_field(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .and_then(|r| r.strip_prefix(":["))
        .and_then(|r| r.strip_suffix(']'))
        .is_some_and(|d| (1..=10).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `raw` is a node name that a record can hold.
pub(crate) fn is_host(raw: &str) -> bool {
    (1..=255).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The one check of each text field of a record.
fn record_text_ok(key: &str, value: &str) -> bool {
    match key {
        "host" => is_host(value),
        "machine_id" => value.len() == MACHINE_ID_HEX_CHARS && all_hex_lower(value),
        "boot_id" => is_lower_uuid(value),
        "pidns" => is_ns_field(value, "pid"),
        "timens" => is_ns_field(value, "time"),
        _ => false,
    }
}

/// Read an owner record. Only `f02` records (`MIN_RECORD_FORMAT_NUM..=RECORD_FORMAT_NUM`) are
/// accepted; older (`f01`) and newer (`f03+`) canonical tags return `unsupported lock format`.
pub(crate) fn parse_owner_record_with_detail(
    raw: &[u8],
    filename: &str,
    filename_token: Option<&str>,
) -> Result<OwnerRecord, String> {
    let Some(rec) = parse_flat_object(raw) else {
        return Err(format!("unreadable {filename}"));
    };
    match rec.get("xflock") {
        Some(FlatValue::Str(raw_format)) => match parse_record_format(raw_format) {
            Some(ver) if !(MIN_RECORD_FORMAT_NUM..=RECORD_FORMAT_NUM).contains(&ver) => {
                Err(format!("{UNSUPPORTED_FORMAT_DETAIL}: {raw_format}"))
            }
            Some(_) => record_from(&rec, raw_format)
                .filter(|record| filename_token.is_none_or(|expected| record.token == expected))
                .ok_or_else(|| format!("unreadable {filename}")),
            None => Err(format!("unreadable {filename}")),
        },
        _ => Err(format!("unreadable {filename}")),
    }
}

fn record_from(rec: &BTreeMap<String, FlatValue>, raw_format: &str) -> Option<OwnerRecord> {
    let int = |key: &str| match rec.get(key) {
        Some(&FlatValue::Int(value)) => Some(value),
        _ => None,
    };
    let text = |key: &str| match rec.get(key)? {
        FlatValue::Null => Some(None),
        FlatValue::Str(value) if record_text_ok(key, value) => Some(Some(value.clone())),
        _ => None,
    };
    let Some(FlatValue::Str(token)) = rec.get("token") else {
        return None;
    };
    let pid = u32::try_from(int("pid")?).ok()?;
    if !is_valid_token(token) || pid == 0 {
        return None;
    }
    Some(OwnerRecord {
        format: raw_format.to_owned(),
        token: token.clone(),
        owner: OwnerIdentity {
            host: text("host")?,
            pid,
            machine_id: text("machine_id")?,
            boot_id: text("boot_id")?,
            pidns: text("pidns")?,
            timens: text("timens")?,
            start: match rec.get("start")? {
                FlatValue::Null => None,
                _ => Some(int("start")?),
            },
        },
    })
}

pub(crate) fn parse_owner_record(raw: &[u8], filename_token: Option<&str>) -> Option<OwnerRecord> {
    parse_owner_record_with_detail(raw, "owner record", filename_token).ok()
}

/// Write an owner record. A value that does not fit its field is written as `null`.
pub(crate) fn serialize_owner_record(token: &str, owner: &OwnerIdentity) -> Vec<u8> {
    let text = |key: &str, value: &Option<String>| match value {
        Some(value) if record_text_ok(key, value) => format!("\"{value}\""),
        _ => String::from("null"),
    };
    let start = owner
        .start
        .filter(|&start| start <= MAX_RECORD_INT)
        .map_or_else(|| String::from("null"), |start| start.to_string());
    format!(
        "{{\"xflock\":\"{RECORD_FORMAT}\",\"token\":\"{token}\",\"host\":{},\"pid\":{},\
         \"machine_id\":{},\"boot_id\":{},\"pidns\":{},\"timens\":{},\"start\":{start}}}\n",
        text("host", &owner.host),
        owner.pid,
        text("machine_id", &owner.machine_id),
        text("boot_id", &owner.boot_id),
        text("pidns", &owner.pidns),
        text("timens", &owner.timens),
    )
    .into_bytes()
}

// ---- Pure SHA-256 & HMAC-SHA256 Machine-ID Derivation ----

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[expect(
    clippy::many_single_char_names,
    reason = "FIPS 180-4 SHA-256 standard working variable names a..h and schedule w"
)]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let mut block = [0u8; 64];
        block.copy_from_slice(chunk);
        sha256_compress(&mut state, &block);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha256_compress(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &tail);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for &b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for (i, &b) in key_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// First 32 lowercase hex digits of `HMAC-SHA256(platform_id, b"xflock machine_id")`.
pub(crate) fn hash_machine_id(platform_id: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = hmac_sha256(platform_id, MACHINE_ID_HMAC_MESSAGE);
    let mut out = String::with_capacity(MACHINE_ID_HEX_CHARS);
    for &b in &digest[..(MACHINE_ID_HEX_CHARS / 2)] {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0F) as usize]));
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const fn is_py_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn trim_py_ascii_ws_bytes(mut raw: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = raw.split_first() {
        if is_py_ascii_ws(first) {
            raw = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = raw.split_last() {
        if is_py_ascii_ws(last) {
            raw = rest;
        } else {
            break;
        }
    }
    raw
}

/// Normalize Linux `/etc/machine-id` bytes; return `None` if malformed or all zeros.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn normalize_linux_machine_id(raw: &[u8]) -> Option<Vec<u8>> {
    let trimmed = trim_py_ascii_ws_bytes(raw);
    if trimmed.len() == 32
        && trimmed
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        && trimmed.iter().any(|&b| b != b'0')
    {
        Some(trimmed.to_vec())
    } else {
        None
    }
}

/// Format 16-byte macOS `gethostuuid()` output as uppercase hyphenated ASCII UUID bytes.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn format_macos_machine_id(uuid_bytes: &[u8]) -> Option<Vec<u8>> {
    const HEX_UP: &[u8; 16] = b"0123456789ABCDEF";
    if uuid_bytes.len() != 16 || !uuid_bytes.iter().any(|&b| b != 0) {
        return None;
    }
    let mut out = Vec::with_capacity(36);
    for (i, &b) in uuid_bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push(b'-');
        }
        out.push(HEX_UP[(b >> 4) as usize]);
        out.push(HEX_UP[(b & 0x0F) as usize]);
    }
    Some(out)
}

/// Strip trailing NULs and surrounding ASCII whitespace from Windows `MachineGuid`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn normalize_windows_machine_id(raw: &str) -> Option<Vec<u8>> {
    let stripped = raw
        .trim_end_matches('\0')
        .trim_matches([' ', '\t', '\r', '\n', '\x0B', '\x0C']);
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.as_bytes().to_vec())
    }
}

// ---- Boot IDs, `/proc`, Mountinfo, and Local-FS Classification ----

/// Whether `value` is a lowercase UUID with hyphens, the form of a recorded boot ID.
fn is_lower_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// Return a boot UUID in the form of a record, or `None` for anything else.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn normalize_boot_id(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();
    is_lower_uuid(&value).then_some(value)
}

/// Return the number up to 2^53 - 1 that `text` spells as `0|[1-9][0-9]*`, else `None`.
///
/// `parse()` alone would also take a sign and leading zeros.
fn proc_number(text: &str) -> Option<u64> {
    if text != "0" && text.starts_with(['0', '+']) {
        return None;
    }
    text.parse().ok().filter(|&value| value <= MAX_RECORD_INT)
}

/// Split `/proc` text at spaces, tabs and LF only (`split_whitespace` has other separators too).
/// "Text from `/proc`" in `conformance/fs-policy-matrix.md` has the grammar.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn proc_fields(text: &str) -> impl Iterator<Item = &str> {
    text.split([' ', '\t', '\n'])
        .filter(|field| !field.is_empty())
}

/// Return whether `NStgid:` in `/proc/self/status` lists exactly `[pid]` (strict LF-only split).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn nstgid_names_only(status: &str, pid: u32) -> Option<bool> {
    let line = status
        .split('\n')
        .find(|line| line.starts_with("NStgid:"))?;
    Some(proc_fields(line).eq(["NStgid:", &pid.to_string()]))
}

/// Extract `btime` Unix seconds from `/proc/stat` text (strict LF-only split).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_btime(proc_stat: &str) -> Option<u64> {
    let line = proc_stat.split('\n').find(|l| l.starts_with("btime "))?;
    proc_number(proc_fields(line).nth(1)?)
}

/// Parse `/proc/<pid>/stat` into `(alive, start in clock ticks since boot)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_stat(raw: &str) -> Option<(bool, Option<u64>)> {
    let rparen = raw.rfind(')')?;
    let fields: Vec<&str> = proc_fields(&raw[rparen + 1..]).collect();
    if fields.len() < 20 {
        return None;
    }
    // State `Z` describes the thread-group leader only; `num_threads > 1` is still alive.
    let dead = match fields[0] {
        "X" | "x" => true,
        "Z" => proc_number(fields[17])? <= 1,
        _ => false,
    };
    Some(if dead {
        (false, None)
    } else {
        (true, proc_number(fields[19]))
    })
}

/// Decode octal escapes (e.g. `\040`) used in `/proc/self/mountinfo` mount points.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val = (u32::from(bytes[i + 1] - b'0') << 6)
                | (u32::from(bytes[i + 2] - b'0') << 3)
                | u32::from(bytes[i + 3] - b'0');
            if let Some(ch) = char::from_u32(val) {
                out.push(ch);
            }
            i += 4;
        } else {
            // Advance one UTF-8 char.
            let ch = raw[i..].chars().next().expect("valid UTF-8 slice");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Return `true` if any mount point in `/proc/self/mountinfo` matches `target_posix`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn mountinfo_covers_path(mountinfo: &str, target_posix: &str) -> bool {
    for line in mountinfo.split('\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.splitn(6, ' ');
        let Some(_) = fields.next() else { continue };
        let Some(_) = fields.next() else { continue };
        let Some(_) = fields.next() else { continue };
        let Some(_) = fields.next() else { continue };
        let Some(mp) = fields.next() else { continue };
        if mp == target_posix || unescape_mountinfo_path(mp) == target_posix {
            return true;
        }
    }
    false
}

/// Extract `mnt_id` from `/proc/self/fdinfo/<fd>` text (strict LF-only split).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_fdinfo_mnt_id(fdinfo: &str) -> Option<String> {
    for line in fdinfo.split('\n') {
        if let Some((key, value)) = line.split_once(':') {
            if key == "mnt_id" {
                let trimmed = value.trim_matches([' ', '\t']);
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
                return None;
            }
        }
    }
    None
}

/// Look up filesystem type for `mount_id` in `/proc/self/mountinfo` (strict LF-only split).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_mountinfo_fstype(mountinfo: &str, mount_id: &str) -> Option<String> {
    if mount_id.is_empty() {
        return None;
    }
    for line in mountinfo.split('\n') {
        // The first line of the mount decides, also if it is malformed: then the type is unknown.
        let (fields, source) = line.split_once(" - ").unwrap_or((line, ""));
        let line_id = fields.split_once(' ').map_or(fields, |(id, _)| id);
        if line_id == mount_id {
            let fstype = source.split_once(' ').map_or(source, |(fs, _)| fs);
            if !fstype.is_empty() {
                return Some(fstype.to_owned());
            }
            return None;
        }
    }
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_linux_local_fs(fs_magic: Option<u64>, fstype: Option<&str>) -> bool {
    matches!(
        (fs_magic, fstype),
        (Some(magic), Some(fs))
            if LINUX_LOCAL_FS_MAGICS.contains(&magic) && LINUX_LOCAL_FSTYPES.contains(&fs)
    )
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn is_macos_local_fs(f_flags: u32, raw_fstype: &[u8]) -> bool {
    if (f_flags & MACOS_MNT_LOCAL) == 0 {
        return false;
    }
    let end = raw_fstype
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_fstype.len());
    let lower: Vec<u8> = raw_fstype[..end]
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();
    MACOS_LOCAL_FS_TYPES.contains(&lower.as_slice())
}

// ---- Two-Stage Lazy Pure Rule 6 Liveness Evaluator ----

/// Stage 1 pure Rule 6 scope evaluator (zero OS syscalls) for a record that a reader accepted.
pub(crate) fn evaluate_liveness_scope(
    owner: &OwnerIdentity,
    local: &LocalLivenessScope<'_>,
    token_utc: Option<f64>,
) -> LivenessAction {
    let linux = local.platform == PlatformOs::Linux;
    let windows = local.platform == PlatformOs::Win32;
    if owner.host.as_deref() != Some(local.host)
        || owner.machine_id.as_deref() != local.machine_id
        || owner.pidns.as_deref() != local.pidns
        || (linux && local.pidns.is_none())
        || (windows && local.machine_id.is_none())
    {
        return LivenessAction::Unknown;
    }
    if windows {
        return LivenessAction::NeedPidProbe;
    }
    let (Some(recorded_boot), Some(local_boot)) = (owner.boot_id.as_deref(), local.boot_id) else {
        return LivenessAction::Unknown;
    };
    if recorded_boot != local_boot {
        let generic_host = GENERIC_HOST_NAMES
            .iter()
            .any(|name| name.eq_ignore_ascii_case(local.host));
        let proof_is_possible = local.machine_id.is_some()
            && !generic_host
            && (!linux || local.pidns == Some(INITIAL_PIDNS))
            && token_utc.is_some();
        return if proof_is_possible {
            LivenessAction::NeedEarlierBootCheck
        } else {
            LivenessAction::Unknown
        };
    }
    if linux {
        let Some(local_timens) = local.timens else {
            return LivenessAction::Unknown;
        };
        if owner.timens.as_deref() != Some(local_timens).filter(|&ns| ns != TIMENS_UNSUPPORTED) {
            return LivenessAction::Unknown;
        }
    }
    if owner.pid <= MAX_POSIX_PID {
        LivenessAction::NeedPidProbe
    } else {
        LivenessAction::Unknown
    }
}

/// Stage 2a pure Rule 6.2 decision after checking verified local FS and current boot time.
pub(crate) fn evaluate_earlier_boot(
    is_verified_local_fs: bool,
    boot_time_utc: Option<f64>,
    token_utc: Option<f64>,
) -> EarlierBootVerdict {
    match (boot_time_utc, token_utc) {
        (Some(boot), Some(token))
            if is_verified_local_fs && token < boot - EARLIER_BOOT_MARGIN_S =>
        {
            EarlierBootVerdict::Dead
        }
        _ => EarlierBootVerdict::Unknown,
    }
}

/// Stage 2b pure Rule 6.3 / 6.4 PID-identity classifier.
pub(crate) fn evaluate_pid_probe(
    platform: PlatformOs,
    state: PidProbeState,
    actual_start: Option<u64>,
    expected_start: Option<u64>,
) -> PidIdentityVerdict {
    match state {
        PidProbeState::Unknown => return PidIdentityVerdict::Unknown,
        PidProbeState::Dead => return PidIdentityVerdict::Dead,
        PidProbeState::Alive => {}
    }
    let (Some(expected), Some(actual)) = (expected_start, actual_start) else {
        return PidIdentityVerdict::Unverified;
    };
    let tolerance = if platform == PlatformOs::Linux {
        0
    } else {
        START_TOLERANCE_MS
    };
    if expected.abs_diff(actual) <= tolerance {
        PidIdentityVerdict::Verified
    } else if expected < actual {
        PidIdentityVerdict::Dead
    } else {
        PidIdentityVerdict::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::Value;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn resolve_conformance_dir() -> Option<PathBuf> {
        if let Ok(explicit) = std::env::var("XFLOCK_CONFORMANCE_DIR") {
            let p = PathBuf::from(&explicit);
            assert!(
                p.join("vectors").is_dir(),
                "XFLOCK_CONFORMANCE_DIR={explicit:?} is set but missing vectors/ directory"
            );
            return Some(p);
        }
        let default_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../conformance");
        if default_dir.join("vectors").is_dir() {
            Some(default_dir)
        } else {
            // Gracefully skip only when running outside the repo (e.g. unpacked .crate).
            None
        }
    }

    fn load_vector_doc(name: &str) -> Option<Value> {
        let dir = resolve_conformance_dir()?;
        let path = dir.join("vectors").join(name);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        Some(
            serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("failed parsing {}: {e}", path.display())),
        )
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex string must have even length");
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    /// The owner members of a record or a vector as JSON.
    fn owner_fields(raw: &Value) -> OwnerIdentity {
        let text = |key: &str| raw[key].as_str().map(str::to_owned);
        OwnerIdentity {
            host: text("host"),
            pid: u32::try_from(raw["pid"].as_u64().unwrap()).unwrap(),
            machine_id: text("machine_id"),
            boot_id: text("boot_id"),
            pidns: text("pidns"),
            timens: text("timens"),
            start: raw["start"].as_u64(),
        }
    }

    fn local_scope(raw: &Value) -> LocalLivenessScope<'_> {
        LocalLivenessScope {
            platform: parse_platform(raw["platform"].as_str().unwrap()),
            host: raw["host"].as_str().unwrap_or(""),
            machine_id: raw["machine_id"].as_str(),
            pidns: raw["pidns"].as_str(),
            boot_id: raw["boot_id"].as_str(),
            timens: raw["timens"].as_str(),
        }
    }

    fn action_name(action: LivenessAction) -> &'static str {
        match action {
            LivenessAction::Unknown => "unknown",
            LivenessAction::NeedEarlierBootCheck => "need_earlier_boot_check",
            LivenessAction::NeedPidProbe => "need_pid_probe",
        }
    }

    fn parse_probe_state(s: &str) -> PidProbeState {
        match s {
            "alive" => PidProbeState::Alive,
            "dead" => PidProbeState::Dead,
            "unknown" => PidProbeState::Unknown,
            other => panic!("unknown probe state {other:?}"),
        }
    }

    fn verdict_name(verdict: PidIdentityVerdict) -> Option<&'static str> {
        match verdict {
            PidIdentityVerdict::Verified => Some("verified"),
            PidIdentityVerdict::Unverified => Some("unverified"),
            PidIdentityVerdict::Dead => Some("dead"),
            PidIdentityVerdict::Unknown => None,
        }
    }

    fn parse_platform(s: &str) -> PlatformOs {
        match s {
            "linux" => PlatformOs::Linux,
            "darwin" => PlatformOs::Darwin,
            "win32" => PlatformOs::Win32,
            _ => PlatformOs::Other,
        }
    }

    #[test]
    fn tier1_vectors_tokens() {
        let Some(doc) = load_vector_doc("tokens.json") else {
            return;
        };
        let token_cases = doc["token_cases"].as_array().unwrap();
        assert_ne!(token_cases.len(), 0);
        for case in token_cases {
            let cid = case["id"].as_str().unwrap();
            let inp = case["input"].as_str().unwrap();
            let exp = &case["expected"];
            assert_eq!(
                is_valid_token(inp),
                exp["valid_token"].as_bool().unwrap(),
                "{cid}"
            );
            let actual_ts = parse_token_timestamp_utc(inp);
            match exp["timestamp_utc"].as_f64() {
                None => assert_eq!(actual_ts, None, "{cid}"),
                Some(exp_ts) => {
                    let got = actual_ts.unwrap_or_else(|| panic!("{cid}: expected timestamp"));
                    assert!(
                        (got - exp_ts).abs() <= 1e-6,
                        "{cid}: got={got} exp={exp_ts}"
                    );
                }
            }
        }

        let filename_cases = doc["filename_cases"].as_array().unwrap();
        assert_ne!(filename_cases.len(), 0);
        for case in filename_cases {
            let cid = case["id"].as_str().unwrap();
            let filename = case["filename"].as_str().unwrap();
            let mut matched: Option<(&str, &str)> = None;
            for (kind, tok) in [
                ("owner", match_owner_file(filename)),
                ("stage", match_stage_entry(filename)),
                ("retire", match_retire_entry(filename)),
                ("clean", match_clean_entry(filename)),
                ("init", match_init_entry(filename)),
            ] {
                if let Some(t) = tok {
                    assert!(
                        matched.is_none(),
                        "{cid}: multiple matches for {filename:?}"
                    );
                    matched = Some((kind, t));
                }
            }
            assert_eq!(
                matched.map(|m| m.0),
                case["expected"]["kind"].as_str(),
                "{cid}"
            );
            assert_eq!(
                matched.map(|m| m.1),
                case["expected"]["token"].as_str(),
                "{cid}"
            );
        }
    }

    #[test]
    fn tier1_vectors_names_and_paths() {
        let Some(doc) = load_vector_doc("names_and_paths.json") else {
            return;
        };
        for case in doc["lock_name_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let inp = case["input"].as_str().unwrap();
            assert_eq!(
                is_valid_lock_name(inp),
                case["expected"]["valid"].as_bool().unwrap(),
                "{cid}"
            );
        }

        for case in doc["lock_path_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let inp = case["input"].as_str().unwrap();
            let valid = validate_lock_path(Path::new(inp)).is_ok();
            assert_eq!(valid, case["expected"]["valid"].as_bool().unwrap(), "{cid}");
        }

        for case in doc["win_lock_path_cases"].as_array().unwrap() {
            let split = split_win_lock_path(case["input"].as_str().unwrap())
                .filter(|(_, name)| is_valid_lock_name(name));
            let refused_for = case["expected"]["reason"].as_str();
            assert_eq!(
                split.is_some(),
                refused_for != Some("no_lock_name"),
                "{}",
                case["id"]
            );
            // Otherwise the working directory is what is not supported.
            if case["cwd_independent"].as_bool().unwrap() {
                if let Some((path, _)) = split {
                    let supported = is_supported_win_path(path.to_str().unwrap());
                    assert_eq!(supported, refused_for.is_none(), "{}", case["id"]);
                }
            }
        }

        // Windows itself anchors a path. It takes the real working directory for the other cases,
        // which `windows_relative_forms_are_anchored_like_the_working_directory` checks.
        #[cfg(windows)]
        for case in doc["win_lock_path_cases"].as_array().unwrap() {
            if !case["cwd_independent"].as_bool().unwrap() {
                continue;
            }
            let cid = case["id"].as_str().unwrap();
            let expected = &case["expected"];
            let path = validate_lock_path(Path::new(case["input"].as_str().unwrap())).ok();
            assert_eq!(
                path.is_some(),
                expected["valid"].as_bool().unwrap(),
                "{cid}"
            );
            assert_eq!(
                path.as_ref().map(|path| path.to_str().unwrap()),
                expected["anchored"].as_str(),
                "{cid}"
            );
        }

        // A new list of cases must be read above, and must not pass unseen.
        let lists: Vec<&str> = doc
            .as_object()
            .unwrap()
            .iter()
            .filter_map(|(key, value)| value.is_array().then_some(key.as_str()))
            .collect();
        assert_eq!(
            BTreeSet::from_iter(lists),
            BTreeSet::from(["lock_name_cases", "lock_path_cases", "win_lock_path_cases",])
        );
    }

    #[test]
    fn tier1_vectors_owner_records() {
        let Some(doc) = load_vector_doc("owner_records.json") else {
            return;
        };
        let filename_token = doc["filename_token"].as_str();
        for case in doc["cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let exp = &case["expected"];
            // One byte for each character.
            let raw = case["raw"].as_str().unwrap().chars();
            let raw: Vec<u8> = raw.map(|c| u8::try_from(c).unwrap()).collect();
            let res = parse_owner_record_with_detail(&raw, "owner record", filename_token);
            if !exp["valid"].as_bool().unwrap() {
                let err = res.expect_err(cid);
                let unsupported = exp["unsupported_format"].as_bool().unwrap();
                assert_eq!(
                    err.starts_with(UNSUPPORTED_FORMAT_DETAIL),
                    unsupported,
                    "{cid}: {err}"
                );
                if unsupported {
                    let parsed: Value = serde_json::from_slice(&raw).unwrap();
                    let raw_format = parsed["xflock"].as_str().unwrap();
                    assert_eq!(
                        err,
                        format!("{UNSUPPORTED_FORMAT_DETAIL}: {raw_format}"),
                        "{cid}"
                    );
                }
                continue;
            }
            let rec = res.unwrap_or_else(|e| panic!("{cid}: {e}"));
            let owner = &rec.owner;
            assert_eq!(*owner, owner_fields(exp), "{cid}");
            // What a writer writes, every reader reads as the same record.
            let written = serialize_owner_record(&rec.token, owner);
            assert_eq!(
                parse_owner_record(&written, filename_token),
                Some(rec),
                "{cid}"
            );
        }
    }

    #[test]
    fn tier1_vectors_hmac_machine_id() {
        let Some(doc) = load_vector_doc("hmac_machine_id.json") else {
            return;
        };
        assert_eq!(
            doc["hmac_message"].as_str().unwrap().as_bytes(),
            MACHINE_ID_HMAC_MESSAGE
        );
        assert_eq!(
            doc["hex_chars"].as_u64().unwrap(),
            MACHINE_ID_HEX_CHARS as u64
        );

        for case in doc["hmac_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let raw = if let Some(s) = case.get("input_utf8").and_then(Value::as_str) {
                s.as_bytes().to_vec()
            } else {
                decode_hex(case["input_hex"].as_str().unwrap())
            };
            assert_eq!(
                hash_machine_id(&raw),
                case["expected"]["machine_id"].as_str().unwrap(),
                "{cid}"
            );
        }

        for case in doc["linux_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let norm = normalize_linux_machine_id(case["raw_utf8"].as_str().unwrap().as_bytes());
            let exp = &case["expected"];
            match exp["normalized_utf8"].as_str() {
                None => {
                    assert_eq!(norm, None, "{cid}");
                    assert!(exp["machine_id"].is_null(), "{cid}");
                }
                Some(exp_norm) => {
                    let norm_bytes = norm.unwrap_or_else(|| panic!("{cid}: expected normalized"));
                    assert_eq!(norm_bytes.as_slice(), exp_norm.as_bytes(), "{cid}");
                    assert_eq!(
                        hash_machine_id(&norm_bytes),
                        exp["machine_id"].as_str().unwrap(),
                        "{cid}"
                    );
                }
            }
        }

        for case in doc["macos_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let formatted =
                format_macos_machine_id(&decode_hex(case["uuid_hex"].as_str().unwrap()));
            let exp = &case["expected"];
            match exp["formatted_utf8"].as_str() {
                None => {
                    assert_eq!(formatted, None, "{cid}");
                    assert!(exp["machine_id"].is_null(), "{cid}");
                }
                Some(exp_fmt) => {
                    let fmt_bytes =
                        formatted.unwrap_or_else(|| panic!("{cid}: expected formatted"));
                    assert_eq!(fmt_bytes.as_slice(), exp_fmt.as_bytes(), "{cid}");
                    assert_eq!(
                        hash_machine_id(&fmt_bytes),
                        exp["machine_id"].as_str().unwrap(),
                        "{cid}"
                    );
                }
            }
        }

        for case in doc["windows_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let norm = normalize_windows_machine_id(case["raw_utf8"].as_str().unwrap());
            let exp = &case["expected"];
            match exp["normalized_utf8"].as_str() {
                None => {
                    assert_eq!(norm, None, "{cid}");
                    assert!(exp["machine_id"].is_null(), "{cid}");
                }
                Some(exp_norm) => {
                    let norm_bytes = norm.unwrap_or_else(|| panic!("{cid}: expected normalized"));
                    assert_eq!(norm_bytes.as_slice(), exp_norm.as_bytes(), "{cid}");
                    assert_eq!(
                        hash_machine_id(&norm_bytes),
                        exp["machine_id"].as_str().unwrap(),
                        "{cid}"
                    );
                }
            }
        }
    }

    /// A start time that no record can hold says nothing about a recycled PID.
    #[test]
    fn proc_stat_start_time_out_of_range_is_unknown_and_never_judged() {
        let judge = |start: &str| {
            let raw = format!("42 (x) S{} {start} 0 0", " 0".repeat(18));
            let (alive, actual) = parse_linux_proc_stat(&raw).unwrap();
            assert!(alive);
            evaluate_pid_probe(
                PlatformOs::Linux,
                PidProbeState::Alive,
                actual,
                Some(MAX_RECORD_INT),
            )
        };
        for huge in ["9007199254740992", &"9".repeat(401)] {
            assert_eq!(judge(huge), PidIdentityVerdict::Unverified, "{huge}");
        }
        assert_eq!(judge("9007199254740991"), PidIdentityVerdict::Verified);
    }

    #[test]
    fn tier1_vectors_proc_and_mountinfo() {
        let Some(doc) = load_vector_doc("proc_and_mountinfo.json") else {
            return;
        };

        for case in doc["nstgid_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            #[expect(clippy::cast_possible_truncation, reason = "test pid fits in u32")]
            let pid = case["pid"].as_u64().unwrap() as u32;
            assert_eq!(
                nstgid_names_only(case["status"].as_str().unwrap(), pid),
                case["expected"].as_bool(),
                "{cid}"
            );
        }

        for case in doc["btime_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                parse_linux_btime(case["proc_stat"].as_str().unwrap()),
                case["expected"].as_u64(),
                "{cid}"
            );
        }

        for case in doc["proc_stat_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let exp = &case["expected"];
            assert_eq!(
                parse_linux_proc_stat(case["raw"].as_str().unwrap()),
                exp["alive"]
                    .as_bool()
                    .map(|alive| (alive, exp["start"].as_u64())),
                "{cid}"
            );
        }

        for case in doc["mountinfo_unescape_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                unescape_mountinfo_path(case["raw"].as_str().unwrap()),
                case["expected"].as_str().unwrap(),
                "{cid}"
            );
        }

        for case in doc["mountinfo_covers_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                mountinfo_covers_path(
                    case["mountinfo"].as_str().unwrap(),
                    case["target_posix"].as_str().unwrap(),
                ),
                case["expected"].as_bool().unwrap(),
                "{cid}"
            );
        }

        for case in doc["fdinfo_mnt_id_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                parse_linux_fdinfo_mnt_id(case["fdinfo"].as_str().unwrap()).as_deref(),
                case["expected"].as_str(),
                "{cid}"
            );
        }

        for case in doc["mountinfo_fstype_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                parse_linux_mountinfo_fstype(
                    case["mountinfo"].as_str().unwrap(),
                    case["mount_id"].as_str().unwrap(),
                )
                .as_deref(),
                case["expected"].as_str(),
                "{cid}"
            );
        }

        for case in doc["linux_local_fs_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                is_linux_local_fs(case["fs_magic"].as_u64(), case["fstype"].as_str()),
                case["expected"].as_bool().unwrap(),
                "{cid}"
            );
        }

        for case in doc["macos_local_fs_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            #[expect(clippy::cast_possible_truncation, reason = "f_flags fits in u32")]
            let flags = case["f_flags"].as_u64().unwrap() as u32;
            assert_eq!(
                is_macos_local_fs(flags, case["raw_fstype_utf8"].as_str().unwrap().as_bytes()),
                case["expected"].as_bool().unwrap(),
                "{cid}"
            );
        }
    }

    #[test]
    fn tier1_vectors_liveness_rule6() {
        let Some(doc) = load_vector_doc("liveness_rule6.json") else {
            return;
        };

        for case in doc["local_boot_id_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                normalize_boot_id(case["raw"].as_str().unwrap()).as_deref(),
                case["expected"].as_str(),
                "{cid}"
            );
        }

        for case in doc["stage1_scope_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let action = evaluate_liveness_scope(
                &owner_fields(&case["owner"]),
                &local_scope(&case["local"]),
                case["token_utc"].as_f64(),
            );
            assert_eq!(
                Some(action_name(action)),
                case["expected"].as_str(),
                "{cid}"
            );
        }

        for case in doc["stage2a_earlier_boot_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let verdict = evaluate_earlier_boot(
                case["is_verified_local_fs"].as_bool().unwrap(),
                case["boot_time_utc"].as_f64(),
                case["token_utc"].as_f64(),
            );
            let exp = match case["expected"].as_str().unwrap() {
                "dead" => EarlierBootVerdict::Dead,
                "unknown" => EarlierBootVerdict::Unknown,
                other => panic!("{cid}: unknown verdict {other:?}"),
            };
            assert_eq!(verdict, exp, "{cid}");
        }

        for case in doc["stage2b_pid_probe_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let verdict = evaluate_pid_probe(
                parse_platform(case["platform"].as_str().unwrap()),
                parse_probe_state(case["state"].as_str().unwrap()),
                case["actual_start"].as_u64(),
                case["expected_start"].as_u64(),
            );
            assert_eq!(
                verdict_name(verdict),
                case["expected_verdict"].as_str(),
                "{cid}"
            );
        }
    }

    fn arb_valid_token() -> impl Strategy<Value = String> {
        (
            0i64..4_102_444_800i64,
            0u32..1_000_000u32,
            prop::array::uniform12(any::<u8>()),
        )
            .prop_map(|(secs, micros, rand)| format_token(secs, micros, rand))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(150))]

        #[test]
        fn prop_valid_tokens_round_trip_utc(token in arb_valid_token()) {
            prop_assert!(is_valid_token(&token));
            let ts = parse_token_timestamp_utc(&token);
            prop_assert!(ts.is_some());
            prop_assert!(ts.unwrap().is_finite());
            prop_assert!(token.len() <= 48);
            let fname = owner_filename(&token);
            prop_assert_eq!(match_owner_file(&fname), Some(token.as_str()));
        }

        #[test]
        fn prop_impossible_calendar_tokens_fail_closed_utc(
            year in 1970u32..=2100,
            month in 13u32..=99,
            day in 1u32..=99,
            rand in "[0-9a-z]{1,12}",
        ) {
            let tok = format!("{year:04}{month:02}{day:02}T000000Z-000000-{rand}");
            prop_assert!(is_valid_token(&tok));
            prop_assert_eq!(parse_token_timestamp_utc(&tok), None);
        }

        #[test]
        fn prop_windows_device_names_rejected(
            base in prop::sample::select(vec![
                "CON", "PRN", "AUX", "NUL",
                "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
            ]),
            ext in prop::sample::select(vec!["", ".lock", ".txt", ".json"]),
            lower in any::<bool>(),
        ) {
            let stem = if lower { base.to_ascii_lowercase() } else { base.to_owned() };
            let candidate = format!("{stem}{ext}");
            prop_assert!(!is_valid_lock_name(&candidate));
        }

        #[test]
        fn prop_machine_id_hmac_always_32_lowercase_hex(raw_bytes in prop::collection::vec(any::<u8>(), 1..=64)) {
            let digest = hash_machine_id(&raw_bytes);
            prop_assert_eq!(digest.len(), 32);
            prop_assert!(digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            prop_assert_eq!(digest, hash_machine_id(&raw_bytes));
        }

        #[test]
        fn prop_earlier_boot_respects_local_fs_and_margin(
            boot_time in 1_000_000.0f64..3_000_000_000.0f64,
            delta in -3600.0f64..3600.0f64,
            local_fs in any::<bool>(),
        ) {
            let token_utc = boot_time + delta;
            let verdict = evaluate_earlier_boot(local_fs, Some(boot_time), Some(token_utc));
            if !local_fs || token_utc >= boot_time - EARLIER_BOOT_MARGIN_S {
                prop_assert_eq!(verdict, EarlierBootVerdict::Unknown);
            } else {
                prop_assert_eq!(verdict, EarlierBootVerdict::Dead);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_lock_path_needs_text_only_in_its_final_name() {
        use std::os::unix::ffi::OsStrExt;

        let path = |raw: &'static [u8]| Path::new(std::ffi::OsStr::from_bytes(raw));
        let anchored = validate_lock_path(path(b"/srv/parent_\xff_dir/valid.lock/")).unwrap();
        assert_eq!(
            anchored.as_os_str().as_bytes(),
            b"/srv/parent_\xff_dir/valid.lock"
        );
        let relative = validate_lock_path(path(b"parent_\xff_dir/valid.lock")).unwrap();
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(relative, cwd.join(path(b"parent_\xff_dir/valid.lock")));

        let err = validate_lock_path(path(b"/srv/ok/bad_\xff.lock")).unwrap_err();
        assert!(matches!(err, LockError::InvalidInput { .. }), "{err:?}");
        assert!(
            err.to_string().contains("'/srv/ok/bad_\u{fffd}.lock'"),
            "{err}"
        );
    }

    /// Any one character before `:` is a drive, as in Python, and not a part of the name.
    #[test]
    fn windows_drive_is_any_character_before_a_colon() {
        fn name(raw: &str) -> Option<&str> {
            split_win_lock_path(raw).map(|(_, name)| name)
        }
        for drive in ["C:", "c:", "1:", "é:", "€:", "::", " :", "\u{1f512}:"] {
            assert_eq!(name(drive), Some(""), "{drive}");
            for rest in ["x.lock", r"\x.lock", "/dir/x.lock", r"dir\x.lock\"] {
                assert_eq!(
                    name(&format!("{drive}{rest}")),
                    Some("x.lock"),
                    "{drive}{rest}"
                );
            }
            assert_eq!(
                name(&format!("{drive}nul.lock")),
                Some("nul.lock"),
                "{drive}"
            );
        }
        // Not at the start of the path, it is a part of a name.
        for raw in [r"\1:x", r".\1:x", "/dir/1:x", "C:1:x", r"\\?\C:\1:x"] {
            assert_eq!(name(raw), Some("1:x"), "{raw}");
        }
        assert_eq!(name("ab:x"), Some("ab:x"));
        assert_eq!(name(r"\:x"), Some(":x"));
    }

    /// The share after a verbatim prefix is no part of the name in any letter case, as in Python.
    #[test]
    fn windows_verbatim_share_prefix_matches_in_any_letter_case() {
        fn name(raw: &str) -> Option<&str> {
            split_win_lock_path(raw).map(|(_, name)| name)
        }
        for prefix in [r"\\?\UNC\", r"\\?\unc\", "//?/Unc/"] {
            assert_eq!(name(&format!(r"{prefix}server")), None, "{prefix}");
            assert_eq!(
                name(&format!(r"{prefix}server\share")),
                Some(""),
                "{prefix}"
            );
            assert_eq!(
                name(&format!(r"{prefix}server\share\x.lock")),
                Some("x.lock"),
                "{prefix}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_drive_that_is_not_a_letter_is_refused() {
        for raw in [
            r"1:\x.lock",
            "1:/dir/x.lock",
            "1:x.lock",
            r"é:\x.lock",
            r"\\?\1:\x.lock",
            r"\\.\UNC\server\share\x.lock",
        ] {
            let err = validate_lock_path(Path::new(raw)).unwrap_err();
            assert!(
                err.to_string().contains("unsupported lock path"),
                "{raw}: {err}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_relative_forms_are_anchored_like_the_working_directory() {
        let cwd = std::env::current_dir().unwrap();
        for raw in ["x.lock", r".\x.lock", "./x.lock"] {
            let anchored = validate_lock_path(Path::new(raw)).unwrap();
            assert_eq!(anchored, cwd.join("x.lock"), "{raw}");
        }
    }

    #[test]
    fn leading_dot_and_locktmp_suffix_rules() {
        for accepted in [
            ".xflock",
            ".app.lock",
            ".cache.lock",
            ".NUL",
            ".con.lock",
            "..a",
            ".a-b_c",
            "locktmp",
            ".locktmp",
            ".LOCKTMP",
            ".foo.locktmp",
            ".foo.LOCKTMP",
            "foo.locktmp",
            "foo.LockTmp",
            ".app.locktmp.bak",
        ] {
            assert!(
                is_valid_lock_name(accepted),
                "expected accepted: {accepted:?}"
            );
        }
        for rejected in [
            ".",
            "..",
            "...",
            ".foo.",
            "-app.lock",
            "NUL.lock",
            "COM1.lock",
        ] {
            assert!(
                !is_valid_lock_name(rejected),
                "expected rejected: {rejected:?}"
            );
        }
        assert_eq!(
            held_dir(Path::new("/tmp/.app.lock")),
            PathBuf::from("/tmp/.app.lock/held")
        );
        assert_eq!(
            marker_file(Path::new("/tmp/.app.lock")),
            PathBuf::from("/tmp/.app.lock/.xflock-f02")
        );
    }

    #[test]
    fn protocol_edge_cases_paths_tokens_and_linux_parsers() {
        // A NUL is rejected everywhere, and so is a path without a final name.
        for bad in ["/tmp/bad\0name.lock", "/tmp/bad\0dir/x.lock", "", "/", "//"] {
            assert!(validate_lock_path(Path::new(bad)).is_err(), "{bad:?}");
        }
        // Drive/UNC roots and drive-relative reserved names must be rejected on Windows.
        #[cfg(windows)]
        {
            for bad in [
                r"C:\",
                "C:",
                r"\\?\C:\",
                r"\\server\share\",
                r"\\server\share",
                "C:nul.lock",
                "C:.foo.locktmp",
                "C:.",
                "C:..",
                "C:app.lock",
                r"C:sub\app.lock",
                r"\app.lock",
                "/app.lock",
            ] {
                assert!(
                    validate_lock_path(Path::new(bad)).is_err(),
                    "expected rejection for {bad:?}"
                );
            }
        }
        // Extreme timestamps clamp to valid UTC calendar dates (never e.g. 19700229 or 99990229).
        let lo = format_token(-999_999_999, 0, [0u8; 12]);
        assert!(lo.starts_with("19700101T000000Z-"));
        assert!(parse_token_timestamp_utc(&lo).is_some());
        let hi = format_token(i64::MAX / 2, 0, [0u8; 12]);
        assert!(hi.starts_with("99991231T235959Z-"));
        assert!(parse_token_timestamp_utc(&hi).is_some());
        // Octal escapes above 0377 decode as Unicode code points without u8 wrap.
        assert_eq!(unescape_mountinfo_path(r"/a\400b"), "/a\u{100}b");
        // NStgid requires whitespace after the colon (matching Python `line.split()[1:]`).
        assert_eq!(nstgid_names_only("NStgid:123\n", 123), Some(false));
        assert_eq!(nstgid_names_only("NStgid:\n", 123), Some(false));
        assert_eq!(nstgid_names_only("NStgid:\t123\n", 123), Some(true));
    }

    fn encode_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0F) as usize]));
        }
        out
    }

    fn eval_diff_fuzz_case(case: &Value) -> Value {
        let family = case["family"].as_str().expect("missing family");
        let inp = &case["input"];
        match family {
            "token" => {
                let raw = inp["raw"].as_str().expect("token.raw");
                let valid = is_valid_token(raw);
                let ts = parse_token_timestamp_utc(raw);
                serde_json::json!({
                    "valid": valid,
                    "timestamp_utc": ts,
                })
            }
            "name" => {
                let raw = inp["raw"].as_str().expect("name.raw");
                let valid = is_valid_lock_name(raw);
                serde_json::json!({
                    "valid_lock_name": valid,
                })
            }
            "file_name" => {
                let raw = inp["raw"].as_str().expect("file_name.raw");
                serde_json::json!({
                    "owner": match_owner_file(raw),
                    "stage": match_stage_entry(raw),
                    "retire": match_retire_entry(raw),
                    "clean": match_clean_entry(raw),
                    "init": match_init_entry(raw),
                })
            }
            "serialize" => {
                let written = serialize_owner_record(
                    inp["token"].as_str().expect("serialize.token"),
                    &owner_fields(&inp["owner"]),
                );
                serde_json::json!({ "written": String::from_utf8(written).expect("UTF-8") })
            }
            "owner_json" => {
                let raw = decode_hex(inp["raw_hex"].as_str().expect("owner_json.raw_hex"));
                let filename_token = inp["filename_token"].as_str();
                match parse_owner_record_with_detail(&raw, "owner record", filename_token) {
                    Ok(rec) => serde_json::json!({
                        "valid": true,
                        "unsupported_format": false,
                        "record": {
                            "xflock": RECORD_FORMAT,
                            "token": rec.token,
                            "host": rec.owner.host,
                            "pid": rec.owner.pid,
                            "machine_id": rec.owner.machine_id,
                            "boot_id": rec.owner.boot_id,
                            "pidns": rec.owner.pidns,
                            "timens": rec.owner.timens,
                            "start": rec.owner.start,
                        },
                    }),
                    Err(detail) => serde_json::json!({
                        "valid": false,
                        "unsupported_format": detail.starts_with(UNSUPPORTED_FORMAT_DETAIL),
                    }),
                }
            }
            "hmac" => match inp["op"].as_str().expect("hmac.op") {
                "hash" => {
                    let raw = decode_hex(inp["raw_hex"].as_str().expect("hmac.raw_hex"));
                    serde_json::json!({
                        "machine_id": hash_machine_id(&raw),
                    })
                }
                "linux" => {
                    let raw = decode_hex(inp["raw_hex"].as_str().expect("hmac.linux.raw_hex"));
                    match normalize_linux_machine_id(&raw) {
                        Some(norm) => serde_json::json!({
                            "normalized_hex": encode_hex(&norm),
                            "machine_id": hash_machine_id(&norm),
                        }),
                        None => serde_json::json!({
                            "normalized_hex": Value::Null,
                            "machine_id": Value::Null,
                        }),
                    }
                }
                "windows" => {
                    let raw = inp["raw"].as_str().expect("hmac.windows.raw");
                    match normalize_windows_machine_id(raw) {
                        Some(norm) => serde_json::json!({
                            "normalized_hex": encode_hex(&norm),
                            "machine_id": hash_machine_id(&norm),
                        }),
                        None => serde_json::json!({
                            "normalized_hex": Value::Null,
                            "machine_id": Value::Null,
                        }),
                    }
                }
                "macos" => {
                    let raw = decode_hex(inp["uuid_hex"].as_str().expect("hmac.macos.uuid_hex"));
                    match format_macos_machine_id(&raw) {
                        Some(fmt) => serde_json::json!({
                            "formatted_hex": encode_hex(&fmt),
                            "machine_id": hash_machine_id(&fmt),
                        }),
                        None => serde_json::json!({
                            "formatted_hex": Value::Null,
                            "machine_id": Value::Null,
                        }),
                    }
                }
                other => panic!("unknown hmac op {other:?}"),
            },
            "proc_mount" => match inp["op"].as_str().expect("proc_mount.op") {
                "proc_stat" => {
                    let raw = inp["raw"].as_str().expect("proc_stat.raw");
                    match parse_linux_proc_stat(raw) {
                        Some((alive, start)) => serde_json::json!({
                            "parsed": { "alive": alive, "start": start },
                        }),
                        None => serde_json::json!({ "parsed": Value::Null }),
                    }
                }
                "nstgid" => {
                    let status = inp["status"].as_str().expect("nstgid.status");
                    let pid = u32::try_from(inp["pid"].as_u64().expect("nstgid.pid"))
                        .expect("nstgid.pid fits in u32");
                    serde_json::json!({
                        "result": nstgid_names_only(status, pid),
                    })
                }
                "btime" => {
                    let proc_stat = inp["proc_stat"].as_str().expect("btime.proc_stat");
                    serde_json::json!({
                        "btime": parse_linux_btime(proc_stat),
                    })
                }
                "fdinfo" => {
                    let fdinfo = inp["fdinfo"].as_str().expect("fdinfo.fdinfo");
                    serde_json::json!({ "mount_id": parse_linux_fdinfo_mnt_id(fdinfo) })
                }
                "fstype" => {
                    let mountinfo = inp["mountinfo"].as_str().expect("fstype.mountinfo");
                    let mount_id = inp["mount_id"].as_str().expect("fstype.mount_id");
                    serde_json::json!({
                        "fstype": parse_linux_mountinfo_fstype(mountinfo, mount_id),
                    })
                }
                "unescape" => {
                    let raw = inp["raw"].as_str().expect("unescape.raw");
                    serde_json::json!({
                        "unescaped": unescape_mountinfo_path(raw),
                    })
                }
                "covers" => {
                    let mountinfo = inp["mountinfo"].as_str().expect("covers.mountinfo");
                    let target = inp["target_posix"].as_str().expect("covers.target_posix");
                    serde_json::json!({
                        "covered": mountinfo_covers_path(mountinfo, target),
                    })
                }
                other => panic!("unknown proc_mount op {other:?}"),
            },
            "local_fs" => match inp["op"].as_str().expect("local_fs.op") {
                "linux" => serde_json::json!({
                    "local": is_linux_local_fs(inp["magic"].as_u64(), inp["fstype"].as_str()),
                }),
                "macos" => {
                    let flags = u32::try_from(inp["flags"].as_u64().expect("macos.flags"))
                        .expect("macos.flags fits in u32");
                    let fstype = decode_hex(inp["fstype_hex"].as_str().expect("macos.fstype_hex"));
                    serde_json::json!({ "local": is_macos_local_fs(flags, &fstype) })
                }
                other => panic!("unknown local_fs op {other:?}"),
            },
            "rule6" => match inp["op"].as_str().expect("rule6.op") {
                "scope" => {
                    let action = evaluate_liveness_scope(
                        &owner_fields(&inp["owner"]),
                        &local_scope(&inp["local"]),
                        inp["token_utc"].as_f64(),
                    );
                    serde_json::json!({ "action": action_name(action) })
                }
                "earlier_boot" => {
                    let verdict = evaluate_earlier_boot(
                        inp["is_verified_local_fs"]
                            .as_bool()
                            .expect("is_verified_local_fs"),
                        inp["boot_time_utc"].as_f64(),
                        inp["token_utc"].as_f64(),
                    );
                    let label = match verdict {
                        EarlierBootVerdict::Dead => "dead",
                        EarlierBootVerdict::Unknown => "unknown",
                    };
                    serde_json::json!({ "verdict": label })
                }
                "pid_probe" => {
                    let verdict = evaluate_pid_probe(
                        parse_platform(inp["platform"].as_str().expect("pid_probe.platform")),
                        parse_probe_state(inp["state"].as_str().expect("pid_probe.state")),
                        inp["actual_start"].as_u64(),
                        inp["expected_start"].as_u64(),
                    );
                    serde_json::json!({ "verdict": verdict_name(verdict) })
                }
                "boot_id" => serde_json::json!({
                    "boot_id": normalize_boot_id(inp["raw"].as_str().expect("boot_id.raw")),
                }),
                other => panic!("unknown rule6 op {other:?}"),
            },
            // Only paths that are absolute on this host: Rust has no working directory to pass in.
            "lock_path" => {
                let raw = inp["raw"].as_str().expect("lock_path.raw");
                let anchored = validate_lock_path(Path::new(raw)).ok();
                serde_json::json!({
                    "valid": anchored.is_some(),
                    "anchored": anchored.map(|path| path.to_str().expect("UTF-8").to_owned()),
                })
            }
            other => panic!("unknown diff_fuzz family {other:?}"),
        }
    }

    #[test]
    fn diff_fuzz_layer0_batch() {
        let input_env = std::env::var("XFLOCK_DIFF_FUZZ_INPUT").ok();
        let output_env = std::env::var("XFLOCK_DIFF_FUZZ_OUTPUT").ok();

        match (input_env, output_env) {
            (Some(in_path), Some(out_path)) => {
                let raw = std::fs::read_to_string(&in_path)
                    .unwrap_or_else(|e| panic!("failed reading {in_path}: {e}"));
                let mut lines_out = String::new();
                let mut count = 0usize;
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let case: Value = serde_json::from_str(trimmed)
                        .unwrap_or_else(|e| panic!("invalid JSONL input line {count}: {e}"));
                    let cid = case["id"].as_str().expect("case.id");
                    let family = case["family"].as_str().expect("case.family");
                    let output = eval_diff_fuzz_case(&case);
                    let record = serde_json::json!({
                        "id": cid,
                        "family": family,
                        "output": output,
                    });
                    lines_out.push_str(&serde_json::to_string(&record).expect("serialize output"));
                    lines_out.push('\n');
                    count += 1;
                }
                assert!(count > 0, "diff_fuzz input batch must not be empty");
                std::fs::write(&out_path, lines_out)
                    .unwrap_or_else(|e| panic!("failed writing {out_path}: {e}"));
            }
            (None, None) => {
                // Built-in deterministic Layer 0 smoke batch (zero silent skip).
                let tok = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n";
                let valid_rec = format!(
                    "{{\"start\":null, \"timens\":null,\"pidns\":\"pid:[4026531836]\",\"boot_id\":null,\"machine_id\":null,\"pid\":42,\"host\":null,\"token\":\"{tok}\",\"xflock\":\"f02\"}}"
                );
                let v3_rec = String::from("{\"xflock\":\"f03\"}");
                let smoke_cases: Vec<(Value, Value)> = vec![
                    // 1-3: token
                    (
                        serde_json::json!({"id":"s01","family":"token","input":{"raw":tok}}),
                        serde_json::json!({"valid":true,"timestamp_utc":1_797_690_612.481_92}),
                    ),
                    (
                        serde_json::json!({"id":"s02","family":"token","input":{"raw":"20250229T000000Z-000000-a"}}),
                        serde_json::json!({"valid":true,"timestamp_utc":Value::Null}),
                    ),
                    (
                        serde_json::json!({"id":"s03","family":"token","input":{"raw":"20261219T143012Z-481920-BAD"}}),
                        serde_json::json!({"valid":false,"timestamp_utc":Value::Null}),
                    ),
                    // 4-7: name
                    (
                        serde_json::json!({"id":"s04","family":"name","input":{"raw":"app.lock"}}),
                        serde_json::json!({"valid_lock_name":true}),
                    ),
                    (
                        serde_json::json!({"id":"s04b","family":"name","input":{"raw":".app.lock"}}),
                        serde_json::json!({"valid_lock_name":true}),
                    ),
                    (
                        serde_json::json!({"id":"s05","family":"name","input":{"raw":"con.lock"}}),
                        serde_json::json!({"valid_lock_name":false}),
                    ),
                    (
                        serde_json::json!({"id":"s06","family":"name","input":{"raw":"my index.lock"}}),
                        serde_json::json!({"valid_lock_name":false}),
                    ),
                    (
                        serde_json::json!({"id":"s07","family":"name","input":{"raw":""}}),
                        serde_json::json!({"valid_lock_name":false}),
                    ),
                    // 8-9: owner_json
                    (
                        serde_json::json!({"id":"s08","family":"owner_json","input":{"raw_hex":encode_hex(valid_rec.as_bytes()),"filename_token":tok}}),
                        serde_json::json!({
                            "valid":true,
                            "unsupported_format":false,
                            "record":{
                                "xflock":"f02",
                                "token":tok,
                                "host":Value::Null,
                                "pid":42,
                                "machine_id":Value::Null,
                                "boot_id":Value::Null,
                                "pidns":"pid:[4026531836]",
                                "timens":Value::Null,
                                "start":Value::Null
                            }
                        }),
                    ),
                    (
                        serde_json::json!({"id":"s09","family":"owner_json","input":{"raw_hex":encode_hex(v3_rec.as_bytes()),"filename_token":tok}}),
                        serde_json::json!({"valid":false,"unsupported_format":true}),
                    ),
                    // 10-12: hmac
                    (
                        serde_json::json!({"id":"s10","family":"hmac","input":{"op":"hash","raw_hex":encode_hex(b"0123456789abcdef0123456789abcdef")}}),
                        serde_json::json!({"machine_id":"d37febb2c74b26b885fd490fa98c892c"}),
                    ),
                    (
                        serde_json::json!({"id":"s11","family":"hmac","input":{"op":"linux","raw_hex":encode_hex(b"  0123456789abcdef0123456789abcdef\n")}}),
                        serde_json::json!({"normalized_hex":encode_hex(b"0123456789abcdef0123456789abcdef"),"machine_id":"d37febb2c74b26b885fd490fa98c892c"}),
                    ),
                    (
                        serde_json::json!({"id":"s12","family":"hmac","input":{"op":"windows","raw":"  B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B\0\0"}}),
                        serde_json::json!({"normalized_hex":encode_hex(b"B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B"),"machine_id":"06358b6c00942a1718357409d607daa1"}),
                    ),
                    // 13-16: proc_mount
                    (
                        serde_json::json!({"id":"s13","family":"proc_mount","input":{"op":"proc_stat","raw":"42 (app (1)) Z 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 2 0 500 0 0\n"}}),
                        serde_json::json!({"parsed":{"alive":true,"start":500}}),
                    ),
                    (
                        serde_json::json!({"id":"s14","family":"proc_mount","input":{"op":"nstgid","status":"Name:\tapp\nNStgid:\t42\n","pid":42}}),
                        serde_json::json!({"result":true}),
                    ),
                    (
                        serde_json::json!({"id":"s15","family":"proc_mount","input":{"op":"btime","proc_stat":"cpu 1 2\nbtime 1700000000\n"}}),
                        serde_json::json!({"btime":1_700_000_000}),
                    ),
                    (
                        serde_json::json!({"id":"s16","family":"proc_mount","input":{"op":"unescape","raw":"/mnt/my\\040disk\\134a\\400"}}),
                        serde_json::json!({"unescaped":"/mnt/my disk\\a\u{100}"}),
                    ),
                    // 17-20: rule6
                    (
                        serde_json::json!({"id":"s17","family":"proc_mount","input":{"op":"covers","mountinfo":"22 1 0:21 / /proc\\040x rw - proc proc rw\n","target_posix":"/proc x"}}),
                        serde_json::json!({"covered":true}),
                    ),
                    (
                        serde_json::json!({
                            "id":"s18","family":"rule6",
                            "input":{
                                "op":"scope",
                                "owner":{"host":"worker-01","pid":42,"machine_id":"d37febb2c74b26b885fd490fa98c892c","boot_id":"550e8400-e29b-41d4-a716-446655440000","pidns":INITIAL_PIDNS,"timens":Value::Null,"start":500},
                                "local":{"platform":"linux","host":"worker-01","machine_id":"d37febb2c74b26b885fd490fa98c892c","pidns":INITIAL_PIDNS,"boot_id":"550e8400-e29b-41d4-a716-446655440000","timens":""},
                                "token_utc":1_700_000_000.0
                            }
                        }),
                        serde_json::json!({"action":"need_pid_probe"}),
                    ),
                    (
                        serde_json::json!({"id":"s19","family":"rule6","input":{"op":"earlier_boot","is_verified_local_fs":true,"boot_time_utc":1_700_000_100.0,"token_utc":1_700_000_039.5}}),
                        serde_json::json!({"verdict":"dead"}),
                    ),
                    (
                        serde_json::json!({"id":"s20","family":"rule6","input":{"op":"pid_probe","platform":"darwin","state":"alive","actual_start":2001,"expected_start":1000}}),
                        serde_json::json!({"verdict":"dead"}),
                    ),
                    // 21-27: file names, record text, mounts, local file systems, boot ID
                    (
                        serde_json::json!({"id":"s21","family":"file_name","input":{"raw":format!("retire-{tok}.json")}}),
                        serde_json::json!({"owner":Value::Null,"stage":Value::Null,"retire":tok,"clean":Value::Null,"init":Value::Null}),
                    ),
                    (
                        serde_json::json!({
                            "id":"s22","family":"serialize",
                            "input":{
                                "token":tok,
                                "owner":{"host":"worker-01","pid":42,"machine_id":"not one","boot_id":"550e8400-e29b-41d4-a716-446655440000","pidns":Value::Null,"timens":Value::Null,"start":987_654}
                            }
                        }),
                        serde_json::json!({"written":format!(
                            "{{\"xflock\":\"f02\",\"token\":\"{tok}\",\"host\":\"worker-01\",\"pid\":42,\"machine_id\":null,\"boot_id\":\"550e8400-e29b-41d4-a716-446655440000\",\"pidns\":null,\"timens\":null,\"start\":987654}}\n"
                        )}),
                    ),
                    (
                        serde_json::json!({"id":"s23","family":"proc_mount","input":{"op":"fdinfo","fdinfo":"pos:\t0\nmnt_id:\t22\n"}}),
                        serde_json::json!({"mount_id":"22"}),
                    ),
                    (
                        serde_json::json!({"id":"s24","family":"proc_mount","input":{"op":"fstype","mountinfo":"22 1 0:21 / / rw - ext4 /dev/a rw\n","mount_id":"22"}}),
                        serde_json::json!({"fstype":"ext4"}),
                    ),
                    (
                        serde_json::json!({"id":"s25","family":"local_fs","input":{"op":"linux","magic":0xEF53,"fstype":"ext4"}}),
                        serde_json::json!({"local":true}),
                    ),
                    (
                        serde_json::json!({"id":"s26","family":"local_fs","input":{"op":"macos","flags":0x1000,"fstype_hex":encode_hex(b"APFS\0")}}),
                        serde_json::json!({"local":true}),
                    ),
                    (
                        serde_json::json!({"id":"s27","family":"rule6","input":{"op":"boot_id","raw":" 550E8400-E29B-41D4-A716-446655440000\n"}}),
                        serde_json::json!({"boot_id":"550e8400-e29b-41d4-a716-446655440000"}),
                    ),
                ];
                assert_eq!(smoke_cases.len(), 28);
                for (case, expected) in smoke_cases {
                    let cid = case["id"].as_str().expect("smoke id");
                    assert_eq!(eval_diff_fuzz_case(&case), expected, "smoke case {cid}");
                }
            }
            (in_e, out_e) => {
                panic!(
                    "XFLOCK_DIFF_FUZZ_INPUT ({in_e:?}) and XFLOCK_DIFF_FUZZ_OUTPUT ({out_e:?}) \
                     must both be set or both unset"
                );
            }
        }
    }
}
