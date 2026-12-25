// Port of Python: python/src/xflock/_protocol.py

#![forbid(unsafe_code)]

//! Layer 0 (`xflock/v1.0` wire protocol): public types, constants, strict RFC 8259 JSON
//! codec, token grammar, path/name validation, keyed HMAC-SHA256 `machine_id`, `/proc`
//! and `mountinfo` parsers, and the two-stage lazy pure Rule 6 liveness evaluator.
//!
//! Zero OS bindings and zero internal dependencies.

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default maximum time to wait for lock acquisition before returning [`LockError::Timeout`].
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Default interval to sleep between contention retries (`50ms`).
pub const DEFAULT_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Filename prefix of the token-named owner record `<lock>/owner-<token>.json`.
pub const LOCK_OWNER_FILE_PREFIX: &str = "owner-";

/// Self-identifying wire format version for `owner-<token>.json` records (Spec v1.0).
pub const LOCK_FORMAT_VERSION: &str = "xflock/v1.0";

pub(crate) const SIDECAR_RETENTION_S: f64 = 300.0;
pub(crate) const LOCK_FORMAT_MAJOR: u64 = 1;
pub(crate) const MAX_TEXT_FIELD_CHARS: usize = 255;
pub(crate) const UNKNOWN_HOST_FALLBACK: &str = "(none)";
pub(crate) const LOCKTMP_SUFFIX: &str = ".locktmp";
pub(crate) const UNSUPPORTED_FORMAT_DETAIL: &str = "unsupported lock format";
pub(crate) const MAX_OWNER_BYTES: usize = 65_536;
pub(crate) const MAX_JSON_DEPTH: usize = 128;

pub(crate) const CROSS_USER_HINT: &str = "every process sharing a lock must run as the same user, \
or share a group with umask 002 on a setgid, non-sticky parent directory";
pub(crate) const REFERENCE_URL: &str =
    "https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md";

pub(crate) const MAX_POSIX_PID: u32 = 0x7FFF_FFFF;
pub(crate) const MAX_WIN_PID: u32 = 0xFFFF_FFFF;

pub(crate) const CREATE_TIME_TOLERANCE_S: f64 = 1.0;
pub(crate) const BOOT_FALLBACK_TOLERANCE_S: i64 = 5;
pub(crate) const EARLIER_BOOT_MARGIN_S: f64 = 60.0;
pub(crate) const BOOT_PREFIX: &str = "boot:";
const BOOT_SECONDS_MAX_DIGITS: usize = 15;
pub(crate) const INITIAL_PIDNS: &str = "pid:[4026531836]";
pub(crate) const TIMENS_UNSUPPORTED: &str = "";

pub(crate) const MACHINE_ID_HMAC_MESSAGE: &[u8] = b"xflock/v1.0 machine_id";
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

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) const MACOS_MNT_LOCAL: u32 = 0x0000_1000;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) const MACOS_LOCAL_FS_TYPES: &[&[u8]] =
    &[b"apfs", b"hfs", b"ufs", b"msdos", b"exfat", b"tmpfs"];
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN_DRIVE_FIXED: u32 = 3;

const GENERIC_HOST_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "localhost6",
    "localhost6.localdomain6",
    "(none)",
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

/// Configuration for [`crate::acquire_xflock`] and [`crate::with_xflock`], built with
/// [`LockOptions::new`] and the methods named after each option.
#[derive(Clone, Debug, PartialEq)]
pub struct LockOptions {
    pub(crate) timeout: Duration,
    pub(crate) poll_interval: Duration,
    pub(crate) reclaim_dead: bool,
    pub(crate) make_parents: bool,
    pub(crate) fsync: bool,
}

impl Default for LockOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl LockOptions {
    /// Create options with the specification defaults (`timeout = 30s`, `poll_interval = 50ms`,
    /// `reclaim_dead = true`, `make_parents = false`, `fsync = true`).
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_LOCK_TIMEOUT,
            poll_interval: DEFAULT_LOCK_POLL_INTERVAL,
            reclaim_dead: true,
            make_parents: false,
            fsync: true,
        }
    }

    /// Maximum duration to wait in the contention loop before returning [`LockError::Timeout`].
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Mean duration to sleep between contention retries (jittered to `0.5x..=1.5x`).
    #[must_use]
    pub fn poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Whether to reclaim locks whose holder is strictly proven dead under Rule 6.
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

    /// Validate that `timeout` and `poll_interval` fall within finite non-negative bounds.
    pub fn validate(&self) -> Result<(), LockError> {
        validate_timing(self.timeout.as_secs_f64(), self.poll_interval.as_secs_f64())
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
        /// Token of the valid holder observed at timeout, if any.
        holder_token: Option<String>,
        /// Diagnostic classification of the lock path at timeout.
        holder_state: LockHolderState,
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
    /// Lock path or `.<name>.locktmp` is a symlink, reparse point, or non-directory, or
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
    /// xflock did not create prevented removing the `<lock>` directory.
    ///
    /// The lock path stays blocked for the next acquirer until someone removes those entries.
    #[non_exhaustive]
    ForeignEntriesLeftover {
        /// Lock directory where foreign entries remain.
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
            | Self::ForeignEntriesLeftover { lock_path, .. } => Some(lock_path),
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
            Self::Timeout { .. } | Self::InvalidInput { .. } | Self::ParentNotFound { .. } => None,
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
            | Self::ForeignEntriesLeftover { message, .. } => f.write_str(message),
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
            | Self::WrongProcess { .. } => None,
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

/// Normalized `xflock/v1.x` `"owner"` object.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OwnerIdentity {
    pub host: String,
    pub pid: u32,
    pub machine_id: Option<String>,
    pub boot_id: Option<String>,
    pub pidns: Option<String>,
    pub timens: Option<String>,
    pub start_ticks: Option<u64>,
    pub create_time: Option<f64>,
}

/// Validated `xflock/v1.x` owner JSON record.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OwnerRecord {
    pub format: String,
    pub lock_name: Option<String>,
    pub token: String,
    pub owner: OwnerIdentity,
}

/// Classification of `<lock>/` produced by inspection (Rule 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InspectionKind {
    Absent,
    Empty,
    Valid,
    Unread,
    NotADir,
    Unexpected,
    IoError,
}

/// Result of inspecting `<lock>/`.
#[derive(Clone, Debug)]
pub(crate) struct LockInspection {
    pub kind: InspectionKind,
    pub dev: u64,
    pub ino: u64,
    pub mtime: f64,
    pub record: Option<OwnerRecord>,
    #[allow(dead_code)]
    pub owner_file: Option<String>,
    pub detail: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl LockInspection {
    pub(crate) fn absent() -> Self {
        Self {
            kind: InspectionKind::Absent,
            dev: 0,
            ino: 0,
            mtime: 0.0,
            record: None,
            owner_file: None,
            detail: String::new(),
            uid: None,
            gid: None,
        }
    }

    pub(crate) fn not_a_dir(detail: impl Into<String>) -> Self {
        Self {
            kind: InspectionKind::NotADir,
            dev: 0,
            ino: 0,
            mtime: 0.0,
            record: None,
            owner_file: None,
            detail: detail.into(),
            uid: None,
            gid: None,
        }
    }

    pub(crate) fn token(&self) -> Option<&str> {
        self.record.as_ref().map(|r| r.token.as_str())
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

/// Stage 1 Rule 6 decision instructing Layer 2 which OS probe (if any) to execute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LivenessScopeDecision {
    pub action: LivenessAction,
    pub need_create_time: bool,
}

impl LivenessScopeDecision {
    pub(crate) const fn unknown() -> Self {
        Self {
            action: LivenessAction::Unknown,
            need_create_time: false,
        }
    }

    pub(crate) const fn need_earlier_boot() -> Self {
        Self {
            action: LivenessAction::NeedEarlierBootCheck,
            need_create_time: false,
        }
    }

    pub(crate) const fn need_pid_probe(need_create_time: bool) -> Self {
        Self {
            action: LivenessAction::NeedPidProbe,
            need_create_time,
        }
    }
}

/// Raw OS PID probe state passed to Stage 2b [`evaluate_pid_probe`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PidProbeState {
    Alive,
    Dead,
    Unknown,
}

/// Pure OS PID probe outcome passed to Stage 2b [`evaluate_pid_probe`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct PidProbeOutcome {
    pub state: PidProbeState,
    pub actual_create_time: Option<f64>,
    pub actual_start_ticks: Option<u64>,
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

pub(crate) fn locktmp_dir(lock_path: &Path) -> PathBuf {
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));
    let name = lock_path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    parent.join(format!(".{name}{LOCKTMP_SUFFIX}"))
}

pub(crate) fn validate_timing(timeout_s: f64, poll_interval_s: f64) -> Result<(), LockError> {
    if !timeout_s.is_finite() || timeout_s < 0.0 || timeout_s > MAX_TIMEOUT_SECS {
        return Err(LockError::invalid_input(format!(
            "timeout must be a finite non-negative number <= {MAX_TIMEOUT_SECS}, got {timeout_s}"
        )));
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

/// Format a normative `xflock/v1.0` token from UTC Unix seconds, microseconds, and 96 random bits.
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

/// Bounded text: at most 255 Unicode scalar values with no forbidden control/surrogate/bidi chars.
pub(crate) fn is_text_field(raw: &str, allow_empty: bool) -> bool {
    if !allow_empty && raw.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for ch in raw.chars() {
        count += 1;
        if count > MAX_TEXT_FIELD_CHARS || is_forbidden_text_codepoint(u32::from(ch)) {
            return false;
        }
    }
    true
}

pub(crate) fn optional_text_or_none(raw: Option<String>) -> Option<String> {
    raw.filter(|s| is_text_field(s, false))
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    // ^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *(?:\.|$) (ASCII case-insensitive)
    let bytes = name.as_bytes();
    let stem_len = if bytes.len() >= 3
        && (bytes[..3].eq_ignore_ascii_case(b"CON")
            || bytes[..3].eq_ignore_ascii_case(b"PRN")
            || bytes[..3].eq_ignore_ascii_case(b"AUX")
            || bytes[..3].eq_ignore_ascii_case(b"NUL"))
    {
        3
    } else if bytes.len() >= 4
        && (bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT"))
        && (b'1'..=b'9').contains(&bytes[3])
    {
        4
    } else {
        return false;
    };

    let mut idx = stem_len;
    while idx < bytes.len() && bytes[idx] == b' ' {
        idx += 1;
    }
    idx == bytes.len() || bytes[idx] == b'.'
}

fn fold_locktmp_suffix(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '\u{212A}' {
            // U+212A KELVIN SIGN folds to 'k' on case-insensitive volumes.
            out.push('k');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Normative cross-platform lock basename validation (`XF-NAM-01`, `XF-NAM-02`, `XF-NAM-03`).
pub(crate) fn is_valid_lock_name(raw: &str) -> bool {
    if !is_text_field(raw, false) {
        return false;
    }
    if raw == "." || raw == ".." || raw.contains('/') || raw.contains('\\') {
        return false;
    }
    if raw.ends_with('.') || raw.ends_with(' ') {
        return false;
    }
    // Reserved in Windows file names.
    if raw.contains([':', '<', '>', '"', '|', '?', '*']) {
        return false;
    }
    if is_windows_reserved_device_name(raw) {
        return false;
    }
    !(raw.starts_with('.') && fold_locktmp_suffix(raw).ends_with(LOCKTMP_SUFFIX))
}

/// Return `lock_path` without trailing separators and its final name, or `None` if it has a NUL
/// or no final name that is text. The parent may have any other bytes (`XF-NAM-01`).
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
    let root = if path.starts_with(r"\\") {
        let is_unc = |prefix: &str| prefix.eq_ignore_ascii_case(r"\\?\UNC\");
        let server = if path.get(..8).is_some_and(is_unc) {
            8
        } else {
            2
        };
        let share = server + path[server..].find('\\')? + 1;
        path[share..].find('\\').map_or(path.len(), |at| share + at)
    } else {
        match path.char_indices().nth(1) {
            Some((at, ':')) if !path.starts_with('\\') => at + 1,
            _ => 0,
        }
    };
    let name = path[root..].rfind('\\').map_or(root, |at| root + at + 1);
    (!raw.contains('\0')).then(|| (PathBuf::from(&path), &trimmed[name..]))
}

/// Validate and anchor a lock path against the current working directory without resolving a final
/// symlink (`XF-NAM-04`).
pub(crate) fn validate_lock_path(lock_path: &Path) -> Result<PathBuf, LockError> {
    let split = split_lock_path(lock_path).filter(|(_, name)| is_valid_lock_name(name));
    let Some((path, _)) = split else {
        return Err(LockError::invalid_input(format!(
            "invalid lock path name: {} (the path must not contain a NUL character, and its final \
             component must be Unicode text of at most {MAX_TEXT_FIELD_CHARS} characters with no \
             control, line or paragraph separator, or bidirectional formatting characters, none \
             of / \\ : < > \" | ? *, no trailing '.' or ' ', no Windows reserved device name, and \
             must not match the reserved '.<name>{LOCKTMP_SUFFIX}' administration-directory \
             pattern in any letter case)",
            escape_diagnostic_str(&lock_path.to_string_lossy(), MAX_DIAGNOSTIC_PATH_CHARS)
        )));
    };
    #[cfg(windows)]
    {
        // `std::path::absolute` calls `GetFullPathNameW` on Windows: anchors `C:foo.lock`,
        // `\foo.lock`, `./foo.lock`, and `../foo.lock` and collapses `.`/`..` before `\\?\`
        // verbatim normalization without dereferencing a final symlink/reparse point.
        let anchored = std::path::absolute(&path).map_err(LockError::io)?;
        if !anchored.is_absolute() {
            // `std::path` knows only the drives `A:` to `Z:`. The parent of `1:\x.lock` would be
            // `1:`, which Windows reads as the working directory of that drive.
            return Err(LockError::invalid_input(format!(
                "unsupported lock path: {} (its drive is not a letter from A to Z)",
                escape_diagnostic_str(&anchored.to_string_lossy(), MAX_DIAGNOSTIC_PATH_CHARS)
            )));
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

// ---- Strict RFC 8259 JSON Parser & Deterministic Serializer ----

#[derive(Debug, Clone)]
struct JsonString {
    text: String,
    has_lone_surrogate: bool,
}

impl JsonString {
    /// A `String` cannot hold an unpaired surrogate, so `text` is only for display if there is one.
    fn from_units(units: &[u16]) -> Self {
        match String::from_utf16(units) {
            Ok(text) => Self {
                text,
                has_lone_surrogate: false,
            },
            Err(_) => Self {
                text: String::from_utf16_lossy(units),
                has_lone_surrogate: true,
            },
        }
    }
}

#[derive(Debug, Clone)]
enum JsonNumber {
    Int(i128),
    BigInt(String),
    Float(f64),
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
    Number(JsonNumber),
    Str(JsonString),
    Array,
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn parse_root(mut self) -> Result<JsonValue, ()> {
        // Strict RFC 8259 rejects UTF-8 BOM prefix.
        if self.bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err(());
        }
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(());
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, ()> {
        self.skip_ws();
        let b = self.peek().ok_or(())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self
                .parse_string()
                .map(|units| JsonValue::Str(JsonString::from_units(&units))),
            b't' => self.expect_bytes(b"true").map(|()| JsonValue::Bool),
            b'f' => self.expect_bytes(b"false").map(|()| JsonValue::Bool),
            b'n' => self.expect_bytes(b"null").map(|()| JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            // Rejects NaN, Infinity, -Infinity, trailing garbage, etc.
            _ => Err(()),
        }
    }

    fn expect_bytes(&mut self, literal: &[u8]) -> Result<(), ()> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, ()> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(());
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        // Keeping one of two equal names would let two readers see different owners in one record.
        // The names are compared as UTF-16, which also tells unpaired surrogates apart.
        let mut names = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let name = self.parse_string()?;
            let key = JsonString::from_units(&name);
            if !names.insert(name) {
                return Err(());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            // Preserve valid keys; keys with lone surrogates cannot match any known ASCII schema key.
            if !key.has_lone_surrogate {
                map.insert(key.text, val);
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, ()> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(());
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array);
        }
        loop {
            let _val = self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array);
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        let slice = self.bytes.get(self.pos..self.pos + 4).ok_or(())?;
        let mut val: u16 = 0;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(()),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    /// Return the UTF-16 code units of the unescaped string, the only form that keeps the value of
    /// an unpaired surrogate escape.
    fn parse_string(&mut self) -> Result<Vec<u16>, ()> {
        self.pos += 1; // '"'
        let mut units = Vec::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(units);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or(())?;
                    self.pos += 1;
                    units.push(match esc {
                        b'"' | b'\\' | b'/' => u16::from(esc),
                        b'b' => 0x08,
                        b'f' => 0x0C,
                        b'n' => 0x0A,
                        b'r' => 0x0D,
                        b't' => 0x09,
                        b'u' => self.parse_hex4()?,
                        _ => return Err(()),
                    });
                }
                0x00..=0x1F => return Err(()),
                _ => {
                    // Valid UTF-8 slice: advance to next special byte (`"`, `\`, or control).
                    let start = self.pos;
                    self.pos += 1;
                    while let Some(&nb) = self.bytes.get(self.pos) {
                        if nb == b'"' || nb == b'\\' || nb < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk =
                        std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
                    units.extend(chunk.encode_utf16());
                }
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<JsonNumber, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                // Leading zeros like `01` are forbidden by RFC 8259.
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
        if is_float {
            let val = raw.parse::<f64>().map_err(|_| ())?;
            Ok(JsonNumber::Float(val))
        } else if let Ok(i) = raw.parse::<i128>() {
            Ok(JsonNumber::Int(i))
        } else {
            Ok(JsonNumber::BigInt(raw.to_owned()))
        }
    }
}

fn parse_format_version(raw: &str) -> Option<(u64, u64)> {
    let rest = raw.strip_prefix("xflock/v")?;
    let (maj_s, min_s) = rest.split_once('.')?;
    // ^xflock/v([1-9][0-9]{0,8})\.([0-9]{1,9})$
    if maj_s.is_empty() || maj_s.len() > 9 || min_s.is_empty() || min_s.len() > 9 {
        return None;
    }
    let maj_bytes = maj_s.as_bytes();
    if !(b'1'..=b'9').contains(&maj_bytes[0]) || !maj_bytes[1..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if !min_s.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    let major = maj_s.parse::<u64>().ok()?;
    let minor = min_s.parse::<u64>().ok()?;
    Some((major, minor))
}

fn json_valid_text(val: &JsonValue, allow_empty: bool) -> Option<&str> {
    match val {
        JsonValue::Str(js) if !js.has_lone_surrogate && is_text_field(&js.text, allow_empty) => {
            Some(js.text.as_str())
        }
        _ => None,
    }
}

fn json_optional_text(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<String>, ()> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => json_valid_text(v, false)
            .map(|s| Some(s.to_owned()))
            .ok_or(()),
    }
}

fn validate_owner_map(map: &BTreeMap<String, JsonValue>) -> Option<OwnerIdentity> {
    let host = json_valid_text(map.get("host")?, false)?.to_owned();
    let pid_i128 = match map.get("pid")? {
        JsonValue::Number(JsonNumber::Int(n)) => *n,
        _ => return None,
    };
    if pid_i128 < 1 || pid_i128 > i128::from(MAX_WIN_PID) {
        return None;
    }
    let pid = u32::try_from(pid_i128).ok()?;

    let machine_id = json_optional_text(map, "machine_id").ok()?;
    let boot_id = json_optional_text(map, "boot_id").ok()?;
    let pidns = json_optional_text(map, "pidns").ok()?;
    let timens = json_optional_text(map, "timens").ok()?;

    let create_time = match map.get("create_time") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Number(num)) => {
            let val = match num {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "JSON create_time is validated as a finite f64 > 0 per XF-JSN-03"
                )]
                JsonNumber::Int(n) => *n as f64,
                JsonNumber::BigInt(s) => s.parse::<f64>().ok()?,
                JsonNumber::Float(f) => *f,
            };
            if !is_valid_create_time(val) {
                return None;
            }
            Some(val)
        }
        Some(_) => return None,
    };

    let start_ticks = match map.get("start_ticks") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Number(JsonNumber::Int(n))) => Some(u64::try_from(*n).ok()?),
        Some(_) => return None,
    };

    Some(OwnerIdentity {
        host,
        pid,
        machine_id,
        boot_id,
        pidns,
        timens,
        start_ticks,
        create_time,
    })
}

pub(crate) fn is_valid_create_time(value: f64) -> bool {
    value.is_finite() && value > 0.0
}

/// Parse and strictly validate an `xflock/v1.x` owner JSON record (`XF-JSN-01`..`XF-JSN-06`).
pub(crate) fn parse_owner_record_with_detail(
    raw: &[u8],
    filename: &str,
    filename_token: Option<&str>,
) -> Result<OwnerRecord, String> {
    if raw.len() > MAX_OWNER_BYTES {
        return Err(format!("{filename} exceeds max size"));
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return Err(format!("invalid {filename}"));
    };
    let Ok(JsonValue::Object(root)) = JsonParser::new(text).parse_root() else {
        return Err(format!("invalid {filename}"));
    };

    let format = match root.get("format") {
        Some(JsonValue::Str(js)) if !js.text.is_empty() && !js.has_lone_surrogate => {
            if let Some((major, _minor)) = parse_format_version(&js.text) {
                if major != LOCK_FORMAT_MAJOR {
                    return Err(format!(
                        "{UNSUPPORTED_FORMAT_DETAIL} {}",
                        escape_diagnostic_str(&js.text, 64)
                    ));
                }
                js.text.clone()
            } else {
                return Err(format!(
                    "{UNSUPPORTED_FORMAT_DETAIL} {}",
                    escape_diagnostic_str(&js.text, 64)
                ));
            }
        }
        Some(JsonValue::Str(js)) if js.has_lone_surrogate => {
            return Err(format!(
                "{UNSUPPORTED_FORMAT_DETAIL} {}",
                escape_diagnostic_str(&js.text, 64)
            ));
        }
        _ => return Err(format!("missing or invalid lock format in {filename}")),
    };

    let token = match root.get("token") {
        Some(JsonValue::Str(js)) if !js.has_lone_surrogate && is_valid_token(&js.text) => {
            js.text.clone()
        }
        _ => return Err(format!("invalid token in {filename}")),
    };
    if let Some(expected) = filename_token {
        if token != expected {
            return Err(format!("token mismatch in {filename}"));
        }
    }

    let owner = match root.get("owner") {
        Some(JsonValue::Object(owner_map)) => {
            validate_owner_map(owner_map).ok_or_else(|| format!("invalid owner in {filename}"))?
        }
        _ => return Err(format!("invalid owner in {filename}")),
    };

    let lock_name = match root.get("lock_name") {
        Some(JsonValue::Str(js)) if !js.has_lone_surrogate => Some(js.text.clone()),
        _ => None,
    };

    Ok(OwnerRecord {
        format,
        lock_name,
        token,
        owner,
    })
}

pub(crate) fn parse_owner_record(raw: &[u8], filename_token: Option<&str>) -> Option<OwnerRecord> {
    parse_owner_record_with_detail(raw, "owner record", filename_token).ok()
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

/// Deterministic RFC 8259 JSON serialization with sorted keys matching Python `json.dumps(..., sort_keys=True)`.
pub(crate) fn serialize_owner_record(
    lock_name: &str,
    token: &str,
    owner: &OwnerIdentity,
) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(384);
    out.push_str("{\"format\":");
    push_json_str(&mut out, LOCK_FORMAT_VERSION);
    out.push_str(",\"lock_name\":");
    push_json_str(&mut out, lock_name);
    out.push_str(",\"owner\":{\"boot_id\":");
    push_json_opt_str(&mut out, owner.boot_id.as_deref());
    out.push_str(",\"create_time\":");
    match owner.create_time {
        Some(ct) if is_valid_create_time(ct) => {
            let _ = write!(out, "{ct}");
        }
        _ => out.push_str("null"),
    }
    out.push_str(",\"host\":");
    push_json_str(&mut out, &owner.host);
    out.push_str(",\"machine_id\":");
    push_json_opt_str(&mut out, owner.machine_id.as_deref());
    out.push_str(",\"pid\":");
    let _ = write!(out, "{}", owner.pid);
    out.push_str(",\"pidns\":");
    push_json_opt_str(&mut out, owner.pidns.as_deref());
    out.push_str(",\"start_ticks\":");
    match owner.start_ticks {
        Some(ticks) => {
            let _ = write!(out, "{ticks}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"timens\":");
    push_json_opt_str(&mut out, owner.timens.as_deref());
    out.push_str("},\"token\":");
    push_json_str(&mut out, token);
    out.push('}');
    out.into_bytes()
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

/// First 32 lowercase hex digits of `HMAC-SHA256(platform_id, b"xflock/v1.0 machine_id")`.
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

pub(crate) fn is_exact_boot_id_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
        return false;
    }
    bytes.iter().enumerate().all(|(i, b)| {
        if matches!(i, 8 | 13 | 18 | 23) {
            *b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    })
}

pub(crate) fn is_exact_boot_id_for_os(value: &str, platform: PlatformOs) -> bool {
    matches!(platform, PlatformOs::Linux | PlatformOs::Darwin) && is_exact_boot_id_uuid(value)
}

/// Return the number that `text` spells as `0|[1-9][0-9]*`, else `None`.
///
/// `parse()` alone would also take a sign and leading zeros.
fn parse_decimal(text: &str) -> Option<u64> {
    if text != "0" && text.starts_with(['0', '+']) {
        return None;
    }
    text.parse().ok()
}

/// Return the `<seconds>` that `digits` spells as `0|[1-9][0-9]{0,14}`, else `None`.
///
/// The length limit keeps the value exact in the native number of every implementation.
fn parse_boot_seconds(digits: &str) -> Option<i64> {
    if digits.len() > BOOT_SECONDS_MAX_DIGITS {
        return None;
    }
    parse_decimal(digits)?.try_into().ok()
}

/// Return `<seconds>` of a grammatical `boot:<seconds>` value, else `None`.
fn boot_fallback_seconds(boot_id: &str) -> Option<i64> {
    parse_boot_seconds(boot_id.strip_prefix(BOOT_PREFIX)?)
}

/// Compare two boot IDs: identical strings, exact UUIDs ignoring case, or two `boot:<seconds>`
/// values within the tolerance.
pub(crate) fn boot_ids_match(recorded: Option<&str>, current: Option<&str>) -> bool {
    let (Some(rec), Some(cur)) = (recorded, current) else {
        return false;
    };
    if rec == cur {
        return true;
    }
    if is_exact_boot_id_uuid(rec) && is_exact_boot_id_uuid(cur) {
        return rec.eq_ignore_ascii_case(cur);
    }
    match (boot_fallback_seconds(rec), boot_fallback_seconds(cur)) {
        (Some(rec_s), Some(cur_s)) => (rec_s - cur_s).abs() <= BOOT_FALLBACK_TOLERANCE_S,
        _ => false,
    }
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
pub(crate) fn parse_linux_btime(proc_stat: &str) -> Option<i64> {
    let line = proc_stat.split('\n').find(|l| l.starts_with("btime "))?;
    parse_boot_seconds(proc_fields(line).nth(1)?)
}

/// Parse `/proc/<pid>/stat` into `(alive, create_time_s, start_ticks)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_proc_stat(
    raw: &str,
    clk_tck: i64,
    boot_time_s: Option<i64>,
) -> Option<(bool, Option<f64>, Option<u64>)> {
    let rparen = raw.rfind(')')?;
    let fields: Vec<&str> = proc_fields(&raw[rparen + 1..]).collect();
    if fields.len() < 20 {
        return None;
    }
    let state = fields[0];
    if state == "X" || state == "x" {
        return Some((false, None, None));
    }
    if state == "Z" {
        // State `Z` describes the thread-group leader only; `num_threads > 1` is still alive.
        if parse_decimal(fields[17])? <= 1 {
            return Some((false, None, None));
        }
    }
    let Some(ticks) = parse_decimal(fields[19]) else {
        return Some((true, None, None));
    };
    let ct = match (boot_time_s, clk_tck) {
        (Some(btime), clk) if clk > 0 => {
            #[expect(
                clippy::cast_precision_loss,
                reason = "Linux btime + start_ticks / CLK_TCK is represented as f64 Unix seconds"
            )]
            let ct_val = (btime as f64) + (ticks as f64) / (clk as f64);
            Some(ct_val)
        }
        _ => None,
    };
    Some((true, ct, Some(ticks)))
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

/// Return `'<DRIVE>:\'` for a local Windows drive path, rejecting UNC/network paths.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn win_drive_root(raw: &str) -> Option<String> {
    let upper = raw.to_ascii_uppercase();
    if upper.starts_with("\\\\?\\UNC\\")
        || upper.starts_with("\\\\.\\UNC\\")
        || upper.starts_with("//?/UNC/")
        || upper.starts_with("//./UNC/")
    {
        return None;
    }
    let rest = if raw.starts_with("\\\\?\\")
        || raw.starts_with("\\\\.\\")
        || raw.starts_with("//?/")
        || raw.starts_with("//./")
    {
        &raw[4..]
    } else {
        raw
    };
    if rest.starts_with("\\\\") || rest.starts_with("//") {
        return None;
    }
    let bytes = rest.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let drive = char::from(bytes[0].to_ascii_uppercase());
        return Some(format!("{drive}:\\"));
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

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_windows_local_fs(drive_root: Option<&str>, drive_type: Option<u32>) -> bool {
    drive_root.is_some() && drive_type == Some(WIN_DRIVE_FIXED)
}

// ---- Two-Stage Lazy Pure Rule 6 Liveness Evaluator ----

pub(crate) fn is_valid_pid_for_os(pid: u32, platform: PlatformOs) -> bool {
    let max_pid = if platform == PlatformOs::Win32 {
        MAX_WIN_PID
    } else {
        MAX_POSIX_PID
    };
    pid >= 1 && pid <= max_pid
}

pub(crate) fn need_create_time_for_probe(
    platform: PlatformOs,
    expected_start_ticks: Option<u64>,
    expected_create_time: Option<f64>,
) -> bool {
    platform != PlatformOs::Linux
        || (expected_start_ticks.is_none() && expected_create_time.is_some())
}

pub(crate) fn earlier_boot_preconditions_met(
    platform: PlatformOs,
    host: &str,
    machine_id: Option<&str>,
    pidns: Option<&str>,
    recorded_boot_id: &str,
    current_boot_id: &str,
    token_utc: Option<f64>,
) -> bool {
    if !is_text_field(host, false)
        || machine_id.is_none()
        || GENERIC_HOST_NAMES
            .iter()
            .any(|g| g.eq_ignore_ascii_case(host))
    {
        return false;
    }
    if platform == PlatformOs::Linux && pidns != Some(INITIAL_PIDNS) {
        return false;
    }
    if !(is_exact_boot_id_for_os(recorded_boot_id, platform)
        && is_exact_boot_id_for_os(current_boot_id, platform))
    {
        return false;
    }
    if recorded_boot_id.eq_ignore_ascii_case(current_boot_id) {
        return false;
    }
    token_utc.is_some_and(f64::is_finite)
}

/// Stage 1 pure Rule 6 scope evaluator (zero OS syscalls).
pub(crate) fn evaluate_liveness_scope(
    owner: &OwnerIdentity,
    local: &LocalLivenessScope<'_>,
    token_utc: Option<f64>,
) -> LivenessScopeDecision {
    if !is_text_field(local.host, false) {
        return LivenessScopeDecision::unknown();
    }
    if owner.host != local.host || owner.machine_id.as_deref() != local.machine_id {
        return LivenessScopeDecision::unknown();
    }
    let linux = local.platform == PlatformOs::Linux;
    if linux {
        let (Some(rec_pidns), Some(cur_pidns)) = (owner.pidns.as_deref(), local.pidns) else {
            return LivenessScopeDecision::unknown();
        };
        if rec_pidns != cur_pidns {
            return LivenessScopeDecision::unknown();
        }
    } else if owner.pidns.as_deref() != local.pidns {
        return LivenessScopeDecision::unknown();
    }

    if local.platform == PlatformOs::Win32 {
        if local.machine_id.is_none() || !is_valid_pid_for_os(owner.pid, local.platform) {
            return LivenessScopeDecision::unknown();
        }
        return LivenessScopeDecision::need_pid_probe(true);
    }

    let (Some(rec_boot), Some(cur_boot)) = (owner.boot_id.as_deref(), local.boot_id) else {
        return LivenessScopeDecision::unknown();
    };
    if !boot_ids_match(Some(rec_boot), Some(cur_boot)) {
        if earlier_boot_preconditions_met(
            local.platform,
            &owner.host,
            local.machine_id,
            local.pidns,
            rec_boot,
            cur_boot,
            token_utc,
        ) {
            return LivenessScopeDecision::need_earlier_boot();
        }
        return LivenessScopeDecision::unknown();
    }

    if linux {
        let Some(local_timens) = local.timens else {
            return LivenessScopeDecision::unknown();
        };
        let expected_timens = if local_timens == TIMENS_UNSUPPORTED {
            None
        } else {
            Some(local_timens)
        };
        if owner.timens.as_deref() != expected_timens {
            return LivenessScopeDecision::unknown();
        }
    }

    if !is_valid_pid_for_os(owner.pid, local.platform) {
        return LivenessScopeDecision::unknown();
    }

    LivenessScopeDecision::need_pid_probe(need_create_time_for_probe(
        local.platform,
        owner.start_ticks,
        owner.create_time,
    ))
}

/// Stage 2a pure Rule 6.2 decision after checking verified local FS and current boot time.
pub(crate) fn evaluate_earlier_boot(
    is_verified_local_fs: bool,
    boot_time_utc: Option<f64>,
    token_utc: Option<f64>,
) -> EarlierBootVerdict {
    let (Some(bt), Some(tu)) = (boot_time_utc, token_utc) else {
        return EarlierBootVerdict::Unknown;
    };
    if !is_verified_local_fs || !bt.is_finite() || !tu.is_finite() {
        return EarlierBootVerdict::Unknown;
    }
    if tu < (bt - EARLIER_BOOT_MARGIN_S) {
        EarlierBootVerdict::Dead
    } else {
        EarlierBootVerdict::Unknown
    }
}

/// Stage 2b pure Rule 6.3 / 6.4 PID-identity classifier.
pub(crate) fn evaluate_pid_probe(
    platform: PlatformOs,
    outcome: PidProbeOutcome,
    expected_create_time: Option<f64>,
    expected_start_ticks: Option<u64>,
) -> PidIdentityVerdict {
    match outcome.state {
        PidProbeState::Unknown => return PidIdentityVerdict::Unknown,
        PidProbeState::Dead => return PidIdentityVerdict::Dead,
        PidProbeState::Alive => {}
    }

    if let (Some(exp_ticks), Some(act_ticks)) = (expected_start_ticks, outcome.actual_start_ticks) {
        if exp_ticks == act_ticks {
            return PidIdentityVerdict::Verified;
        }
        return if exp_ticks < act_ticks {
            PidIdentityVerdict::Dead
        } else {
            PidIdentityVerdict::Unknown
        };
    }

    if let (Some(exp_ct), Some(act_ct)) = (expected_create_time, outcome.actual_create_time) {
        if !(exp_ct.is_finite() && act_ct.is_finite()) {
            return PidIdentityVerdict::Unknown;
        }
        if (exp_ct - act_ct).abs() <= CREATE_TIME_TOLERANCE_S {
            return PidIdentityVerdict::Verified;
        }
        if platform == PlatformOs::Linux {
            // Linux derives create_time from /proc/stat btime, which shifts on forward NTP steps.
            return PidIdentityVerdict::Unknown;
        }
        if exp_ct < act_ct - CREATE_TIME_TOLERANCE_S {
            return PidIdentityVerdict::Dead;
        }
        return PidIdentityVerdict::Unknown;
    }

    PidIdentityVerdict::Unverified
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

    fn parse_opt_u64_str(val: &Value) -> Option<u64> {
        val.as_str().map(|s| s.parse::<u64>().unwrap())
    }

    fn parse_opt_f64(val: &Value) -> Option<f64> {
        // NaN and the infinities have no JSON number, so they come as text.
        val.as_str()
            .map_or_else(|| val.as_f64(), |s| Some(s.parse().unwrap()))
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
        for case in doc["text_field_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let inp = case["input"].as_str().unwrap();
            let exp = &case["expected"];
            assert_eq!(
                is_text_field(inp, false),
                exp["valid_non_empty"].as_bool().unwrap(),
                "{cid}"
            );
            assert_eq!(
                is_text_field(inp, true),
                exp["valid_allow_empty"].as_bool().unwrap(),
                "{cid}"
            );
        }

        for case in doc["surrogate_codepoint_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            #[expect(
                clippy::cast_possible_truncation,
                reason = "test fixture codepoints fit in u32"
            )]
            let cp = case["codepoint"].as_u64().unwrap() as u32;
            let exp = &case["expected"];
            assert!(is_forbidden_text_codepoint(cp), "{cid}");
            assert!(!exp["valid_non_empty"].as_bool().unwrap(), "{cid}");
            assert!(!exp["valid_allow_empty"].as_bool().unwrap(), "{cid}");
            assert!(!exp["valid_lock_name"].as_bool().unwrap(), "{cid}");
        }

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
            let has_name = split_win_lock_path(case["input"].as_str().unwrap())
                .is_some_and(|(_, name)| is_valid_lock_name(name));
            let refused_for = case["expected"]["reason"].as_str();
            assert_eq!(
                has_name,
                refused_for != Some("no_lock_name"),
                "{}",
                case["id"]
            );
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
            BTreeSet::from([
                "text_field_cases",
                "surrogate_codepoint_cases",
                "lock_name_cases",
                "lock_path_cases",
                "win_lock_path_cases",
            ])
        );
    }

    #[test]
    fn tier1_vectors_owner_records() {
        let Some(doc) = load_vector_doc("owner_records.json") else {
            return;
        };
        assert_eq!(
            doc["max_owner_bytes"].as_u64().unwrap(),
            MAX_OWNER_BYTES as u64
        );

        for case in doc["cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let raw: Vec<u8> = if let Some(s) = case.get("raw_utf8").and_then(Value::as_str) {
                #[expect(clippy::cast_possible_truncation, reason = "pad fits in usize")]
                let pad = case
                    .get("pad_trailing_spaces")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let mut v = s.as_bytes().to_vec();
                v.resize(v.len() + pad, b' ');
                v
            } else {
                decode_hex(case["raw_hex"].as_str().unwrap())
            };
            let filename_token = case["filename_token"].as_str();
            let exp = &case["expected"];

            let res = parse_owner_record_with_detail(&raw, "owner record", filename_token);
            if exp["valid"].as_bool().unwrap() {
                let rec = res.unwrap_or_else(|e| panic!("{cid}: unexpected error {e:?}"));
                assert_eq!(rec.format, exp["format"].as_str().unwrap(), "{cid}");
                assert_eq!(rec.token, exp["token"].as_str().unwrap(), "{cid}");
                let exp_owner = &exp["owner"];
                assert_eq!(rec.owner.host, exp_owner["host"].as_str().unwrap(), "{cid}");
                assert_eq!(
                    u64::from(rec.owner.pid),
                    exp_owner["pid"].as_u64().unwrap(),
                    "{cid}"
                );
                assert_eq!(
                    rec.owner.machine_id.as_deref(),
                    exp_owner["machine_id"].as_str(),
                    "{cid}"
                );
                assert_eq!(
                    rec.owner.boot_id.as_deref(),
                    exp_owner["boot_id"].as_str(),
                    "{cid}"
                );
                assert_eq!(
                    rec.owner.pidns.as_deref(),
                    exp_owner["pidns"].as_str(),
                    "{cid}"
                );
                assert_eq!(
                    rec.owner.timens.as_deref(),
                    exp_owner["timens"].as_str(),
                    "{cid}"
                );
                assert_eq!(
                    rec.owner.start_ticks,
                    parse_opt_u64_str(&exp_owner["start_ticks_str"]),
                    "{cid}"
                );
                assert_eq!(
                    rec.owner.create_time,
                    exp_owner["create_time"].as_f64(),
                    "{cid}"
                );
            } else {
                let err = res.expect_err(&format!("{cid}: expected rejection"));
                assert_eq!(
                    err.starts_with(UNSUPPORTED_FORMAT_DETAIL),
                    exp["unsupported_format"].as_bool().unwrap(),
                    "{cid}: detail={err:?}"
                );
            }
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

    /// A start time that no `start_ticks` can hold says nothing about a recycled PID.
    #[test]
    fn proc_stat_start_time_out_of_range_is_unknown_and_never_judged() {
        let parse = |start: &str| {
            let raw = format!("42 (x) S{} {start} 0 0", " 0".repeat(18));
            parse_linux_proc_stat(&raw, 100, Some(1_000)).unwrap()
        };
        for huge in ["18446744073709551616", &"9".repeat(401)] {
            assert_eq!(parse(huge), (true, None, None), "{huge}");
            for (create_time, start_ticks) in [(None, Some(777)), (Some(1_007.77), None)] {
                let outcome = PidProbeOutcome {
                    state: PidProbeState::Alive,
                    actual_create_time: parse(huge).1,
                    actual_start_ticks: parse(huge).2,
                };
                assert_eq!(
                    evaluate_pid_probe(PlatformOs::Linux, outcome, create_time, start_ticks),
                    PidIdentityVerdict::Unverified
                );
            }
        }
        // Every value that a record can hold is kept exactly.
        let (alive, create_time, start_ticks) = parse("18446744073709551615");
        assert!(alive && create_time.is_some_and(f64::is_finite));
        assert_eq!(start_ticks, Some(u64::MAX));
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
                case["expected"].as_i64(),
                "{cid}"
            );
        }

        for case in doc["proc_stat_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let actual = parse_linux_proc_stat(
                case["raw"].as_str().unwrap(),
                case["clk_tck"].as_i64().unwrap(),
                case["boot_time_s"].as_i64(),
            );
            if case["expected"].is_null() {
                assert_eq!(actual, None, "{cid}");
            } else {
                let (alive, ct, ticks) = actual.unwrap_or_else(|| panic!("{cid}: expected Some"));
                let exp = &case["expected"];
                assert_eq!(alive, exp["alive"].as_bool().unwrap(), "{cid}");
                match exp["create_time"].as_f64() {
                    None => assert_eq!(ct, None, "{cid}"),
                    Some(exp_ct) => {
                        let got_ct = ct.unwrap_or_else(|| panic!("{cid}: expected create_time"));
                        assert!(
                            (got_ct - exp_ct).abs() <= 1e-9,
                            "{cid}: {got_ct} vs {exp_ct}"
                        );
                    }
                }
                assert_eq!(ticks, parse_opt_u64_str(&exp["start_ticks_str"]), "{cid}");
            }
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

        for case in doc["win_drive_root_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                win_drive_root(case["path"].as_str().unwrap()).as_deref(),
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

        for case in doc["windows_local_fs_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            #[expect(clippy::cast_possible_truncation, reason = "drive_type fits in u32")]
            let drive_type = case["drive_type"].as_u64().map(|v| v as u32);
            assert_eq!(
                is_windows_local_fs(case["drive_root"].as_str(), drive_type),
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

        for case in doc["boot_id_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            assert_eq!(
                boot_ids_match(case["recorded"].as_str(), case["current"].as_str()),
                case["expected"].as_bool().unwrap(),
                "{cid}"
            );
        }

        for case in doc["exact_boot_id_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let plat = parse_platform(case["platform"].as_str().unwrap());
            assert_eq!(
                is_exact_boot_id_for_os(case["value"].as_str().unwrap(), plat),
                case["expected"].as_bool().unwrap(),
                "{cid}"
            );
        }

        for case in doc["stage1_scope_cases"].as_array().unwrap() {
            let cid = case["id"].as_str().unwrap();
            let raw_owner = &case["owner"];
            let pid_raw = raw_owner["pid"].as_i64().unwrap_or(0);
            let pid_u32 = u32::try_from(pid_raw).unwrap_or(0);
            let owner = OwnerIdentity {
                host: raw_owner["host"].as_str().unwrap().to_owned(),
                pid: pid_u32,
                machine_id: raw_owner["machine_id"].as_str().map(str::to_owned),
                boot_id: raw_owner["boot_id"].as_str().map(str::to_owned),
                pidns: raw_owner["pidns"].as_str().map(str::to_owned),
                timens: raw_owner["timens"].as_str().map(str::to_owned),
                start_ticks: parse_opt_u64_str(&raw_owner["start_ticks_str"]),
                create_time: raw_owner["create_time"].as_f64(),
            };
            let loc = &case["local"];
            let local = LocalLivenessScope {
                platform: parse_platform(loc["platform"].as_str().unwrap()),
                host: loc["host"].as_str().unwrap(),
                machine_id: loc["machine_id"].as_str(),
                pidns: loc["pidns"].as_str(),
                boot_id: loc["boot_id"].as_str(),
                timens: loc["timens"].as_str(),
            };
            let decision = evaluate_liveness_scope(&owner, &local, case["token_utc"].as_f64());
            let expected_action = match case["expected"]["action"].as_str().unwrap() {
                "unknown" => LivenessAction::Unknown,
                "need_earlier_boot_check" => LivenessAction::NeedEarlierBootCheck,
                "need_pid_probe" => LivenessAction::NeedPidProbe,
                other => panic!("{cid}: unknown expected action {other:?}"),
            };
            assert_eq!(decision.action, expected_action, "{cid}");
            assert_eq!(
                decision.need_create_time,
                case["expected"]["need_create_time"].as_bool().unwrap(),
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
            let out = &case["outcome"];
            let state = match out["state"].as_str().unwrap() {
                "alive" => PidProbeState::Alive,
                "dead" => PidProbeState::Dead,
                "unknown" => PidProbeState::Unknown,
                other => panic!("{cid}: unknown state {other:?}"),
            };
            let outcome = PidProbeOutcome {
                state,
                actual_create_time: out["actual_create_time"].as_f64(),
                actual_start_ticks: parse_opt_u64_str(&out["actual_start_ticks_str"]),
            };
            let verdict = evaluate_pid_probe(
                parse_platform(case["platform"].as_str().unwrap()),
                outcome,
                case["expected_create_time"].as_f64(),
                parse_opt_u64_str(&case["expected_start_ticks_str"]),
            );
            let exp = match case["expected_verdict"].as_str() {
                Some("verified") => PidIdentityVerdict::Verified,
                Some("unverified") => PidIdentityVerdict::Unverified,
                Some("dead") => PidIdentityVerdict::Dead,
                None => PidIdentityVerdict::Unknown,
                Some(other) => panic!("{cid}: unknown verdict {other:?}"),
            };
            assert_eq!(verdict, exp, "{cid}");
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

    fn arb_forbidden_char() -> impl Strategy<Value = char> {
        let mut chars: Vec<char> = Vec::new();
        for c in 0x00u32..=0x1Fu32 {
            chars.push(char::from_u32(c).unwrap());
        }
        for c in 0x7Fu32..=0x9Fu32 {
            chars.push(char::from_u32(c).unwrap());
        }
        chars.extend(['\u{061C}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}']);
        for c in 0x202Au32..=0x202Eu32 {
            chars.push(char::from_u32(c).unwrap());
        }
        for c in 0x2066u32..=0x2069u32 {
            chars.push(char::from_u32(c).unwrap());
        }
        prop::sample::select(chars)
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
        fn prop_forbidden_codepoints_rejected_in_text_and_names(
            prefix in "[A-Za-z0-9_-]{0,10}",
            bad in arb_forbidden_char(),
            suffix in "[A-Za-z0-9_-]{0,10}",
        ) {
            let value = format!("{prefix}{bad}{suffix}");
            prop_assert!(!is_text_field(&value, true));
            prop_assert!(!is_valid_lock_name(&value));
        }

        #[test]
        fn prop_windows_dos_reserved_names_rejected(
            base in prop::sample::select(vec![
                "CON", "PRN", "AUX", "NUL",
                "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
            ]),
            spaces in " {0,3}",
            ext in prop::sample::select(vec!["", ".lock", ".txt", ".json"]),
            lower in any::<bool>(),
        ) {
            let stem = if lower { base.to_ascii_lowercase() } else { base.to_owned() };
            let candidate = format!("{stem}{spaces}{ext}");
            prop_assert!(!is_valid_lock_name(&candidate));
        }

        #[test]
        fn prop_owner_record_round_trip(
            token in arb_valid_token(),
            pid in 1u32..=MAX_WIN_PID,
            start_ticks in prop::option::of(any::<u64>()),
            create_time in prop::option::of(1.0f64..4_000_000_000.0f64),
        ) {
            let owner = OwnerIdentity {
                host: String::from("worker-01"),
                pid,
                machine_id: Some(String::from("37c7ebc6409b69a8a2a7a1d716905d57")),
                boot_id: Some(String::from("550e8400-e29b-41d4-a716-446655440000")),
                pidns: Some(String::from(INITIAL_PIDNS)),
                timens: None,
                start_ticks,
                create_time,
            };
            let raw = serialize_owner_record("app.lock", &token, &owner);
            let parsed = parse_owner_record(&raw, Some(&token)).expect("serialized record must parse");
            prop_assert_eq!(parsed.format, LOCK_FORMAT_VERSION);
            prop_assert_eq!(parsed.token, token);
            prop_assert_eq!(parsed.owner.pid, pid);
            prop_assert_eq!(parsed.owner.start_ticks, start_ticks);
        }

        #[test]
        fn prop_unsupported_major_versions_fail_closed(
            token in arb_valid_token(),
            major in 2u32..=999_999,
            minor in 0u32..=999,
        ) {
            let raw = format!(
                "{{\"format\":\"xflock/v{major}.{minor}\",\"token\":\"{token}\",\"owner\":{{\"host\":\"worker-01\",\"pid\":42}}}}"
            );
            prop_assert!(parse_owner_record(raw.as_bytes(), Some(&token)).is_none());
        }

        #[test]
        fn prop_machine_id_hmac_always_32_lowercase_hex(raw_bytes in prop::collection::vec(any::<u8>(), 1..=64)) {
            let digest = hash_machine_id(&raw_bytes);
            prop_assert_eq!(digest.len(), 32);
            prop_assert!(digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            prop_assert_eq!(digest, hash_machine_id(&raw_bytes));
        }

        #[test]
        fn prop_linux_rule6_create_time_only_never_dead(
            expected_ct in 10.0f64..4_000_000_000.0f64,
            actual_ct in 10.0f64..4_000_000_000.0f64,
        ) {
            let verdict = evaluate_pid_probe(
                PlatformOs::Linux,
                PidProbeOutcome {
                    state: PidProbeState::Alive,
                    actual_create_time: Some(actual_ct),
                    actual_start_ticks: None,
                },
                Some(expected_ct),
                None,
            );
            prop_assert_ne!(verdict, PidIdentityVerdict::Dead);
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

    #[test]
    fn boot_seconds_grammar_is_exact_ascii_digits() {
        let matches = |a: &str, b: &str| {
            let forward = boot_ids_match(Some(a), Some(b));
            assert_eq!(forward, boot_ids_match(Some(b), Some(a)), "{a:?} {b:?}");
            forward
        };
        for near in ["boot:95", "boot:100", "boot:105"] {
            assert!(matches(near, "boot:100"), "{near:?}");
        }
        assert!(matches("boot:999999999999994", "boot:999999999999999"));
        assert!(matches("boot:0", "boot:5"));
        for no_match in [
            "boot:94",
            "boot:106",
            "boot:+100",
            "boot:-100",
            "boot: 100",
            "boot:100 ",
            "boot:100\n",
            "boot:1_00",
            "boot:0100",
            "boot:\u{0661}\u{0660}\u{0660}",
            "boot:100.0",
            "boot:",
            "100",
        ] {
            assert!(!matches(no_match, "boot:100"), "{no_match:?}");
        }
        // 16 digits exceed the grammar, also for the smallest difference.
        assert!(!matches("boot:1000000000000000", "boot:999999999999999"));
        assert!(!matches("boot:1000000000000000", "boot:1000000000000001"));
        // Identical strings match, whatever they contain.
        assert!(matches("boot:+100", "boot:+100"));
    }

    #[test]
    fn owner_record_rejects_duplicate_member_names() {
        const TOKEN: &str = "20261223T193000Z-123456-abc123def456";
        for (ext, valid) in [
            // Every nesting level, including objects under an unknown key and inside an array.
            (r#"{"a":1,"a":2}"#, false),
            (r#"{"a":1,"a":1}"#, false),
            (r#"[{"a":1,"a":2}]"#, false),
            (r#"{"b":{"a":1,"a":2}}"#, false),
            // Names are compared after resolving escapes, by code point.
            (r#"{"pid":1,"p\u0069d":2}"#, false),
            (r#"{"\ud800":1,"\ud800":2}"#, false),
            (r#"{"\ud800":1,"\ud801":2}"#, true),
            (r#"{"\ud800":1,"\udc00":2}"#, true),
            ("{\"\u{1F600}\":1,\"\\ud83d\\ude00\":2}", false),
            // No Unicode normalization and no case folding.
            (r#"{"\u00e9":1,"e\u0301":2}"#, true),
            (r#"{"a":1,"A":2}"#, true),
            // The same name in two different objects is not a duplicate.
            (r#"{"a":{"a":1},"b":{"a":1}}"#, true),
        ] {
            let raw = format!(
                r#"{{"format":"xflock/v1.1","token":"{TOKEN}","owner":{{"host":"worker-01","pid":42}},"ext":{ext}}}"#
            );
            assert_eq!(
                parse_owner_record(raw.as_bytes(), Some(TOKEN)).is_some(),
                valid,
                "{ext}"
            );
        }
    }

    #[test]
    fn owner_record_duplicate_of_a_known_field_is_malformed_json() {
        const TOKEN: &str = "20261223T193000Z-123456-abc123def456";
        let format = r#""format":"xflock/v1.0""#;
        let newer = r#""format":"xflock/v2.0""#;
        let token = format!(r#""token":"{TOKEN}""#);
        let fields = r#""host":"worker-01","pid":42"#;
        let owner = format!(r#""owner":{{{fields}}}"#);
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );

        let valid = format!("{{{format},{token},{owner}}}");
        assert!(parse_owner_record(valid.as_bytes(), Some(TOKEN)).is_some());
        for raw in [
            format!("{{{format},{token},{token},{owner}}}"),
            format!("{{{newer},{format},{token},{owner}}}"),
            format!("{{{format},{newer},{token},{owner}}}"),
            format!(r#"{{{format},{token},"owner":{{{fields},"pid":43}}}}"#),
            format!("{{{format},{token},{owner},{owner}}}"),
            // An unknown key whose first value is nested too deeply and whose last value is not.
            format!(r#"{{{format},{token},{owner},"x":{deep},"x":0}}"#),
        ] {
            // Not an "unsupported format", also when the repeated name is `format`.
            assert_eq!(
                parse_owner_record_with_detail(raw.as_bytes(), "owner record", Some(TOKEN))
                    .unwrap_err(),
                "invalid owner record",
                "{raw}"
            );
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

    /// Any one character before `:` is a drive, as in Python, and not a part of the name. (Windows
    /// agrees unless UTF-16 needs two units for it. Then the lock directory cannot be created.)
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
        for raw in [r"1:\x.lock", "1:/dir/x.lock", "1:x.lock", r"é:\x.lock"] {
            let err = validate_lock_path(Path::new(raw)).unwrap_err();
            assert!(
                err.to_string().contains("unsupported lock path"),
                "{raw}: {err}"
            );
        }
        // The verbatim form names its parent as it should.
        let verbatim = validate_lock_path(Path::new(r"\\?\1:\x.lock")).unwrap();
        assert_eq!(verbatim, Path::new(r"\\?\1:\x.lock"));
        assert_eq!(verbatim.parent(), Some(Path::new(r"\\?\1:\")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_relative_forms_are_anchored_like_the_working_directory() {
        use std::path::Component;

        let cwd = std::env::current_dir().unwrap();
        let Some(Component::Prefix(prefix)) = cwd.components().next() else {
            panic!("{cwd:?} has no prefix");
        };
        let prefix = prefix.as_os_str().to_str().unwrap();
        let anchored = |raw: &str| validate_lock_path(Path::new(raw)).unwrap();
        assert_eq!(anchored("x.lock"), cwd.join("x.lock"));
        let rooted = PathBuf::from(format!(r"{prefix}\x.lock"));
        assert_eq!(anchored(r"\x.lock"), rooted);
        if prefix.ends_with(':') {
            assert_eq!(anchored(&format!("{prefix}x.lock")), cwd.join("x.lock"));
        }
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
            ] {
                assert!(
                    validate_lock_path(Path::new(bad)).is_err(),
                    "expected rejection for {bad:?}"
                );
            }
            let rel = validate_lock_path(Path::new("./app.lock")).expect("dot-relative path");
            assert!(rel.is_absolute());
            assert!(!rel.to_string_lossy().contains(r"\.\"));
            let drv = validate_lock_path(Path::new("C:app.lock")).expect("drive-relative path");
            assert!(drv.is_absolute());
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

    fn owner_fields(raw: &Value) -> OwnerIdentity {
        OwnerIdentity {
            host: raw["host"].as_str().expect("owner.host").to_owned(),
            pid: u32::try_from(raw["pid"].as_u64().expect("owner.pid")).expect("pid fits in u32"),
            machine_id: raw["machine_id"].as_str().map(str::to_owned),
            boot_id: raw["boot_id"].as_str().map(str::to_owned),
            pidns: raw["pidns"].as_str().map(str::to_owned),
            timens: raw["timens"].as_str().map(str::to_owned),
            start_ticks: parse_opt_u64_str(&raw["start_ticks_str"]),
            create_time: parse_opt_f64(&raw["create_time"]),
        }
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
                serde_json::json!({
                    "valid_lock_name": is_valid_lock_name(raw),
                    "text_non_empty": is_text_field(raw, false),
                    "text_allow_empty": is_text_field(raw, true),
                })
            }
            "file_name" => {
                let raw = inp["raw"].as_str().expect("file_name.raw");
                serde_json::json!({
                    "owner": match_owner_file(raw),
                    "stage": match_stage_entry(raw),
                    "retire": match_retire_entry(raw),
                    "clean": match_clean_entry(raw),
                })
            }
            "serialize" => {
                let written = serialize_owner_record(
                    inp["lock_name"].as_str().expect("serialize.lock_name"),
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
                        "format": rec.format,
                        "token": rec.token,
                        "lock_name": rec.lock_name,
                        "owner": {
                            "host": rec.owner.host,
                            "pid": rec.owner.pid,
                            "machine_id": rec.owner.machine_id,
                            "boot_id": rec.owner.boot_id,
                            "pidns": rec.owner.pidns,
                            "timens": rec.owner.timens,
                            "start_ticks_str": rec.owner.start_ticks.map(|v| v.to_string()),
                            "create_time": rec.owner.create_time,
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
                    let clk_tck = inp["clk_tck"].as_i64().expect("proc_stat.clk_tck");
                    let boot_time_s = inp["boot_time_s"].as_i64();
                    match parse_linux_proc_stat(raw, clk_tck, boot_time_s) {
                        Some((alive, ct, ticks)) => serde_json::json!({
                            "parsed": {
                                "alive": alive,
                                "create_time": ct,
                                "start_ticks_str": ticks.map(|v| v.to_string()),
                            },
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
                "windows" => {
                    let drive_type = inp["type"].as_u64().map(|t| u32::try_from(t).unwrap());
                    serde_json::json!({
                        "local": is_windows_local_fs(inp["root"].as_str(), drive_type),
                    })
                }
                "drive_root" => {
                    let path = inp["path"].as_str().expect("drive_root.path");
                    serde_json::json!({ "root": win_drive_root(path) })
                }
                other => panic!("unknown local_fs op {other:?}"),
            },
            "rule6" => match inp["op"].as_str().expect("rule6.op") {
                "scope" => {
                    let owner = owner_fields(&inp["owner"]);
                    let loc = &inp["local"];
                    let local = LocalLivenessScope {
                        platform: parse_platform(loc["platform"].as_str().expect("local.platform")),
                        host: loc["host"].as_str().expect("local.host"),
                        machine_id: loc["machine_id"].as_str(),
                        pidns: loc["pidns"].as_str(),
                        boot_id: loc["boot_id"].as_str(),
                        timens: loc["timens"].as_str(),
                    };
                    let dec =
                        evaluate_liveness_scope(&owner, &local, parse_opt_f64(&inp["token_utc"]));
                    let action = match dec.action {
                        LivenessAction::Unknown => "unknown",
                        LivenessAction::NeedEarlierBootCheck => "need_earlier_boot_check",
                        LivenessAction::NeedPidProbe => "need_pid_probe",
                    };
                    serde_json::json!({
                        "action": action,
                        "need_create_time": dec.need_create_time,
                    })
                }
                "earlier_boot" => {
                    let verdict = evaluate_earlier_boot(
                        inp["is_verified_local_fs"]
                            .as_bool()
                            .expect("is_verified_local_fs"),
                        parse_opt_f64(&inp["boot_time_utc"]),
                        parse_opt_f64(&inp["token_utc"]),
                    );
                    let label = match verdict {
                        EarlierBootVerdict::Dead => "dead",
                        EarlierBootVerdict::Unknown => "unknown",
                    };
                    serde_json::json!({ "verdict": label })
                }
                "pid_probe" => {
                    let out = &inp["outcome"];
                    let state = match out["state"].as_str().expect("outcome.state") {
                        "alive" => PidProbeState::Alive,
                        "dead" => PidProbeState::Dead,
                        "unknown" => PidProbeState::Unknown,
                        other => panic!("unknown probe state {other:?}"),
                    };
                    let outcome = PidProbeOutcome {
                        state,
                        actual_create_time: parse_opt_f64(&out["actual_create_time"]),
                        actual_start_ticks: parse_opt_u64_str(&out["actual_start_ticks_str"]),
                    };
                    let verdict = evaluate_pid_probe(
                        parse_platform(inp["platform"].as_str().expect("pid_probe.platform")),
                        outcome,
                        parse_opt_f64(&inp["expected_create_time"]),
                        parse_opt_u64_str(&inp["expected_start_ticks_str"]),
                    );
                    let label: Value = match verdict {
                        PidIdentityVerdict::Verified => Value::String(String::from("verified")),
                        PidIdentityVerdict::Unverified => Value::String(String::from("unverified")),
                        PidIdentityVerdict::Dead => Value::String(String::from("dead")),
                        PidIdentityVerdict::Unknown => Value::Null,
                    };
                    serde_json::json!({ "verdict": label })
                }
                "boot_match" => {
                    let plat = parse_platform(inp["platform"].as_str().expect("boot_match.plat"));
                    let recorded = inp["recorded"].as_str();
                    let current = inp["current"].as_str();
                    serde_json::json!({
                        "matched": boot_ids_match(recorded, current),
                        "recorded_exact": recorded.is_some_and(|v| is_exact_boot_id_for_os(v, plat)),
                        "current_exact": current.is_some_and(|v| is_exact_boot_id_for_os(v, plat)),
                    })
                }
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
                    "{{\"format\":\"xflock/v1.0\",\"token\":\"{tok}\",\"owner\":{{\"host\":\"worker-01\",\"pid\":42,\"start_ticks\":18446744073709551615}}}}"
                );
                let v2_rec = format!(
                    "{{\"format\":\"xflock/v2.0\",\"token\":\"{tok}\",\"owner\":{{\"host\":\"worker-01\",\"pid\":42}}}}"
                );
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
                        serde_json::json!({"valid_lock_name":true,"text_non_empty":true,"text_allow_empty":true}),
                    ),
                    (
                        serde_json::json!({"id":"s05","family":"name","input":{"raw":"CON .lock"}}),
                        serde_json::json!({"valid_lock_name":false,"text_non_empty":true,"text_allow_empty":true}),
                    ),
                    (
                        serde_json::json!({"id":"s06","family":"name","input":{"raw":".foo.loc\u{212a}tmp"}}),
                        serde_json::json!({"valid_lock_name":false,"text_non_empty":true,"text_allow_empty":true}),
                    ),
                    (
                        serde_json::json!({"id":"s07","family":"name","input":{"raw":""}}),
                        serde_json::json!({"valid_lock_name":false,"text_non_empty":false,"text_allow_empty":true}),
                    ),
                    // 8-9: owner_json
                    (
                        serde_json::json!({"id":"s08","family":"owner_json","input":{"raw_hex":encode_hex(valid_rec.as_bytes()),"filename_token":tok}}),
                        serde_json::json!({
                            "valid":true,
                            "unsupported_format":false,
                            "format":"xflock/v1.0",
                            "token":tok,
                            "lock_name":Value::Null,
                            "owner":{
                                "host":"worker-01",
                                "pid":42,
                                "machine_id":Value::Null,
                                "boot_id":Value::Null,
                                "pidns":Value::Null,
                                "timens":Value::Null,
                                "start_ticks_str":"18446744073709551615",
                                "create_time":Value::Null
                            }
                        }),
                    ),
                    (
                        serde_json::json!({"id":"s09","family":"owner_json","input":{"raw_hex":encode_hex(v2_rec.as_bytes()),"filename_token":tok}}),
                        serde_json::json!({"valid":false,"unsupported_format":true}),
                    ),
                    // 10-12: hmac
                    (
                        serde_json::json!({"id":"s10","family":"hmac","input":{"op":"hash","raw_hex":encode_hex(b"0123456789abcdef0123456789abcdef")}}),
                        serde_json::json!({"machine_id":"37c7ebc6409b69a8a2a7a1d716905d57"}),
                    ),
                    (
                        serde_json::json!({"id":"s11","family":"hmac","input":{"op":"linux","raw_hex":encode_hex(b"  0123456789abcdef0123456789abcdef\n")}}),
                        serde_json::json!({"normalized_hex":encode_hex(b"0123456789abcdef0123456789abcdef"),"machine_id":"37c7ebc6409b69a8a2a7a1d716905d57"}),
                    ),
                    (
                        serde_json::json!({"id":"s12","family":"hmac","input":{"op":"windows","raw":"  B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B\0\0"}}),
                        serde_json::json!({"normalized_hex":encode_hex(b"B5C3A1E2-7F4D-4E21-9A6B-3C8D2E1F0A9B"),"machine_id":"187a414fec730e88463cc477533e4a54"}),
                    ),
                    // 13-16: proc_mount
                    (
                        serde_json::json!({"id":"s13","family":"proc_mount","input":{"op":"proc_stat","raw":"42 (app (1)) Z 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 2 0 500 0 0\n","clk_tck":100,"boot_time_s":1_700_000_000}}),
                        serde_json::json!({"parsed":{"alive":true,"create_time":1_700_000_005.0,"start_ticks_str":"500"}}),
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
                                "owner":{"host":"worker-01","pid":42,"machine_id":"37c7ebc6409b69a8a2a7a1d716905d57","boot_id":"550e8400-e29b-41d4-a716-446655440000","pidns":INITIAL_PIDNS,"timens":Value::Null,"start_ticks_str":"500","create_time":Value::Null},
                                "local":{"platform":"linux","host":"worker-01","machine_id":"37c7ebc6409b69a8a2a7a1d716905d57","pidns":INITIAL_PIDNS,"boot_id":"550e8400-e29b-41d4-a716-446655440000","timens":""},
                                "token_utc":1_700_000_000.0
                            }
                        }),
                        serde_json::json!({"action":"need_pid_probe","need_create_time":false}),
                    ),
                    (
                        serde_json::json!({"id":"s19","family":"rule6","input":{"op":"earlier_boot","is_verified_local_fs":true,"boot_time_utc":1_700_000_100.0,"token_utc":1_700_000_039.5}}),
                        serde_json::json!({"verdict":"dead"}),
                    ),
                    (
                        serde_json::json!({"id":"s20","family":"rule6","input":{"op":"pid_probe","platform":"linux","outcome":{"state":"alive","actual_create_time":2000.0,"actual_start_ticks_str":Value::Null},"expected_create_time":1000.0,"expected_start_ticks_str":Value::Null}}),
                        serde_json::json!({"verdict":Value::Null}),
                    ),
                    // 21-28: file names, record text, mounts, local file systems, no finite number
                    (
                        serde_json::json!({"id":"s21","family":"file_name","input":{"raw":format!("retire-{tok}.json")}}),
                        serde_json::json!({"owner":Value::Null,"stage":Value::Null,"retire":tok,"clean":Value::Null}),
                    ),
                    (
                        serde_json::json!({
                            "id":"s22","family":"serialize",
                            "input":{
                                "lock_name":"é \"q\"","token":tok,
                                "owner":{"host":"h","pid":42,"machine_id":Value::Null,"boot_id":Value::Null,"pidns":Value::Null,"timens":Value::Null,"start_ticks_str":"18446744073709551615","create_time":"1700000000.25"}
                            }
                        }),
                        serde_json::json!({"written":format!(
                            "{{\"format\":\"xflock/v1.0\",\"lock_name\":\"é \\\"q\\\"\",\"owner\":{{\"boot_id\":null,\"create_time\":1700000000.25,\"host\":\"h\",\"machine_id\":null,\"pid\":42,\"pidns\":null,\"start_ticks\":18446744073709551615,\"timens\":null}},\"token\":\"{tok}\"}}"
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
                        serde_json::json!({"id":"s27","family":"local_fs","input":{"op":"drive_root","path":"\\\\?\\c:\\app.lock"}}),
                        serde_json::json!({"root":"C:\\"}),
                    ),
                    (
                        serde_json::json!({"id":"s28","family":"rule6","input":{"op":"earlier_boot","is_verified_local_fs":true,"boot_time_utc":"Infinity","token_utc":1_700_000_039.5}}),
                        serde_json::json!({"verdict":"unknown"}),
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
