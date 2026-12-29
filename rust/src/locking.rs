// Port of Python: python/src/xflock/locking.py

#![forbid(unsafe_code)]

//! Layer 3 (platform-neutral lock state machine): staging, atomic commit, lost-reply
//! reconciliation, inspection, Rule 5 bounded sidecar pruning, Rule 4 unified retirement
//! and dead-owner reclaim, in-process per-path serialization, and public [`XfLock`] API.
//!
//! Imports [`crate::protocol`], [`crate::fs`], and [`crate::liveness`].

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::fs::{
    self, ClockOps, EintrRetry, ExplainedEio, FsOps, ReadRegularResult, RealClock, RealFs,
    StatInfo, VerifyOwnerResult, drop_stale_dir_cache, is_ebusy_error, is_enotdir_error,
    is_eremoteio_error, is_estale_error, is_linux_smb_transient_error, is_missing_error,
    is_nofollow_errno, is_nofollow_or_nonreg_errno, is_not_empty_error, is_path_absent_error,
    is_permission_error, is_space_exhausted_errno, lstat_dir_or_recheck_smb,
    lstat_dir_or_recheck_smb_mode, lstat_regular_or_recheck_smb_mode, retry_win_permission,
    revalidate_parent_dir, touch_dir_nofollow, touch_owner_file_best_effort,
};
use crate::liveness::{ForkSafe, LivenessOps, RealLiveness, ReentrantLock, ReentrantLockGuard};
use crate::protocol::{
    self, CROSS_USER_HINT, ContainerInvalidReason, HELD_DIR_NAME, InspectionKind, LockError,
    LockHolderState, LockInfo, LockInspection, LockInvalidReason, LockOptions, LockOwnerLiveness,
    LockStatus, MARKER_FILE_NAME, MAX_INSPECT_FOREIGN_ENTRIES, MAX_OWNER_BYTES, OwnerRecord,
    PidIdentityVerdict, PlatformOs, REFERENCE_URL, SIDECAR_RETENTION_S, UNSUPPORTED_FORMAT_DETAIL,
    WithLockError,
};

const MAX_PRUNE_CANDIDATES_PER_ACQUIRE: usize = 64;
const MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER: usize = 4;
const MAX_PRUNE_SCAN_MULTIPLIER: usize = 16;
const MAX_LAST_PRUNE_ENTRIES: usize = 4096;
const LOCK_DIR_MODE: u32 = 0o775;
const PRIVATE_LOCK_DIR_MODE: u32 = 0o700;
const OWNER_FILE_MODE: u32 = 0o664;
const PRIVATE_OWNER_FILE_MODE: u32 = 0o600;

fn modes_for_private(private: bool) -> (u32, u32) {
    if private {
        (PRIVATE_LOCK_DIR_MODE, PRIVATE_OWNER_FILE_MODE)
    } else {
        (LOCK_DIR_MODE, OWNER_FILE_MODE)
    }
}
/// How often a waiter refreshes its stage, and how often one process prunes the entries of a lock.
const SIDECAR_INTERVAL_S: f64 = SIDECAR_RETENTION_S / 4.0;
const LOSS_RECHECKS: usize = 2;
const MAX_EREMOTEIO_RETRIES: usize = 3;
const SMB_LEAKED_HANDLE_WAIT_S: f64 = 60.0;
const WIN_DELETE_PENDING_S: f64 = 0.05;
const INSPECT_TRANSITION_RETRIES: usize = 4;
const ROLLBACK_ATTEMPTS: usize = 3;
const ROLLBACK_POLL_S: f64 = 0.01;
const STICKY_WORLD_MODE: u32 = 0o1002;

// ---- Fork-Safe Process-Local Tables ----

#[derive(Default)]
struct ReleaseLockTable {
    map: Mutex<HashMap<OsString, (Arc<ReentrantLock>, usize)>>,
}

#[derive(Default)]
struct PruneThrottleTable {
    guard: ReentrantLock,
    map: Mutex<HashMap<OsString, f64>>,
}

static RELEASE_LOCKS: ForkSafe<ReleaseLockTable> = ForkSafe::new();
static LAST_PRUNE_MONO: ForkSafe<PruneThrottleTable> = ForkSafe::new();

/// Key of the process-local tables. It keeps every byte, so that no two paths share an entry.
fn normcase_key(path: &Path, platform: PlatformOs) -> OsString {
    if platform == PlatformOs::Win32 {
        path.as_os_str().to_ascii_lowercase()
    } else {
        path.as_os_str().to_owned()
    }
}

struct ReleaseLockCleanup {
    key: OsString,
    lock: Arc<ReentrantLock>,
}

impl Drop for ReleaseLockCleanup {
    fn drop(&mut self) {
        let table = RELEASE_LOCKS.get();
        let mut map = table
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remove = if let Some(entry) = map.get_mut(&self.key) {
            if Arc::ptr_eq(&entry.0, &self.lock) {
                entry.1 = entry.1.saturating_sub(1);
                entry.1 == 0
            } else {
                false
            }
        } else {
            false
        };
        if remove {
            map.remove(&self.key);
        }
    }
}

fn with_serialized_in_process_release<T, F>(fs: &dyn FsOps, lock_path: &Path, f: F) -> T
where
    F: FnOnce() -> T,
{
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));
    let real_parent = fs.realpath(parent);
    let full = match lock_path.file_name() {
        Some(name) => real_parent.join(name),
        None => lock_path.to_path_buf(),
    };
    let key = normcase_key(&full, fs.platform_os());

    let table = RELEASE_LOCKS.get();
    let per_path_lock = {
        let mut map = table
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map
            .entry(key.clone())
            .or_insert_with(|| (Arc::new(ReentrantLock::new()), 0));
        entry.1 += 1;
        Arc::clone(&entry.0)
    };

    let _cleanup = ReleaseLockCleanup {
        key,
        lock: Arc::clone(&per_path_lock),
    };
    let _guard: ReentrantLockGuard<'_> = per_path_lock.lock();
    f()
}

fn new_lock_token(fs: &dyn FsOps, clock: &dyn ClockOps) -> io::Result<String> {
    let mut rand_bytes = [0u8; 12];
    fs.fill_random_bytes(&mut rand_bytes)?;
    let now_s = clock.wall_time_s();
    let whole_secs = now_s.floor();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Unix seconds fit cleanly in i64"
    )]
    let secs_i64 = whole_secs as i64;
    let frac = (now_s - whole_secs).clamp(0.0, 0.999_999_9);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped fractional seconds * 1e6 fits in 0..=999_999"
    )]
    let micros = ((frac * 1_000_000.0) as u32).min(999_999);
    Ok(protocol::format_token(secs_i64, micros, rand_bytes))
}

fn poll_jitter(fs: &dyn FsOps) -> f64 {
    let mut buf = [0u8; 2];
    if fs.fill_random_bytes(&mut buf).is_err() {
        return 1.0;
    }
    let val = u16::from_be_bytes(buf) % 1001;
    0.5 + f64::from(val) / 1000.0
}

// ---- Public `XfLock` Handle ----

/// Handle returned by [`acquire_xflock`] representing an active exclusive directory lock,
/// bound to the acquisition's token and the acquiring process.
///
/// [`XfLock::release`] reports whether it retired the lock, and may be called again after it
/// failed. Dropping an unreleased handle in the acquiring process is a best-effort release:
/// it never panics and reports nothing, so call [`XfLock::release`] or use [`with_xflock`]
/// when the result matters.
///
/// A forked child never owns or releases its parent's lock, even across PID-1 collisions in
/// nested Linux PID namespaces. For deliberate cross-process operator recovery, call
/// [`release_xflock`].
#[must_use = "the lock is released when this handle is dropped"]
pub struct XfLock {
    lock_path: PathBuf,
    token: String,
    owner_pid: u32,
    fork_generation: u64,
    handle_lock: ReentrantLock,
    retire_attempt_id: Mutex<Option<String>>,
    released: AtomicBool,
    drop_armed: AtomicBool,
}

impl std::fmt::Debug for XfLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XfLock")
            .field("lock_path", &self.lock_path)
            .field("token", &self.token)
            .field("released", &self.is_released())
            .finish_non_exhaustive()
    }
}

impl XfLock {
    fn new(lock_path: PathBuf, token: String, liveness: &dyn LivenessOps) -> Self {
        Self {
            lock_path,
            token,
            owner_pid: liveness.current_pid(),
            fork_generation: liveness.current_fork_generation(),
            handle_lock: ReentrantLock::new(),
            retire_attempt_id: Mutex::new(None),
            released: AtomicBool::new(false),
            drop_armed: AtomicBool::new(true),
        }
    }

    fn is_acquiring_process_with_ops(&self, liveness: &dyn LivenessOps) -> bool {
        liveness.current_pid() == self.owner_pid
            && liveness.current_fork_generation() == self.fork_generation
    }

    /// Returns `true` iff the current process is the exact process that acquired this handle.
    ///
    /// Detects forked children safely even across numeric PID-1 collisions in nested Linux PID
    /// namespaces.
    #[must_use]
    pub fn is_acquiring_process(&self) -> bool {
        self.is_acquiring_process_with_ops(&RealLiveness)
    }

    /// The absolute lock directory path held by this lease.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// The unique normative token identifying this acquisition.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Returns `true` once this handle has retired its acquisition.
    pub fn is_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }

    /// Verify with the server that this process still owns the lock right now (point-in-time
    /// pre-publish ownership check, not a storage-enforced fencing token).
    ///
    /// Checks process/fork identity, handle release state, and verifies on disk that
    /// `<lock>/held/owner-<token>.json` is still a regular non-symlink file linked in
    /// `<lock>/held/`, issuing a server timestamp revalidation (`futimens`/`SETATTR` on POSIX,
    /// `utimensat` without opening a handle on Linux SMB per `XF-INS-05`, or Win32 `SetFileTime`
    /// on Windows) so stale client directory caches cannot hide an external release or reclaim.
    /// Never blocks on planted FIFOs. Ownership can still change after this call returns (for
    /// example, via operator release or a process pause).
    ///
    /// # Errors
    ///
    /// Returns [`LockError::Lost`] if called from a forked child, after release, or if the
    /// container, `<lock>/held/`, or owner record is missing, replaced, retired, or non-regular.
    /// Returns [`LockError::Io`] on operational filesystem failures (`EIO`, `EMFILE`, unsupported
    /// server timestamp revalidation on non-local mounts, etc.).
    pub fn assert_owned(&self) -> Result<(), LockError> {
        self.assert_owned_with_ops(&RealFs, &RealLiveness, &RealClock::new())
    }

    pub(crate) fn assert_owned_with_ops(
        &self,
        fs: &dyn FsOps,
        liveness: &dyn LivenessOps,
        clock: &dyn ClockOps,
    ) -> Result<(), LockError> {
        if !self.is_acquiring_process_with_ops(liveness) {
            return Err(LockError::Lost {
                lock_path: self.lock_path.clone(),
                token: self.token.clone(),
                message: format!(
                    "lock {} is not owned by pid {} (acquired by pid {}; token={})",
                    self.lock_path.display(),
                    liveness.current_pid(),
                    self.owner_pid,
                    self.token
                ),
            });
        }
        if self.is_released() {
            return Err(LockError::Lost {
                lock_path: self.lock_path.clone(),
                token: self.token.clone(),
                message: format!(
                    "lock {} was already released by this handle (token={})",
                    self.lock_path.display(),
                    self.token
                ),
            });
        }
        let fs: &dyn FsOps = &EintrRetry(fs);
        let owner_name = protocol::owner_filename(&self.token);
        match fs.verify_owner_file_live(clock, &self.lock_path, &owner_name) {
            Ok(VerifyOwnerResult::Owned) => Ok(()),
            Ok(VerifyOwnerResult::Lost(reason)) => Err(LockError::Lost {
                lock_path: self.lock_path.clone(),
                token: self.token.clone(),
                message: format!(
                    "lock {} is no longer owned by this acquisition (token={}): {reason}",
                    self.lock_path.display(),
                    self.token
                ),
            }),
            Err(err) => {
                Err(LockError::io(err).with_lock_context(&self.lock_path, Some(&self.token)))
            }
        }
    }

    /// Release this acquisition if `lock_path` still holds it.
    ///
    /// - `Ok(true)`: this call retired the lock.
    /// - `Ok(false)`: this acquisition no longer holds the lock, or this handle already
    ///   released it.
    /// - `Err`: the lock is not released, except for [`LockError::ForeignEntriesLeftover`].
    ///
    /// After `Ok(false)` or an error the call may be repeated: a parent directory that was
    /// briefly gone, or a stale answer from a network file system, gives `Ok(false)` too.
    /// Inside [`with_xflock`], a release before the closure returns ends the critical section
    /// early, without a second release or a [`LockError::Lost`] at the end.
    pub fn release(&self) -> Result<bool, LockError> {
        let clock = RealClock::new();
        self.release_with_ops(&RealFs, &RealLiveness, &clock)
    }

    pub(crate) fn release_with_ops(
        &self,
        fs: &dyn FsOps,
        liveness: &dyn LivenessOps,
        clock: &dyn ClockOps,
    ) -> Result<bool, LockError> {
        if !self.is_acquiring_process_with_ops(liveness) {
            let cur_pid = liveness.current_pid();
            return Err(LockError::WrongProcess {
                lock_path: self.lock_path.clone(),
                token: self.token.clone(),
                owner_pid: self.owner_pid,
                current_pid: cur_pid,
                message: format!(
                    "refusing to release lock {} from pid {cur_pid}: it was acquired by pid {}, \
                     and a forked child never owns its parent's lock (use release_xflock(lock_path, \
                     token) for a deliberate cross-process release)",
                    self.lock_path.display(),
                    self.owner_pid
                ),
            });
        }
        self.retire_with_ops(false, fs, clock)
    }

    /// Release at the end of a scope: `Ok(true)` also if there is nothing to release, because
    /// the closure did it or because this is a forked child.
    fn release_for_context_exit_with_ops(
        &self,
        fs: &dyn FsOps,
        liveness: &dyn LivenessOps,
        clock: &dyn ClockOps,
    ) -> Result<bool, LockError> {
        if !self.is_acquiring_process_with_ops(liveness) {
            return Ok(true);
        }
        self.retire_with_ops(true, fs, clock)
    }

    fn retire_with_ops(
        &self,
        if_already_released: bool,
        fs: &dyn FsOps,
        clock: &dyn ClockOps,
    ) -> Result<bool, LockError> {
        let fs: &dyn FsOps = &EintrRetry(fs);
        let _guard = self.handle_lock.lock();
        if self.is_released() {
            return Ok(if_already_released);
        }
        let attempt_id = {
            let mut slot = self
                .retire_attempt_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(id) = slot.as_ref() {
                id.clone()
            } else {
                let id = new_lock_token(fs, clock).map_err(|err| {
                    LockError::io(err).with_lock_context(&self.lock_path, Some(&self.token))
                })?;
                *slot = Some(id.clone());
                id
            }
        };
        let result = release_checked_with_ops(
            &self.lock_path,
            &self.token,
            None,
            Some(&attempt_id),
            fs,
            clock,
        )
        .map_err(|err| err.with_lock_context(&self.lock_path, Some(&self.token)));
        if matches!(
            result,
            Ok(true) | Err(LockError::ForeignEntriesLeftover { .. })
        ) {
            self.released.store(true, Ordering::Release);
        }
        result
    }
}

impl Drop for XfLock {
    fn drop(&mut self) {
        if self.drop_armed.swap(false, Ordering::AcqRel)
            && !self.is_released()
            && self.is_acquiring_process_with_ops(&RealLiveness)
        {
            // Never panic inside Drop (panicking during unwind aborts the process).
            let _ = self.release();
        }
    }
}

// ---- `<lock>/` Container Directory & Initialization Helpers (`XF-LAY-05`, `XF-LAY-06`, `XF-PUB-08`) ----

/// Internal marker error for `XF-PUB-08` sticky-parent ownership refusal so it is never wrapped
/// with `CROSS_USER_HINT`.
#[derive(Debug)]
struct StickyOwnershipError(String);

impl std::fmt::Display for StickyOwnershipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StickyOwnershipError {}

fn is_sticky_ownership_error(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync + 'static>::is::<StickyOwnershipError>)
}

/// Whether the lock's parent is a directory. An error that does not say "no such path" is
/// returned, so that no caller mistakes it for a missing parent.
fn parent_is_dir(fs: &dyn FsOps, lock_path: &Path) -> Result<bool, LockError> {
    let Some(parent) = lock_path.parent() else {
        return Ok(false);
    };
    match fs.stat(parent) {
        Ok(st) => Ok(st.is_dir),
        Err(err) if is_path_absent_error(&err) => Ok(false),
        Err(err) => {
            let message = format!(
                "cannot examine lock parent directory {}: {err}",
                parent.display()
            );
            Err(LockError::io_with_message(err, message))
        }
    }
}

fn path_is_dir(fs: &dyn FsOps, path: &Path) -> Result<bool, LockError> {
    match fs.stat(path) {
        Ok(st) => Ok(st.is_dir),
        Err(err) if is_path_absent_error(&err) => Ok(false),
        Err(err) => Err(LockError::io(err)),
    }
}

fn refuse_fuse_mount(fs: &dyn FsOps, dir: &Path, lock_path: &Path) -> Result<(), LockError> {
    if !fs.is_linux_fuse_mount(dir) {
        return Ok(());
    }
    let message = format!(
        "{} is on a FUSE mount, and xflock does not support FUSE file systems",
        dir.display()
    );
    let err = LockError::io(io::Error::new(io::ErrorKind::Unsupported, message));
    Err(err.with_lock_context(lock_path, None))
}

fn check_sticky_parent_ownership(
    fs: &dyn FsOps,
    lock_path: &Path,
    lock_st: StatInfo,
) -> Result<(), LockError> {
    if fs.platform_os() == PlatformOs::Win32 {
        return Ok(());
    }
    let Some(euid) = fs.current_euid() else {
        return Ok(());
    };
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));
    let parent_st = match fs.stat(parent) {
        Ok(st) => st,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(LockError::io(err).with_lock_context(lock_path, None)),
    };
    if (parent_st.mode & STICKY_WORLD_MODE) != STICKY_WORLD_MODE {
        return Ok(());
    }
    if lock_st.uid != euid && lock_st.uid != parent_st.uid {
        let msg = format!(
            "refusing lock container {} owned by uid {} inside sticky world-writable directory {} \
             (expected uid {euid} or {})",
            lock_path.display(),
            lock_st.uid,
            parent.display(),
            parent_st.uid
        );
        let io_err = io::Error::new(
            ErrorKind::PermissionDenied,
            StickyOwnershipError(msg.clone()),
        );
        return Err(LockError::io_with_message(io_err, msg).with_lock_context(lock_path, None));
    }
    Ok(())
}

fn check_marker_regular(
    lock_path: &Path,
    deadline: f64,
    read_only: bool,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    let marker = protocol::marker_file(lock_path);
    let mst = match retry_delete_pending(fs, clock, || {
        lstat_regular_or_recheck_smb_mode(fs, clock, &marker, deadline, read_only)
    }) {
        Ok(st) => st,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) if is_nofollow_errno(&err) => {
            return Err(LockError::InvalidContainer {
                lock_path: lock_path.to_path_buf(),
                reason: ContainerInvalidReason::NotALock,
                record_token: None,
                entries: vec![MARKER_FILE_NAME.to_owned()],
                message: format!(
                    "invalid lock container {}: {MARKER_FILE_NAME} is a symlink",
                    lock_path.display()
                ),
            });
        }
        Err(err) => return Err(LockError::io(err)),
    };
    if mst.is_symlink_or_reparse || !mst.is_file {
        return Err(LockError::InvalidContainer {
            lock_path: lock_path.to_path_buf(),
            reason: ContainerInvalidReason::NotALock,
            record_token: None,
            entries: vec![MARKER_FILE_NAME.to_owned()],
            message: format!(
                "invalid lock container {}: {MARKER_FILE_NAME} is not a regular file",
                lock_path.display()
            ),
        });
    }
    if mst.size != 0 {
        return Err(LockError::InvalidContainer {
            lock_path: lock_path.to_path_buf(),
            reason: ContainerInvalidReason::NotALock,
            record_token: None,
            entries: vec![MARKER_FILE_NAME.to_owned()],
            message: format!(
                "invalid lock container {}: {MARKER_FILE_NAME} is not empty (expected 0-byte marker)",
                lock_path.display()
            ),
        });
    }
    Ok(true)
}

/// On Linux SMB (where `<lock>/` cannot be listed under `XF-INS-05`), detect legacy `f01`
/// sibling sidecar directories (`<parent>/.<name>.locktmp`, plus `<parent>/<name>.locktmp` for
/// dotfile lock names) via `lstat` only before fast-initializing `.xflock-f02`.
///
/// Skips any `.locktmp` directory that is itself an initialized `f02` container (carrying a
/// valid 0-byte `.xflock-f02` marker) so legitimate `f02` lock names ending in `.locktmp`
/// coexist without false positives.
fn check_linux_smb_legacy_f01_sidecar(lock_path: &Path, fs: &dyn FsOps) -> Result<(), LockError> {
    let Some(name) = lock_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));
    let mut candidates = vec![format!(".{name}.locktmp")];
    if name.starts_with('.') {
        candidates.push(format!("{name}.locktmp"));
    }
    for cand_name in candidates {
        let cand = parent.join(&cand_name);
        let cst = match fs.lstat(&cand) {
            Ok(st) => st,
            Err(err) if err.kind() == ErrorKind::NotFound || is_enotdir_error(&err) => continue,
            Err(err) => return Err(LockError::io(err)),
        };
        if cst.is_symlink_or_reparse || !cst.is_dir {
            continue;
        }
        match fs.lstat(&protocol::marker_file(&cand)) {
            Ok(marker_st)
                if !marker_st.is_symlink_or_reparse && marker_st.is_file && marker_st.size == 0 =>
            {
                continue;
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(LockError::io(err)),
        }
        return Err(LockError::InvalidContainer {
            lock_path: lock_path.to_path_buf(),
            reason: ContainerInvalidReason::LegacyF01Lock,
            record_token: None,
            entries: vec![cand_name.clone()],
            message: format!(
                "refusing to initialize lock {} on Linux SMB because legacy xflock f01 sidecar \
                 directory {cand_name:?} exists in {}: xflock f02 cannot share a lock with \
                 v0.1/v0.2 callers; stop every f01 caller on this lock, release any legacy lock \
                 with v0.2 (or remove the stopped legacy lock and {cand_name:?}), upgrade to \
                 xflock f02, and retry",
                lock_path.display(),
                parent.display()
            ),
        });
    }
    Ok(())
}

fn verify_existing_container(
    lock_path: &Path,
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<StatInfo, LockError> {
    let st = match retry_delete_pending(fs, clock, || {
        lstat_dir_or_recheck_smb(fs, clock, lock_path, deadline)
    }) {
        Ok(st) => st,
        Err(err) if is_enotdir_error(&err) => {
            return Err(LockError::not_a_directory(
                lock_path.to_path_buf(),
                format!("lock path is not a directory: {}", lock_path.display()),
            ));
        }
        Err(err) if is_nofollow_errno(&err) => {
            return Err(LockError::not_a_directory(
                lock_path.to_path_buf(),
                format!("lock path is a symlink: {}", lock_path.display()),
            ));
        }
        Err(err) => return Err(LockError::io(err)),
    };
    if st.is_symlink_or_reparse {
        return Err(LockError::not_a_directory(
            lock_path.to_path_buf(),
            format!(
                "lock path is a symlink or reparse point: {}",
                lock_path.display()
            ),
        ));
    }
    refuse_fuse_mount(fs, lock_path, lock_path)?;
    check_sticky_parent_ownership(fs, lock_path, st)?;
    Ok(st)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InitEntriesVerdict {
    MarkerReady,
    Retry,
    Clean,
}

enum VerifiedOwnerToken {
    None,
    Token(String),
    Retry,
}

fn verified_regular_owner_token(
    directory: &Path,
    owner_matches: &[(String, String)],
    allow_retry: bool,
    fs: &dyn FsOps,
) -> Result<VerifiedOwnerToken, io::Error> {
    if owner_matches.len() != 1 {
        return Ok(VerifiedOwnerToken::None);
    }
    let (owner_name, owner_tok) = &owner_matches[0];
    let ost = match fs.lstat(&directory.join(owner_name)) {
        Ok(st) => st,
        Err(err) if is_missing_error(&err) => {
            return Ok(if allow_retry {
                VerifiedOwnerToken::Retry
            } else {
                VerifiedOwnerToken::None
            });
        }
        Err(err) => return Err(err),
    };
    if !ost.is_symlink_or_reparse && ost.is_file {
        Ok(VerifiedOwnerToken::Token(owner_tok.clone()))
    } else {
        Ok(VerifiedOwnerToken::None)
    }
}

fn inspect_init_entries(
    lock_path: &Path,
    entries: &[String],
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<InitEntriesVerdict, LockError> {
    if entries.iter().any(|name| name == MARKER_FILE_NAME) {
        return if check_marker_regular(lock_path, deadline, false, fs, clock)? {
            Ok(InitEntriesVerdict::MarkerReady)
        } else {
            Ok(InitEntriesVerdict::Retry)
        };
    }

    let mut owner_matches: Vec<(String, String)> = Vec::new();
    let mut foreign: Vec<String> = Vec::new();
    for name in entries {
        if let Some(tok) = protocol::match_owner_file(name) {
            owner_matches.push((name.clone(), tok.to_owned()));
            continue;
        }
        if protocol::match_init_entry(name).is_none() {
            foreign.push(name.clone());
            continue;
        }
        let ist = match fs.lstat(&lock_path.join(name)) {
            Ok(st) => st,
            Err(err) if is_missing_error(&err) => return Ok(InitEntriesVerdict::Retry),
            Err(err) => return Err(LockError::io(err)),
        };
        if ist.is_symlink_or_reparse || !ist.is_file || ist.size != 0 {
            foreign.push(name.clone());
        }
    }

    if !owner_matches.is_empty() {
        let mut owner_names: Vec<String> = owner_matches.iter().map(|(n, _)| n.clone()).collect();
        owner_names.sort();
        let rec_token = match verified_regular_owner_token(lock_path, &owner_matches, true, fs)
            .map_err(LockError::io)?
        {
            VerifiedOwnerToken::Retry => return Ok(InitEntriesVerdict::Retry),
            VerifiedOwnerToken::Token(tok) => Some(tok),
            VerifiedOwnerToken::None => None,
        };
        let mut all_shown: Vec<String> = entries.to_vec();
        all_shown.sort();
        all_shown.truncate(MAX_INSPECT_FOREIGN_ENTRIES);
        return Err(LockError::InvalidContainer {
            lock_path: lock_path.to_path_buf(),
            reason: ContainerInvalidReason::LegacyF01Lock,
            record_token: rec_token,
            entries: all_shown,
            message: format!(
                "lock {} uses legacy xflock f01 format ({}): xflock f02 cannot share a lock with \
                 v0.1/v0.2 callers; stop every f01 caller on this lock, release the legacy lock \
                 with v0.2 (or remove the stopped legacy lock and its sibling .locktmp \
                 directory), upgrade to xflock f02, and retry",
                lock_path.display(),
                owner_names[0]
            ),
        });
    }

    if !foreign.is_empty() {
        foreign.sort();
        foreign.truncate(MAX_INSPECT_FOREIGN_ENTRIES);
        let mut listed = foreign
            .iter()
            .take(10)
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        if foreign.len() > 10 {
            let _ = write!(listed, " (+{} more)", foreign.len() - 10);
        }
        return Err(LockError::InvalidContainer {
            lock_path: lock_path.to_path_buf(),
            reason: ContainerInvalidReason::NotALock,
            record_token: None,
            entries: foreign,
            message: format!(
                "refusing to initialize non-empty directory {} as an xflock f02 lock container: \
                 unexpected entries remain ({listed})",
                lock_path.display()
            ),
        });
    }

    Ok(InitEntriesVerdict::Clean)
}

enum EnsureOutcome {
    Ready,
    Vanished(io::Error),
}

struct InitFileGuard<'a> {
    path: PathBuf,
    fs: &'a dyn FsOps,
    armed: bool,
}

impl Drop for InitFileGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.fs.unlink(&self.path);
        }
    }
}

/// Verify or initialize `<lock>/` and `<lock>/.xflock-f02` (`XF-LAY-05`, `XF-LAY-06`,
/// `XF-NAM-05`, `XF-PUB-08`).
///
/// Hot path runs `lstat(<lock>)`, Linux `XF-NAM-05` on `<lock>`, POSIX `XF-PUB-08` sticky-parent
/// check, and `lstat(<lock>/.xflock-f02)` with zero `listdir`, `open`, or `read` calls.
enum MarkerCheckState {
    Ready,
    Absent,
    Stale(io::Error),
}

fn check_marker_or_refresh(
    lock_path: &Path,
    parent: &Path,
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<MarkerCheckState, LockError> {
    match check_marker_regular(lock_path, deadline, false, fs, clock) {
        Ok(true) => Ok(MarkerCheckState::Ready),
        Ok(false) => Ok(MarkerCheckState::Absent),
        Err(LockError::Io { source, .. }) if is_estale_error(&source) => {
            drop_stale_dir_cache(fs, parent, &[lock_path]);
            Ok(MarkerCheckState::Stale(source))
        }
        Err(err) => Err(err),
    }
}

fn inspect_init_entries_or_refresh(
    lock_path: &Path,
    parent: &Path,
    entries: &[String],
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<InitEntriesVerdict, LockError> {
    match inspect_init_entries(lock_path, entries, deadline, fs, clock) {
        Ok(verdict) => Ok(verdict),
        Err(LockError::Io { source, .. }) if is_estale_error(&source) => {
            drop_stale_dir_cache(fs, parent, &[lock_path]);
            Ok(InitEntriesVerdict::Retry)
        }
        Err(err) => Err(err),
    }
}

fn ensure_container_dir(
    lock_path: &Path,
    make_parents: bool,
    private: bool,
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<EnsureOutcome, LockError> {
    let (dir_mode, file_mode) = modes_for_private(private);
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));
    let marker = protocol::marker_file(lock_path);
    let mut last_stale: Option<io::Error> = None;
    let mut verified = false;
    let mut created_container = false;

    for _ in 0..INSPECT_TRANSITION_RETRIES {
        match verify_existing_container(lock_path, deadline, fs, clock) {
            Ok(_) => {}
            Err(LockError::Io { source, .. }) if is_estale_error(&source) => {
                created_container = false;
                last_stale = Some(source);
                drop_stale_dir_cache(fs, parent, &[lock_path]);
                continue;
            }
            Err(orig_err) => {
                let is_not_found = matches!(
                    orig_err,
                    LockError::Io { ref source, .. } if source.kind() == ErrorKind::NotFound
                );
                let may_be_parent_err = is_not_found
                    || matches!(orig_err, LockError::NotADirectory { .. })
                    || matches!(
                        orig_err,
                        LockError::Io { ref source, .. }
                            if !is_sticky_ownership_error(source)
                                && source.kind() != ErrorKind::Unsupported
                                && !is_linux_smb_transient_error(fs, source, lock_path)
                    );
                if !may_be_parent_err {
                    return Err(orig_err);
                }
                if !parent_is_dir(fs, lock_path)? {
                    if !make_parents {
                        return Err(LockError::ParentNotFound {
                            parent: parent.to_path_buf(),
                            message: format!(
                                "lock parent directory does not exist (pass make_parents=True to \
                                 create it): {}",
                                parent.display()
                            ),
                        });
                    }
                    let existing = parent
                        .ancestors()
                        .find(|dir| fs.stat(dir).is_ok_and(|st| st.is_dir));
                    refuse_fuse_mount(fs, existing.unwrap_or(parent), lock_path)?;
                    let mkdir_res = if private {
                        fs.mkdir_all_mode(parent, dir_mode)
                    } else {
                        fs.mkdir_all(parent)
                    };
                    mkdir_res.map_err(|err| {
                        if is_enotdir_error(&err) {
                            LockError::not_a_directory(
                                parent.to_path_buf(),
                                format!("{err}: {}", parent.display()),
                            )
                        } else {
                            LockError::io(err)
                        }
                    })?;
                } else if !is_not_found {
                    return Err(orig_err);
                }
                refuse_fuse_mount(fs, parent, lock_path)?;
                let mk_dl = deadline.min(clock.monotonic_s() + fs::WIN_RETRY_S);
                match retry_win_permission(fs, clock, Some(mk_dl), || fs.mkdir(lock_path, dir_mode))
                {
                    Ok(()) => {
                        created_container = true;
                    }
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                        created_container = false;
                        revalidate_parent_dir(fs, parent);
                    }
                    Err(err) => return Err(LockError::io(err)),
                }
                match verify_existing_container(lock_path, deadline, fs, clock) {
                    Ok(_) => {}
                    Err(LockError::Io { source, .. }) if is_missing_error(&source) => {
                        created_container = false;
                        last_stale = Some(source);
                        drop_stale_dir_cache(fs, parent, &[lock_path]);
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        match check_marker_or_refresh(lock_path, parent, deadline, fs, clock)? {
            MarkerCheckState::Ready => return Ok(EnsureOutcome::Ready),
            MarkerCheckState::Absent => {
                verified = true;
                break;
            }
            MarkerCheckState::Stale(err) => {
                created_container = false;
                last_stale = Some(err);
            }
        }
    }

    if !verified {
        return Ok(EnsureOutcome::Vanished(last_stale.unwrap_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                format!("container vanished during init: {}", lock_path.display()),
            )
        })));
    }

    // Linux SMB fast-init (Option 3B / XF-INS-05) and unknown-mount fail-closed gate:
    // never list `<lock>/` when `may_look_into` is false.
    if !fs.may_look_into(lock_path) {
        if fs.is_linux_smb_filesystem(lock_path) {
            if let Err(err) = check_linux_smb_legacy_f01_sidecar(lock_path, fs) {
                if created_container {
                    let _ = fs.rmdir(lock_path);
                }
                return Err(err);
            }
        } else if !created_container {
            return Err(LockError::io(io::Error::other(ExplainedEio(format!(
                "cannot verify filesystem type of existing lock container {} (statfs unavailable); \
                 refusing to list or initialize it without risking a Linux SMB kernel hang \
                 (XF-INS-05)",
                lock_path.display()
            )))));
        }
        let marker_dl = deadline.min(clock.monotonic_s() + fs::WIN_RETRY_S);
        match retry_win_permission(fs, clock, Some(marker_dl), || {
            fs.write_exclusive_file(&marker, b"", file_mode, false)
        }) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err)
                if is_missing_error(&err)
                    || (is_enotdir_error(&err) && fs.is_linux_smb_filesystem(lock_path)) =>
            {
                drop_stale_dir_cache(fs, parent, &[lock_path]);
                return Ok(EnsureOutcome::Vanished(err));
            }
            Err(err) => return Err(LockError::io(err)),
        }
        return match check_marker_or_refresh(lock_path, parent, deadline, fs, clock)? {
            MarkerCheckState::Ready => Ok(EnsureOutcome::Ready),
            MarkerCheckState::Absent => Ok(EnsureOutcome::Vanished(io::Error::new(
                ErrorKind::NotFound,
                format!("marker vanished during init: {}", marker.display()),
            ))),
            MarkerCheckState::Stale(err) => Ok(EnsureOutcome::Vanished(err)),
        };
    }

    // All other filesystems: race-free 5-step `.init-<token>` initialization.
    for _ in 0..INSPECT_TRANSITION_RETRIES {
        let entries = match retry_delete_pending(fs, clock, || fs.listdir(lock_path)) {
            Ok(entries) => entries,
            Err(err) if is_missing_error(&err) => {
                drop_stale_dir_cache(fs, parent, &[lock_path]);
                continue;
            }
            Err(err) => return Err(LockError::io(err)),
        };
        match inspect_init_entries_or_refresh(lock_path, parent, &entries, deadline, fs, clock)? {
            InitEntriesVerdict::MarkerReady => return Ok(EnsureOutcome::Ready),
            InitEntriesVerdict::Retry => continue,
            InitEntriesVerdict::Clean => {}
        }

        let init_tok = new_lock_token(fs, clock).map_err(LockError::io)?;
        let init_path = lock_path.join(format!(".init-{init_tok}"));
        let win_dl = deadline.min(clock.monotonic_s() + fs::WIN_RETRY_S);
        match retry_win_permission(fs, clock, Some(win_dl), || {
            fs.write_exclusive_file(&init_path, b"", file_mode, false)
        }) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err)
                if is_missing_error(&err)
                    || (is_enotdir_error(&err) && fs.is_linux_smb_filesystem(lock_path)) =>
            {
                drop_stale_dir_cache(fs, parent, &[lock_path]);
                continue;
            }
            Err(err) => return Err(LockError::io(err)),
        }
        let mut init_guard = InitFileGuard {
            path: init_path.clone(),
            fs,
            armed: true,
        };

        let entries2 = match retry_delete_pending(fs, clock, || fs.listdir(lock_path)) {
            Ok(entries) => entries,
            Err(err) if is_missing_error(&err) => {
                drop(init_guard);
                drop_stale_dir_cache(fs, parent, &[lock_path]);
                continue;
            }
            Err(err) => return Err(LockError::io(err)),
        };
        match inspect_init_entries_or_refresh(lock_path, parent, &entries2, deadline, fs, clock)? {
            InitEntriesVerdict::MarkerReady => {
                drop(init_guard);
                return Ok(EnsureOutcome::Ready);
            }
            InitEntriesVerdict::Retry => {
                drop(init_guard);
                continue;
            }
            InitEntriesVerdict::Clean => {}
        }

        let rename_dl = deadline.min(clock.monotonic_s() + fs::WIN_RETRY_S);
        match retry_win_permission(fs, clock, Some(rename_dl), || {
            fs.rename(&init_path, &marker)
        }) {
            Ok(()) => {
                init_guard.armed = false;
                if matches!(
                    check_marker_or_refresh(lock_path, parent, deadline, fs, clock)?,
                    MarkerCheckState::Ready
                ) {
                    return Ok(EnsureOutcome::Ready);
                }
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists || is_missing_error(&err) => {
                drop(init_guard);
                if is_missing_error(&err) {
                    drop_stale_dir_cache(fs, parent, &[lock_path]);
                }
                if matches!(
                    check_marker_or_refresh(lock_path, parent, deadline, fs, clock)?,
                    MarkerCheckState::Ready
                ) {
                    return Ok(EnsureOutcome::Ready);
                }
            }
            Err(err) => return Err(LockError::io(err)),
        }
    }

    match check_marker_or_refresh(lock_path, parent, deadline, fs, clock)? {
        MarkerCheckState::Ready => Ok(EnsureOutcome::Ready),
        MarkerCheckState::Absent => Ok(EnsureOutcome::Vanished(io::Error::new(
            ErrorKind::NotFound,
            format!("marker not ready after init: {}", marker.display()),
        ))),
        MarkerCheckState::Stale(err) => Ok(EnsureOutcome::Vanished(err)),
    }
}

fn try_rmdir_empty_lock(
    path: &Path,
    retry_win_deadline: Option<f64>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let st = match fs.lstat(path) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    if st.is_symlink_or_reparse || !st.is_dir {
        return false;
    }
    let res = if fs.platform_os() == PlatformOs::Win32 && retry_win_deadline.is_some() {
        retry_win_permission(fs, clock, retry_win_deadline, || fs.rmdir(path))
    } else {
        fs.rmdir(path)
    };
    match res {
        Ok(()) => true,
        Err(err) => err.kind() == ErrorKind::NotFound,
    }
}

fn probe_fs_now(lock_path: &Path, file_mode: u32, fs: &dyn FsOps, clock: &dyn ClockOps) -> f64 {
    let Ok(tok) = new_lock_token(fs, clock) else {
        return clock.wall_time_s();
    };
    let probe = lock_path.join(format!("retire-{tok}.json"));
    let created = retry_win_permission(fs, clock, None, || {
        fs.write_exclusive_file(&probe, b"", file_mode, false)
    });
    let now = created.and_then(|()| fs.lstat(&probe));
    let _ = fs.unlink(&probe);
    now.map_or_else(|_| clock.wall_time_s(), |st| st.mtime_s)
}

fn find_single_owner_file_name(
    entries: &[String],
    expected_owner_file: Option<&str>,
) -> Option<String> {
    if entries.len() != 1 {
        return None;
    }
    let name = &entries[0];
    if let Some(exp) = expected_owner_file {
        (name == exp).then(|| name.clone())
    } else {
        protocol::match_owner_file(name).map(|_| name.clone())
    }
}

fn remove_flat_dir(
    detached: &Path,
    owner_file: Option<&str>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> io::Result<()> {
    let expected_name: Option<String> = owner_file.map(str::to_owned).or_else(|| {
        detached
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(protocol::match_stage_entry)
            .map(protocol::owner_filename)
    });
    let st = match fs.lstat(detached) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if st.is_symlink_or_reparse || !st.is_dir {
        return Err(io::Error::new(
            ErrorKind::NotADirectory,
            format!("refusing to remove non-directory: {}", detached.display()),
        ));
    }
    let target_name = match expected_name {
        Some(n) => Some(n),
        None => match fs.listdir(detached) {
            Ok(entries) => find_single_owner_file_name(&entries, None),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        },
    };
    if let Some(name) = target_name {
        let file_path = detached.join(&name);
        match fs.lstat(&file_path) {
            Ok(fst) => {
                if fst.is_symlink_or_reparse || !fst.is_file {
                    return Err(io::Error::other(format!(
                        "refusing to remove non-regular {name:?} in {}",
                        detached.display()
                    )));
                }
                match retry_win_permission(fs, clock, None, || fs.unlink(&file_path)) {
                    Ok(()) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    match retry_win_permission(fs, clock, None, || fs.rmdir(detached)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

// ---- Sidecar Pruning (Rule 5) ----

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SidecarDirKind {
    Stage,
    Clean,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SidecarVerdict {
    Empty,
    Abandoned,
    Valid,
    Skip,
}

fn verify_sidecar_dir(
    dir_path: &Path,
    kind: SidecarDirKind,
    suffix_token: Option<&str>,
    fs: &dyn FsOps,
) -> (SidecarVerdict, Option<String>) {
    let Ok(st) = fs.lstat(dir_path) else {
        return (SidecarVerdict::Skip, None);
    };
    if st.is_symlink_or_reparse || !st.is_dir {
        return (SidecarVerdict::Skip, None);
    }
    let Ok(entries) = fs.listdir(dir_path) else {
        return (SidecarVerdict::Skip, None);
    };
    if entries.is_empty() {
        return (SidecarVerdict::Empty, None);
    }
    if entries.len() != 1 {
        return (SidecarVerdict::Skip, None);
    }
    let entry = &entries[0];
    let Some(file_token) = protocol::match_owner_file(entry) else {
        return (SidecarVerdict::Skip, None);
    };
    if kind == SidecarDirKind::Stage && suffix_token != Some(file_token) {
        return (SidecarVerdict::Skip, None);
    }
    if kind == SidecarDirKind::Clean {
        if let Some(suf) = suffix_token {
            if file_token != suf {
                return (SidecarVerdict::Skip, None);
            }
        }
    }
    let Ok(ReadRegularResult::Ok(raw)) =
        fs.read_regular_file(&dir_path.join(entry), MAX_OWNER_BYTES)
    else {
        return (SidecarVerdict::Skip, None);
    };
    if raw.is_empty() {
        return (SidecarVerdict::Abandoned, Some(entry.clone()));
    }
    if protocol::parse_owner_record(&raw, Some(file_token)).is_none() {
        return (SidecarVerdict::Skip, None);
    }
    (SidecarVerdict::Valid, Some(entry.clone()))
}

fn remove_verified_cleanup_dir(
    cleanup_path: &Path,
    suffix_token: Option<&str>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let (verdict, owner_entry) =
        verify_sidecar_dir(cleanup_path, SidecarDirKind::Clean, suffix_token, fs);
    if verdict == SidecarVerdict::Skip {
        return false;
    }
    if matches!(verdict, SidecarVerdict::Valid | SidecarVerdict::Abandoned) {
        if let Some(entry) = owner_entry {
            let file_path = cleanup_path.join(entry);
            match fs.lstat(&file_path) {
                Ok(fst) => {
                    if fst.is_symlink_or_reparse || !fst.is_file {
                        return false;
                    }
                    let _ = retry_win_permission(fs, clock, None, || fs.unlink(&file_path));
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(_) => return false,
            }
        }
    }
    let _ = retry_win_permission(fs, clock, None, || fs.rmdir(cleanup_path));
    true
}

fn prune_verified_sidecar_dir(
    locktmp: &Path,
    entry_path: &Path,
    kind: SidecarDirKind,
    suffix_token: Option<&str>,
    now_s: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let Ok(st) = fs.lstat(entry_path) else {
        return false;
    };
    if st.is_symlink_or_reparse || !st.is_dir || (now_s - st.mtime_s) <= SIDECAR_RETENTION_S {
        return false;
    }
    let (verdict, _) = verify_sidecar_dir(entry_path, kind, suffix_token, fs);
    match verdict {
        SidecarVerdict::Skip => false,
        SidecarVerdict::Empty => {
            retry_win_permission(fs, clock, None, || fs.rmdir(entry_path)).is_ok()
        }
        SidecarVerdict::Valid | SidecarVerdict::Abandoned => {
            if kind == SidecarDirKind::Clean {
                return remove_verified_cleanup_dir(entry_path, None, fs, clock);
            }
            // Detach expired `stage-<token>/` into `clean-<id>/` BEFORE unlinking `owner-<token>.json`
            // so a paused acquirer can never publish an emptied staging directory into `<lock>`.
            let Ok(clean_tok) = new_lock_token(fs, clock) else {
                return false;
            };
            let cleanup_path = locktmp.join(format!("clean-{clean_tok}"));
            if retry_win_permission(fs, clock, None, || fs.rename(entry_path, &cleanup_path))
                .is_err()
            {
                return false;
            }
            let _ = remove_verified_cleanup_dir(&cleanup_path, suffix_token, fs, clock);
            true
        }
    }
}

fn retire_receipt_age_s(st: &StatInfo, now_s: f64, platform: PlatformOs) -> f64 {
    let ref_time = if platform == PlatformOs::Win32 {
        st.mtime_s
    } else {
        st.mtime_s.max(st.ctime_s)
    };
    now_s - ref_time
}

fn prune_verified_retire_file(
    locktmp: &Path,
    name: &str,
    now_s: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let file_path = locktmp.join(name);
    let platform = fs.platform_os();
    let Ok(st) = fs.lstat(&file_path) else {
        return false;
    };
    if st.is_symlink_or_reparse
        || !st.is_file
        || st.size > MAX_OWNER_BYTES as u64
        || retire_receipt_age_s(&st, now_s, platform) <= SIDECAR_RETENTION_S
    {
        return false;
    }
    let Ok(ReadRegularResult::Ok(raw)) = fs.read_regular_file(&file_path, MAX_OWNER_BYTES) else {
        return false;
    };
    if !raw.is_empty() && protocol::parse_owner_record(&raw, None).is_none() {
        return false;
    }
    retry_win_permission(fs, clock, None, || fs.unlink(&file_path)).is_ok()
}

fn prune_verified_init_file(
    container: &Path,
    name: &str,
    now_s: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let file_path = container.join(name);
    let Ok(st) = fs.lstat(&file_path) else {
        return false;
    };
    if st.is_symlink_or_reparse
        || !st.is_file
        || st.size != 0
        || (now_s - st.mtime_s) <= SIDECAR_RETENTION_S
    {
        return false;
    }
    retry_win_permission(fs, clock, None, || fs.unlink(&file_path)).is_ok()
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn prune_expired_sidecars(
    lock_path: &Path,
    now_s: Option<f64>,
    exclude_names: &HashSet<String>,
    max_entries: Option<usize>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    prune_expired_sidecars_with_mode(
        lock_path,
        now_s,
        exclude_names,
        max_entries,
        OWNER_FILE_MODE,
        fs,
        clock,
    )
}

fn prune_expired_sidecars_with_mode(
    lock_path: &Path,
    now_s: Option<f64>,
    exclude_names: &HashSet<String>,
    max_entries: Option<usize>,
    file_mode: u32,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let container = lock_path;
    if !fs.may_look_into(container) {
        return false;
    }
    let Ok(st_lt) = fs.lstat(container) else {
        return false;
    };
    if st_lt.is_symlink_or_reparse || !st_lt.is_dir {
        return false;
    }

    let max_expired_attempts = max_entries.map(|m| m * MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER);
    let max_scanned = max_entries.map_or(usize::MAX, |m| (m * MAX_PRUNE_SCAN_MULTIPLIER).max(1024));
    let Ok(names) = fs.scan_dir_names(container, max_scanned) else {
        return false;
    };

    let mut pruned_any = false;
    let mut pruned_count = 0usize;
    let mut expired_attempts = 0usize;
    let mut resolved_now = now_s;
    let platform = fs.platform_os();

    for name in names {
        if max_entries.is_some_and(|cap| pruned_count >= cap) {
            break;
        }
        if max_expired_attempts.is_some_and(|cap| expired_attempts >= cap) {
            break;
        }
        if exclude_names.contains(&name) || name == MARKER_FILE_NAME || name == HELD_DIR_NAME {
            continue;
        }
        let stage_tok = protocol::match_stage_entry(&name);
        let retire_tok = if stage_tok.is_none() {
            protocol::match_retire_entry(&name)
        } else {
            None
        };
        let clean_tok = if stage_tok.is_none() && retire_tok.is_none() {
            protocol::match_clean_entry(&name)
        } else {
            None
        };
        let init_tok = if stage_tok.is_none() && retire_tok.is_none() && clean_tok.is_none() {
            protocol::match_init_entry(&name)
        } else {
            None
        };
        if stage_tok.is_none() && retire_tok.is_none() && clean_tok.is_none() && init_tok.is_none()
        {
            continue;
        }
        let entry_path = container.join(&name);
        let Ok(est) = fs.lstat(&entry_path) else {
            continue;
        };
        if est.is_symlink_or_reparse {
            continue;
        }
        if est.is_dir && (stage_tok.is_some() || clean_tok.is_some()) {
            let cur_now =
                *resolved_now.get_or_insert_with(|| probe_fs_now(lock_path, file_mode, fs, clock));
            if (cur_now - est.mtime_s) <= SIDECAR_RETENTION_S {
                continue;
            }
            expired_attempts += 1;
            let kind = if stage_tok.is_some() {
                SidecarDirKind::Stage
            } else {
                SidecarDirKind::Clean
            };
            if prune_verified_sidecar_dir(
                container,
                &entry_path,
                kind,
                stage_tok,
                cur_now,
                fs,
                clock,
            ) {
                pruned_any = true;
                pruned_count += 1;
            }
        } else if retire_tok.is_some() && est.is_file {
            let cur_now =
                *resolved_now.get_or_insert_with(|| probe_fs_now(lock_path, file_mode, fs, clock));
            if retire_receipt_age_s(&est, cur_now, platform) <= SIDECAR_RETENTION_S {
                continue;
            }
            expired_attempts += 1;
            if prune_verified_retire_file(container, &name, cur_now, fs, clock) {
                pruned_any = true;
                pruned_count += 1;
            }
        } else if init_tok.is_some() && est.is_file && est.size == 0 {
            let cur_now =
                *resolved_now.get_or_insert_with(|| probe_fs_now(lock_path, file_mode, fs, clock));
            if (cur_now - est.mtime_s) <= SIDECAR_RETENTION_S {
                continue;
            }
            expired_attempts += 1;
            if prune_verified_init_file(container, &name, cur_now, fs, clock) {
                pruned_any = true;
                pruned_count += 1;
            }
        }
    }

    pruned_any
}

struct PruneRollback<'a> {
    key: &'a OsStr,
    now_mono: f64,
    completed: bool,
}

impl Drop for PruneRollback<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let table = LAST_PRUNE_MONO.get();
            let _rguard = table.guard.lock();
            let mut map = table
                .map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.get(self.key).copied() == Some(self.now_mono) {
                map.remove(self.key);
            }
        }
    }
}

fn maybe_prune_expired_sidecars(
    state: &AcquireState,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    if state.timeout == Some(0.0) {
        return false;
    }
    let table = LAST_PRUNE_MONO.get();
    let key = normcase_key(&state.path, fs.platform_os());
    let now_mono = clock.monotonic_s();

    {
        let _rguard = table.guard.lock();
        let mut map = table
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&last) = map.get(&key) {
            if (now_mono - last) < SIDECAR_INTERVAL_S {
                return false;
            }
        }
        if map.len() >= MAX_LAST_PRUNE_ENTRIES {
            map.clear();
        }
        map.insert(key.clone(), now_mono);
    }

    // Reset throttle slot if pruning unwinds on panic.
    let mut rb = PruneRollback {
        key: &key,
        now_mono,
        completed: false,
    };

    // On Windows, `utime_now` stamps the local client clock via `SetFileTime`, which poisons
    // SMB pruning if the client clock leads the server. Pass `None` so `prune_expired_sidecars`
    // lazily probes the filesystem clock only when candidates exist.
    let now_s = if fs.platform_os() == PlatformOs::Win32 {
        None
    } else {
        let owner_path =
            protocol::held_dir(&state.path).join(protocol::owner_filename(&state.token));
        fs.lstat(&owner_path)
            .or_else(|_| fs.lstat(&state.path))
            .ok()
            .map(|st| st.mtime_s)
    };
    let empty_excludes = HashSet::new();
    let (_, file_mode) = modes_for_private(state.private);
    let res = prune_expired_sidecars_with_mode(
        &state.path,
        now_s,
        &empty_excludes,
        Some(MAX_PRUNE_CANDIDATES_PER_ACQUIRE),
        file_mode,
        fs,
        clock,
    );
    rb.completed = true;
    res
}

// ---- Staging & Durability (Rule 3.2) ----

enum StageOutcome {
    Ready(PathBuf),
    Vanished(io::Error),
}

#[expect(
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    reason = "Direct port of Python _prepare_stage_dir staging inputs"
)]
fn prepare_stage_dir(
    lock_path: &Path,
    token: &str,
    fsync: bool,
    make_parents: bool,
    private: bool,
    deadline: f64,
    container_verified: bool,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<StageOutcome, LockError> {
    let (dir_mode, file_mode) = modes_for_private(private);
    let owner = liveness.build_owner_identity();
    let encoded = protocol::serialize_owner_record(token, &owner);
    let owner_name = protocol::owner_filename(token);
    let stage_dir = lock_path.join(format!("stage-{token}"));
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));

    for attempt in 0..2 {
        let ensured = if container_verified && attempt == 0 {
            Ok(EnsureOutcome::Ready)
        } else {
            ensure_container_dir(lock_path, make_parents, private, deadline, fs, clock)
        };
        let made = match ensured {
            Ok(EnsureOutcome::Ready) => {
                retry_win_permission(fs, clock, None, || fs.mkdir(&stage_dir, dir_mode))
                    .map_err(LockError::io)
            }
            Ok(EnsureOutcome::Vanished(err)) => return Ok(StageOutcome::Vanished(err)),
            Err(err) => Err(err),
        };
        match made {
            Ok(()) => break,
            Err(LockError::Io { source, .. }) if source.kind() == ErrorKind::AlreadyExists => {
                // Retransmitted NFS MKDIR whose first reply was lost; clean empty dir & restage.
                let _ = fs.rmdir(&stage_dir);
                return Ok(StageOutcome::Vanished(source));
            }
            Err(LockError::Io { source, .. })
                if !is_sticky_ownership_error(&source)
                    && (is_missing_error(&source)
                        || is_linux_smb_transient_error(fs, &source, lock_path)) =>
            {
                // `<lock>` vanished or this client has an outdated directory cache view.
                drop_stale_dir_cache(fs, parent, &[lock_path]);
                if attempt > 0 {
                    return Ok(StageOutcome::Vanished(source));
                }
            }
            Err(err) => return Err(err),
        }
    }

    let cleanup_stage = || {
        let _ = remove_flat_dir(&stage_dir, Some(&owner_name), fs, clock);
    };
    let owner_path = stage_dir.join(&owner_name);
    if let Err(err) = fs.write_exclusive_file(&owner_path, &encoded, file_mode, fsync) {
        // Check whether `stage_dir` actually vanished BEFORE `cleanup_stage` removes it!
        // A flush/close FileNotFoundError (e.g., Win32 ERROR_BAD_NETPATH=53 / ERROR_BAD_NET_NAME=67)
        // while `stage_dir` still exists must fail fast as Io rather than spinning as vanished.
        let stage_vanished = err.kind() == ErrorKind::AlreadyExists
            || (err.kind() == ErrorKind::NotFound
                && fs
                    .lstat(&stage_dir)
                    .is_err_and(|e| e.kind() == ErrorKind::NotFound));
        cleanup_stage();
        if stage_vanished {
            return Ok(StageOutcome::Vanished(err));
        }
        return Err(LockError::io(err));
    }

    if fsync {
        match fs.fsync_dir_if_supported(&stage_dir) {
            Ok(true) => {}
            Ok(false) => {
                cleanup_stage();
                return Ok(StageOutcome::Vanished(io::Error::new(
                    ErrorKind::NotFound,
                    format!("stage directory vanished: {}", stage_dir.display()),
                )));
            }
            Err(err) => {
                cleanup_stage();
                return Err(LockError::io(err));
            }
        }
    }

    Ok(StageOutcome::Ready(stage_dir))
}

// ---- Lock Path Inspection (Rule 2) ----

/// `lstat` of `target_path` if it is a real directory, otherwise the inspection that says what it
/// is (`Absent`, `NotADir`, or `IoError`). Lists nothing.
fn lstat_lock_dir(
    target_path: &Path,
    raise_on_error: bool,
    deadline: f64,
    label: &str,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> io::Result<Result<StatInfo, LockInspection>> {
    let st = match retry_delete_pending(fs, clock, || {
        lstat_dir_or_recheck_smb(fs, clock, target_path, deadline)
    }) {
        Ok(st) => st,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Err(LockInspection::absent())),
        Err(err) if is_enotdir_error(&err) => {
            return Ok(Err(LockInspection::not_a_dir(format!(
                "{label} is not a directory"
            ))));
        }
        Err(err) if is_nofollow_errno(&err) => {
            return Ok(Err(LockInspection::not_a_dir(format!(
                "{label} is a symlink"
            ))));
        }
        Err(err) if raise_on_error => return Err(err),
        Err(err) if is_estale_error(&err) => return Ok(Err(LockInspection::absent())),
        Err(err) => return Ok(Err(LockInspection::io_error(0.0, err.to_string()))),
    };
    Ok(if st.is_symlink_or_reparse {
        Err(LockInspection::not_a_dir(format!(
            "{label} is a symlink or reparse point"
        )))
    } else {
        Ok(st)
    })
}

fn retry_delete_pending<T>(
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
    op: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let deadline = clock.monotonic_s() + WIN_DELETE_PENDING_S;
    retry_win_permission(fs, clock, Some(deadline), op)
}

/// Whether `lstat` shows real directories at `<lock>` and `<lock>/held` and a regular file
/// `owner_name` inside `<lock>/held`. The name carries the token, so nothing needs to be listed
/// or read to know the holder.
fn is_record_in_place(lock_path: &Path, owner_name: &str, fs: &dyn FsOps) -> bool {
    let held = protocol::held_dir(lock_path);
    fs.lstat(lock_path)
        .is_ok_and(|st| st.is_dir && !st.is_symlink_or_reparse)
        && fs
            .lstat(&held)
            .is_ok_and(|st| st.is_dir && !st.is_symlink_or_reparse)
        && fs
            .lstat(&held.join(owner_name))
            .is_ok_and(|st| st.is_file && !st.is_symlink_or_reparse)
}

/// Inspects `<lock>/held`. `deadline` limits the recheck of a path that is not a directory
/// (Linux SMB).
///
/// `tokens` are those whose records the caller looks for. Their names are enough, so these records
/// are not opened, and may be damaged. A release sets `raise_on_error`: it gets an I/O error as
/// such, and `Absent` if only the record of another holder is there.
pub(crate) fn inspect_lock_path(
    lock_path: &Path,
    raise_on_error: bool,
    tokens: &[String],
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> io::Result<LockInspection> {
    if let Err(insp) = lstat_lock_dir(lock_path, raise_on_error, deadline, "lock path", fs, clock)?
    {
        return Ok(insp);
    }
    let held = protocol::held_dir(lock_path);
    let held_label = format!("lock held path {}", held.display());
    let mtime = match lstat_lock_dir(&held, raise_on_error, deadline, &held_label, fs, clock)? {
        Ok(st) => st.mtime_s,
        Err(insp) => return Ok(insp),
    };
    let found = |kind: InspectionKind| LockInspection {
        kind,
        mtime,
        ..LockInspection::absent()
    };
    let bad = |detail: String| {
        Ok(LockInspection {
            detail,
            ..found(InspectionKind::Unexpected)
        })
    };
    // What an error from inside `<lock>/held` means, which may be gone by now.
    let failed = |err: io::Error| match lstat_lock_dir(
        &held,
        raise_on_error,
        deadline,
        &held_label,
        fs,
        clock,
    )? {
        Err(insp) => Ok(insp),
        Ok(_) if raise_on_error => Err(err),
        Ok(_) => Ok(LockInspection::io_error(mtime, err.to_string())),
    };

    let wanted: Vec<String> = tokens.iter().map(|t| protocol::owner_filename(t)).collect();
    if !fs.may_look_into(lock_path) {
        // If one process lists `<lock>/held`, or opens a record in it, while others publish or
        // release, the kernel of this client can block them all for good (XF-INS-05). So only look
        // for records whose names are known. `lstat` can still show one that is gone, while setting
        // its timestamp asks the server.
        for entry in wanted {
            match fs.lstat(&held.join(&entry)) {
                Ok(st) if st.is_file && touch_owner_file_best_effort(fs, &held, &entry) => {
                    return Ok(LockInspection {
                        owner_file: Some(entry),
                        ..found(InspectionKind::Valid)
                    });
                }
                Err(err) if !is_missing_error(&err) => return failed(err),
                _ => {}
            }
        }
        return Ok(found(InspectionKind::Unlisted));
    }

    let mut attempt = 0;
    loop {
        attempt += 1;
        let names = match retry_delete_pending(fs, clock, || fs.listdir(&held)) {
            Ok(names) => names,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(LockInspection::absent()),
            // Another directory is there now.
            Err(err) if is_estale_error(&err) && attempt < INSPECT_TRANSITION_RETRIES => continue,
            Err(err) => return failed(err),
        };
        // A holder may release its lock although foreign entries are in it.
        let known = names.iter().find(|name| wanted.contains(name));
        let Some(entry) = known.or(names.first()).cloned() else {
            return Ok(found(InspectionKind::Empty));
        };
        if known.is_none() {
            let is_record = |name: &String| protocol::match_owner_file(name).is_some();
            if raise_on_error && !wanted.is_empty() && names.iter().any(is_record) {
                return Ok(LockInspection::absent());
            }
            if names.len() > 1 {
                return bad(format!("lock directory contains {} entries", names.len()));
            }
        }
        let Some(filename_token) = protocol::match_owner_file(&entry) else {
            return bad(format!("unexpected entry {entry:?} in lock directory"));
        };

        let record_path = held.join(&entry);
        let read = retry_delete_pending(fs, clock, || {
            if known.is_some() {
                let st = fs.lstat(&record_path)?;
                return Ok(if st.is_file && !st.is_symlink_or_reparse {
                    ReadRegularResult::Ok(Vec::new())
                } else {
                    ReadRegularResult::Invalid
                });
            }
            fs.read_regular_file(&record_path, MAX_OWNER_BYTES)
        });
        let raw = match read {
            Ok(ReadRegularResult::Ok(_)) if known.is_some() => {
                return Ok(LockInspection {
                    owner_file: Some(entry),
                    ..found(InspectionKind::Valid)
                });
            }
            Ok(ReadRegularResult::Ok(bytes)) => bytes,
            // What is no regular file, or too large, is as unreadable as an empty file.
            Ok(ReadRegularResult::Invalid | ReadRegularResult::Oversized) => Vec::new(),
            Err(err) if err.kind() == ErrorKind::NotFound || is_estale_error(&err) => {
                if attempt < INSPECT_TRANSITION_RETRIES {
                    continue; // The listing is out of date.
                }
                if try_rmdir_empty_lock(&held, None, fs, clock) {
                    return Ok(LockInspection::absent());
                }
                return failed(err);
            }
            Err(err) if is_nofollow_or_nonreg_errno(&err) => {
                return bad(format!("unreadable {entry}"));
            }
            Err(err) => return failed(err),
        };
        return match protocol::parse_owner_record_with_detail(&raw, &entry, Some(filename_token)) {
            Ok(record) => Ok(LockInspection {
                kind: InspectionKind::Valid,
                mtime,
                record: Some(record),
                owner_file: Some(entry),
                detail: String::new(),
            }),
            Err(detail) => bad(detail),
        };
    }
}

/// [`inspect_lock_path`] for a waiter: every error is an inspection.
fn look(state: &AcquireState, fs: &dyn FsOps, clock: &dyn ClockOps) -> LockInspection {
    let tokens = &state.unsettled_tokens;
    inspect_lock_path(&state.path, false, tokens, state.deadline, fs, clock)
        .unwrap_or_else(|err| LockInspection::io_error(0.0, err.to_string()))
}

// ---- Cross-User Helpers & Timeout Diagnostics ----

fn with_cross_user_hint(err: io::Error, action: &str) -> LockError {
    let msg = format!("{err} ({action}; {CROSS_USER_HINT})");
    LockError::io_with_message(err, msg)
}

fn is_transient_denial(err: &io::Error) -> bool {
    is_permission_error(err) || is_ebusy_error(err)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TimeoutVerdict {
    SelfHeld,
    Running,
    Unverified,
    Unknown,
    Dead,
    Contended,
    Invalid,
    IoError,
}

impl TimeoutVerdict {
    fn holder_state(self) -> LockHolderState {
        match self {
            Self::SelfHeld | Self::Running => LockHolderState::Running,
            Self::Unverified | Self::Unknown | Self::IoError => LockHolderState::Unknown,
            Self::Dead => LockHolderState::Dead,
            Self::Contended => LockHolderState::Contended,
            Self::Invalid => LockHolderState::Invalid,
        }
    }
}

fn judge_holder_at_timeout(
    insp: &LockInspection,
    lock_path: &Path,
    liveness: &dyn LivenessOps,
) -> TimeoutVerdict {
    match insp.kind {
        InspectionKind::IoError => TimeoutVerdict::IoError,
        InspectionKind::Unexpected | InspectionKind::NotADir => TimeoutVerdict::Invalid,
        InspectionKind::Absent | InspectionKind::Empty | InspectionKind::Unlisted => {
            TimeoutVerdict::Contended
        }
        InspectionKind::Valid => {
            let (Some(token), Some(owner)) = (insp.token(), insp.owner()) else {
                return TimeoutVerdict::Unknown;
            };
            match liveness.probe_owner_liveness_verdict(owner, Some(lock_path), Some(token)) {
                PidIdentityVerdict::Verified => {
                    if owner.pid == liveness.current_pid() {
                        TimeoutVerdict::SelfHeld
                    } else {
                        TimeoutVerdict::Running
                    }
                }
                PidIdentityVerdict::Dead => TimeoutVerdict::Dead,
                PidIdentityVerdict::Unverified => TimeoutVerdict::Unverified,
                PidIdentityVerdict::Unknown => TimeoutVerdict::Unknown,
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Direct port of Python _format_timeout_message diagnostic fields"
)]
fn format_timeout_message(
    lock_path: &Path,
    timeout: Option<f64>,
    insp: &LockInspection,
    now_s: f64,
    verdict: TimeoutVerdict,
    reclaim_dead: bool,
    last_denied: Option<&LockError>,
    stage_error: Option<&io::Error>,
    liveness: &dyn LivenessOps,
) -> String {
    let (detail, action): (String, String) = match verdict {
        TimeoutVerdict::IoError => {
            let d = if insp.detail.is_empty() {
                String::from("could not inspect lock path: I/O error")
            } else {
                format!("could not inspect lock path: {}", insp.detail)
            };
            let a = String::from(
                "the holder state is unknown because reading the lock path failed (do not delete \
                 the lock without verifying no process holds it): check filesystem health, \
                 permissions, or open-file limits, then retry",
            );
            (d, a)
        }
        TimeoutVerdict::Invalid => {
            let d = if insp.detail.is_empty() {
                String::from("unexpected lock path state")
            } else {
                insp.detail.clone()
            };
            let a = if d.starts_with(UNSUPPORTED_FORMAT_DETAIL) {
                if d.starts_with(&format!("{UNSUPPORTED_FORMAT_DETAIL}: f01")) {
                    String::from(
                        "a legacy xflock f01 record holds this lock: stop legacy f01 callers, \
                         release or clear the lock, and upgrade to xflock f02",
                    )
                } else {
                    String::from(
                        "a newer version of xflock holds this lock: do not remove it; upgrade \
                         xflock in this program",
                    )
                }
            } else {
                format!(
                    "this is not a valid xflock lock: check that this is the path \
                     you meant to lock, and look at what it contains before you change anything, \
                     because it may be other data or a lock in use \
                     (see Operator Recovery in {REFERENCE_URL})"
                )
            };
            (d, a)
        }
        v if v != TimeoutVerdict::Contended && insp.token().is_some() => {
            let token = insp.token().expect("checked is_some above");
            let (pid_str, host_str, is_self_pid) = match insp.owner() {
                Some(o) => (
                    o.pid.to_string(),
                    protocol::escape_diagnostic_str(o.host.as_deref().unwrap_or("?"), 255),
                    o.pid == liveness.current_pid(),
                ),
                None => (String::from("?"), String::from("'?'"), false),
            };
            let age = (now_s - insp.mtime).max(0.0);
            let d = format!("held by pid={pid_str} host={host_str} token={token} age={age:.1}s");
            let release = format!(
                "release_xflock({:?}, token={token:?})",
                lock_path.display().to_string()
            );
            let a = match v {
                TimeoutVerdict::SelfHeld => String::from(
                    "this process holds the lock, and the lock is not reentrant: acquiring it \
                     again cannot succeed until this process releases it",
                ),
                TimeoutVerdict::Running => String::from(
                    "the holder is running on this machine (a live process has its PID and start \
                     time), so the lock is in use: wait for it, or pass a longer timeout",
                ),
                TimeoutVerdict::Dead if !reclaim_dead => format!(
                    "the holder is not running, but its lock was not reclaimed (reclaim_dead=False): \
                     once you have confirmed that, release the lock with {release}"
                ),
                TimeoutVerdict::Dead => format!(
                    "the holder is not running, but its lock was not reclaimed before the timeout \
                     ({CROSS_USER_HINT}): \
                     retry, or once you have confirmed that, release the lock with {release}"
                ),
                TimeoutVerdict::Unverified => {
                    let whose = if is_self_pid { " (this process)" } else { "" };
                    format!(
                        "a process with the holder's PID{whose} exists on this machine, but its \
                         start time could not be checked against the record, so this process \
                         cannot prove that the holder has exited: if the holder is no longer \
                         running, release the lock with {release}"
                    )
                }
                _ => format!(
                    "this process cannot prove that the holder has exited (it may run on another \
                     host, in another container or PID namespace, or in an earlier boot): if that \
                     process is no longer running, release the lock with {release}"
                ),
            };
            (d, a)
        }
        _ if stage_error.is_some() => {
            let err = stage_error.expect("checked is_some");
            let d = format!(
                "could not prepare the lock in {}: {err}",
                lock_path.display()
            );
            let a = String::from(
                "something may have removed that directory, or this machine \
                 may see an outdated copy of it on a network drive: retry, or pass a longer timeout",
            );
            (d, a)
        }
        _ => {
            let mut a = String::from("retry, or pass a longer timeout");
            if insp.kind == InspectionKind::Unlisted {
                let _ = write!(
                    a,
                    "; xflock does not look for the holder on a Linux SMB mount, but the lock \
                     directory shows it (see Operator Recovery in {REFERENCE_URL})"
                );
            }
            (String::from("contended by another process"), a)
        }
    };

    let timeout_text = match timeout {
        Some(t) => format!("{t}s"),
        None => String::from("no timeout"),
    };
    let mut message = format!(
        "could not acquire lock {} within {timeout_text} ({detail}); {action}",
        lock_path.display()
    );
    if let Some(denied) = last_denied {
        let _ = write!(
            message,
            "; the last attempt to publish the lock was refused with {denied}"
        );
    }
    message
}

// ---- Unified Retirement Protocol (Rule 4) ----

fn check_release_inspection(
    path: &Path,
    insp: &LockInspection,
    token: &str,
) -> Result<bool, LockError> {
    match insp.kind {
        InspectionKind::Absent | InspectionKind::Empty | InspectionKind::Unlisted => Ok(false),
        InspectionKind::NotADir => Err(LockError::not_a_directory(
            path.to_path_buf(),
            format!(
                "refusing to release lock path {}: {}",
                path.display(),
                insp.detail
            ),
        )),
        InspectionKind::Unexpected | InspectionKind::IoError => {
            Err(LockError::io(io::Error::other(format!(
                "refusing to release lock path {}: {}",
                path.display(),
                insp.detail
            ))))
        }
        InspectionKind::Valid => Ok(insp.token() == Some(token)),
    }
}

fn verify_retire_receipt(
    locktmp: &Path,
    retire_name: &str,
    token: &str,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let parent = locktmp.parent().unwrap_or_else(|| Path::new(""));
    for attempt in 0..3 {
        let st_lt = match lstat_dir_or_recheck_smb(fs, clock, locktmp, f64::INFINITY) {
            Ok(s) => s,
            Err(err) => {
                if is_linux_smb_transient_error(fs, &err, locktmp) && attempt < 2 {
                    revalidate_parent_dir(fs, parent);
                    clock.sleep(Duration::from_secs_f64(fs::WIN_RETRY_POLL_S));
                    continue;
                }
                return false;
            }
        };
        if st_lt.is_symlink_or_reparse {
            return false;
        }
        let raw = match fs.read_regular_file(&locktmp.join(retire_name), MAX_OWNER_BYTES) {
            Ok(ReadRegularResult::Ok(b)) => b,
            Ok(ReadRegularResult::Invalid | ReadRegularResult::Oversized) => return false,
            Err(err) => {
                if is_linux_smb_transient_error(fs, &err, locktmp) && attempt < 2 {
                    revalidate_parent_dir(fs, locktmp);
                    clock.sleep(Duration::from_secs_f64(fs::WIN_RETRY_POLL_S));
                    continue;
                }
                return false;
            }
        };
        return protocol::parse_owner_record(&raw, None).is_some_and(|rec| rec.token == token);
    }
    false
}

fn unlink_retire_receipt(locktmp: &Path, retire_name: &str, fs: &dyn FsOps, clock: &dyn ClockOps) {
    let _ = retry_win_permission(fs, clock, None, || fs.unlink(&locktmp.join(retire_name)));
}

/// Removes `<lock>/held` after its record was retired, and reports foreign entries that prevent it.
///
/// A release that finds `<lock>/held` not empty lists it only where `FsOps::may_look_into` allows
/// it (XF-INS-05). On Linux SMB, it is usually the lock of a successor by then, but foreign
/// entries are not reported there.
fn finalize_lock_dir_after_retire(
    path: &Path,
    token: &str,
    effective_deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<(), LockError> {
    let held = protocol::held_dir(path);
    let rmdir_res = if fs.platform_os() == PlatformOs::Win32 {
        let dl = effective_deadline.min(clock.monotonic_s() + 0.1);
        retry_win_permission(fs, clock, Some(dl), || fs.rmdir(&held))
    } else {
        fs.rmdir(&held)
    };
    let err = match rmdir_res {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => e,
    };
    if !is_not_empty_error(&err) || !fs.may_look_into(path) {
        return Ok(());
    }
    let Ok(entries) = fs.listdir(&held) else {
        return Ok(());
    };
    if entries.is_empty() {
        let _ = fs.rmdir(&held);
        return Ok(());
    }
    if entries
        .iter()
        .any(|name| protocol::match_owner_file(name).is_some())
    {
        // A successor legitimately acquired `<lock>/held` right after our retirement.
        return Ok(());
    }
    let mut shown = entries;
    shown.sort();
    let mut listed = shown
        .iter()
        .take(10)
        .map(|n| format!("{n:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    if shown.len() > 10 {
        let _ = write!(listed, " (+{} more)", shown.len() - 10);
    }
    let message = format!(
        "released lock {} (retired {}), but could not remove {} \
         because unexpected foreign entries remain: {listed}",
        path.display(),
        protocol::owner_filename(token),
        held.display()
    );
    Err(LockError::ForeignEntriesLeftover {
        lock_path: path.to_path_buf(),
        token: token.to_owned(),
        entries: shown,
        source: err,
        message,
    })
}

pub(crate) fn retire_lock(
    path: &Path,
    token: &str,
    retry_deadline: Option<f64>,
    attempt_id: Option<&str>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    with_serialized_in_process_release(fs, path, || {
        let now_mono = clock.monotonic_s();
        let cap = now_mono + fs::WIN_RETRY_S;
        let mut effective_deadline = retry_deadline.map_or(cap, |dl| cap.min(dl));
        let owner_name = protocol::owner_filename(token);
        let persisted_attempt_id = attempt_id.is_some();
        let resolved_attempt_id = match attempt_id {
            Some(id) => id.to_owned(),
            None => new_lock_token(fs, clock).map_err(LockError::io)?,
        };
        let retire_name = format!("retire-{resolved_attempt_id}.json");
        let container = path;
        let held = protocol::held_dir(path);
        let platform = fs.platform_os();

        let mut missing_retries = 0usize;
        let mut eremoteio_retries = 0usize;
        let mut smb_rename_eio_retries = 0usize;
        // It may have run on the server even if it reported an error.
        let mut rename_tried = false;
        let mut in_place = false;
        let mut touched = false;
        let mut loss_rechecks = 0usize;
        // Whether to inspect `<lock>/held` although `lstat` shows the record in place.
        let mut look_first = false;

        let confirm_loss = |rechecks: &mut usize, absent: bool| -> bool {
            if *rechecks >= LOSS_RECHECKS {
                return true;
            }
            *rechecks += 1;
            if absent {
                if let Some(parent) = path.parent() {
                    revalidate_parent_dir(fs, parent);
                }
            }
            drop_stale_dir_cache(fs, container, &[&held]);
            false
        };

        // Whether a retire rename of this release (or an earlier retry) ran on the server.
        let has_receipt = |tried: bool| -> bool {
            if !(tried || persisted_attempt_id) {
                return false;
            }
            revalidate_parent_dir(fs, container);
            verify_retire_receipt(container, &retire_name, token, fs, clock)
        };

        loop {
            if look_first || !is_record_in_place(path, &owner_name, fs) {
                look_first = false;
                let insp = match retry_win_permission(fs, clock, Some(effective_deadline), || {
                    inspect_lock_path(path, true, &[token.to_owned()], f64::INFINITY, fs, clock)
                }) {
                    Ok(i) => i,
                    Err(err) => {
                        if is_linux_smb_transient_error(fs, &err, path) {
                            let remaining = effective_deadline - clock.monotonic_s();
                            if remaining > 0.0 {
                                revalidate_parent_dir(fs, container);
                                fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
                                continue;
                            }
                        }
                        return Err(LockError::io(err));
                    }
                };

                if persisted_attempt_id
                    && insp.kind == InspectionKind::Unexpected
                    && has_receipt(rename_tried)
                {
                    break;
                }
                if !check_release_inspection(path, &insp, token)? {
                    if has_receipt(rename_tried) {
                        break;
                    }
                    if !confirm_loss(&mut loss_rechecks, insp.kind == InspectionKind::Absent) {
                        continue;
                    }
                    return Ok(false);
                }
            }

            if !touched {
                touch_owner_file_best_effort(fs, &held, &owner_name);
                touched = true;
            }

            let owner_path = held.join(&owner_name);
            let retired = if in_place {
                retry_win_permission(fs, clock, Some(effective_deadline), || {
                    fs.unlink(&owner_path)
                })
            } else {
                rename_tried = true;
                fs.rename_file_for_retire(&owner_path, &container.join(&retire_name))
            };
            match retired {
                Ok(()) => break,
                Err(err) => {
                    // No errno proves that the rename did not run, but this attempt's receipt
                    // proves that it did, so look for that before anything else. A failed rename
                    // also makes an NFS client cache our owner file as missing, so refresh
                    // `<lock>/held` as well as `<lock>` before looking.
                    drop_stale_dir_cache(fs, container, &[&held]);
                    if is_missing_error(&err) {
                        if let Some(parent) = path.parent() {
                            revalidate_parent_dir(fs, parent);
                        }
                    }
                    if rename_tried
                        && verify_retire_receipt(container, &retire_name, token, fs, clock)
                    {
                        break;
                    }
                    if is_space_exhausted_errno(&err) && !in_place {
                        in_place = true;
                        continue;
                    }
                    if platform == PlatformOs::Linux
                        && is_eremoteio_error(&err)
                        && eremoteio_retries < MAX_EREMOTEIO_RETRIES
                    {
                        // Linux NFSv4 can return EREMOTEIO after a slow RPC when another killed
                        // process mismatched an XDR reply (xf-t0vl). Retry up to a small bounded
                        // count even if the slow RPC already outlasted the 1 s local retry cap,
                        // honoring an explicit caller retry_deadline when provided.
                        if retry_deadline.is_some_and(|dl| clock.monotonic_s() >= dl) {
                            return Err(LockError::io(err));
                        }
                        eremoteio_retries += 1;
                        #[expect(
                            clippy::cast_precision_loss,
                            reason = "bounded small retry count <= 3"
                        )]
                        let mut pause = fs::WIN_RETRY_POLL_S * (eremoteio_retries as f64);
                        if let Some(dl) = retry_deadline {
                            pause = pause.min((dl - clock.monotonic_s()).max(0.0));
                        }
                        fs::sleep_positive_secs(clock, pause);
                        continue;
                    }
                    let is_smb_eio = is_linux_smb_transient_error(fs, &err, path);
                    let is_smb_enotdir = is_enotdir_error(&err) && fs.is_linux_smb_filesystem(path);
                    if is_transient_denial(&err) || is_smb_eio || is_smb_enotdir {
                        if is_smb_eio || is_smb_enotdir {
                            revalidate_parent_dir(fs, container);
                            if verify_retire_receipt(container, &retire_name, token, fs, clock) {
                                break;
                            }
                        }
                        if is_smb_eio {
                            // Do not unlink the record in place here. If a handle to it leaked, the
                            // delete stays pending inside `<lock>/held` and nobody can remove that
                            // directory. The rename works once the server gives up on the handle,
                            // so keep trying.
                            if smb_rename_eio_retries == 0 {
                                let smb_cap = now_mono + SMB_LEAKED_HANDLE_WAIT_S;
                                effective_deadline =
                                    retry_deadline.map_or(smb_cap, |dl| smb_cap.min(dl));
                            }
                            smb_rename_eio_retries += 1;
                            revalidate_parent_dir(fs, container);
                        } else if is_smb_enotdir {
                            revalidate_parent_dir(fs, container);
                        }
                        let remaining = effective_deadline - clock.monotonic_s();
                        if remaining <= 0.0 {
                            return Err(LockError::io(err));
                        }
                        #[expect(clippy::cast_precision_loss, reason = "bounded multiplier <= 25")]
                        let mult = (smb_rename_eio_retries.clamp(1, 25)) as f64;
                        let pause = fs::WIN_RETRY_POLL_S * mult;
                        fs::sleep_positive_secs(clock, pause.min(remaining));
                        continue;
                    }

                    // macOS answers EINVAL when two processes rename the same record at once.
                    if is_missing_error(&err)
                        || err.kind() == ErrorKind::InvalidInput
                        || (platform == PlatformOs::Win32 && err.kind() == ErrorKind::AlreadyExists)
                    {
                        // The record is gone, or the view of this client is old. `lstat` can
                        // answer from that view, so inspect `<lock>/held` before the next attempt.
                        missing_retries += 1;
                        if missing_retries > LOSS_RECHECKS
                            && clock.monotonic_s() >= effective_deadline
                        {
                            return Err(LockError::io(err));
                        }
                        look_first = true;
                        clock.sleep(Duration::from_secs_f64(fs::WIN_RETRY_POLL_S));
                        continue;
                    }

                    return Err(LockError::io(err));
                }
            }
        }

        let leftover_err =
            match finalize_lock_dir_after_retire(path, token, effective_deadline, fs, clock) {
                Ok(()) => None,
                Err(err @ LockError::ForeignEntriesLeftover { .. }) => Some(err),
                Err(err) => return Err(err),
            };
        unlink_retire_receipt(container, &retire_name, fs, clock);
        if let Some(err) = leftover_err {
            return Err(err);
        }
        Ok(true)
    })
}

pub(crate) fn release_checked_with_ops(
    path: &Path,
    token: &str,
    retry_deadline: Option<f64>,
    attempt_id: Option<&str>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    let fs: &dyn FsOps = &EintrRetry(fs);
    match retire_lock(path, token, retry_deadline, attempt_id, fs, clock) {
        Ok(v) => Ok(v),
        Err(LockError::Io { source, .. })
            if is_permission_error(&source) && fs.platform_os() != PlatformOs::Win32 =>
        {
            Err(with_cross_user_hint(
                source,
                &format!("cannot release lock {}", path.display()),
            ))
        }
        Err(err) => Err(err),
    }
}

/// Retires the record of a verified dead holder. Returns whether that record is gone, no matter which
/// waiter retired it.
fn reclaim_dead_lock(
    lock_path: &Path,
    inspection: &LockInspection,
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    inspection
        .token()
        .is_some_and(|token| retire_lock(lock_path, token, Some(deadline), None, fs, clock).is_ok())
}

// ---- Acquisition Helpers & Core State Machine ----

#[expect(
    clippy::struct_excessive_bools,
    reason = "Direct 1-to-1 port of Python _AcquireState protocol flags"
)]
struct AcquireState {
    path: PathBuf,
    timeout: Option<f64>,
    poll_interval: f64,
    reclaim_dead: bool,
    make_parents: bool,
    fsync: bool,
    private: bool,
    deadline: f64,
    container_verified: bool,
    token: String,
    stage_dir: Option<PathBuf>,
    stage_consumed: bool,
    /// False means that a failed acquire asks its stage directory whether the rename ran.
    rename_attempted: bool,
    unsettled_tokens: Vec<String>,
    post_deadline_reclaim_retries: usize,
    post_deadline_empty_retries: usize,
    last_refresh_mono: f64,
    last_denied: Option<LockError>,
    stage_error: Option<io::Error>,
    retried_after_absent: bool,
    retried_after_empty: bool,
    restage_retries: usize,
}

impl AcquireState {
    fn new(path: PathBuf, options: &LockOptions, clock: &dyn ClockOps) -> Self {
        let timeout = options.timeout.map(|d| d.as_secs_f64());
        let now = clock.monotonic_s();
        let deadline = timeout.map_or(f64::INFINITY, |t| now + t);
        Self {
            path,
            timeout,
            poll_interval: options.poll_interval.as_secs_f64(),
            reclaim_dead: options.reclaim_dead,
            make_parents: options.make_parents,
            fsync: options.fsync,
            private: options.private,
            deadline,
            container_verified: false,
            token: String::new(),
            stage_dir: None,
            stage_consumed: false,
            rename_attempted: false,
            unsettled_tokens: Vec::new(),
            post_deadline_reclaim_retries: 0,
            post_deadline_empty_retries: 0,
            last_refresh_mono: now,
            last_denied: None,
            stage_error: None,
            retried_after_absent: false,
            retried_after_empty: false,
            restage_retries: 0,
        }
    }
}

fn stage_for_acquire(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<Option<(String, PathBuf)>, LockError> {
    let stage_token = new_lock_token(fs, clock).map_err(LockError::io)?;
    let verified = state.container_verified;
    state.container_verified = false;
    match prepare_stage_dir(
        &state.path,
        &stage_token,
        state.fsync,
        state.make_parents,
        state.private,
        state.deadline,
        verified,
        fs,
        liveness,
        clock,
    ) {
        Ok(StageOutcome::Ready(dir)) => {
            state.stage_error = None;
            Ok(Some((stage_token, dir)))
        }
        Ok(StageOutcome::Vanished(err)) => {
            if !parent_is_dir(fs, &state.path)? {
                return Err(LockError::io(err));
            }
            state.stage_error = Some(err);
            Ok(None)
        }
        Err(LockError::Io { source, .. })
            if !is_sticky_ownership_error(&source)
                && is_permission_error(&source)
                && fs.platform_os() != PlatformOs::Win32 =>
        {
            Err(with_cross_user_hint(
                source,
                &format!("cannot stage lock {}", state.path.display()),
            ))
        }
        Err(err) => Err(err),
    }
}

fn abandon_vanished_stage(state: &mut AcquireState) {
    if !state.token.is_empty() {
        state.unsettled_tokens.push(state.token.clone());
    }
    state.rename_attempted = false;
    state.stage_dir = None;
}

fn ensure_fresh_stage(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    if state.stage_dir.is_none() {
        let Some((tok, dir)) = stage_for_acquire(state, fs, liveness, clock)? else {
            return Ok(false);
        };
        state.token = tok;
        state.stage_dir = Some(dir);
        state.last_refresh_mono = clock.monotonic_s();
        return Ok(true);
    }
    let now = clock.monotonic_s();
    if (now - state.last_refresh_mono) >= SIDECAR_INTERVAL_S {
        let sd = state.stage_dir.as_ref().expect("checked is_some above");
        if !touch_dir_nofollow(fs, sd) {
            abandon_vanished_stage(state);
            return Ok(false);
        }
        state.last_refresh_mono = now;
    }
    Ok(true)
}

fn build_timeout_error(
    state: &AcquireState,
    insp: &LockInspection,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> LockError {
    let verdict = judge_holder_at_timeout(insp, &state.path, liveness);
    let message = format_timeout_message(
        &state.path,
        state.timeout,
        insp,
        clock.wall_time_s(),
        verdict,
        state.reclaim_dead,
        state.last_denied.as_ref(),
        state.stage_error.as_ref(),
        liveness,
    );
    LockError::Timeout {
        lock_path: state.path.clone(),
        holder_token: (insp.kind == InspectionKind::Valid)
            .then(|| insp.token().map(str::to_owned))
            .flatten(),
        holder_state: verdict.holder_state(),
        holder_owner: (insp.kind == InspectionKind::Valid)
            .then(|| {
                insp.record
                    .as_ref()
                    .map(|rec| Box::new(OwnerRecord::to_public(rec)))
            })
            .flatten(),
        message,
    }
}

fn finish_acquisition(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> XfLock {
    state.stage_consumed = true;
    let _ = touch_dir_nofollow(fs, &protocol::held_dir(&state.path));
    let _ = maybe_prune_expired_sidecars(state, fs, clock);
    // Construct XfLock only after post-commit housekeeping completes; if housekeeping
    // unwinds, AcquireGuard rolls back the committed lock via the injected FsOps/ClockOps.
    XfLock::new(state.path.clone(), state.token.clone(), liveness)
}

fn find_unsettled_token(
    state: &AcquireState,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Option<String> {
    if state.unsettled_tokens.is_empty() {
        return None;
    }
    let held = protocol::held_dir(&state.path);
    let mut ambiguous = false;
    for attempt in 0..=LOSS_RECHECKS {
        if attempt > 0 {
            drop_stale_dir_cache(fs, &state.path, &[&held]);
        }
        ambiguous = false;
        let dir_st = match fs.lstat(&state.path) {
            Ok(st) => st,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) if is_enotdir_error(&err) => {
                if fs.is_linux_smb_filesystem(&state.path) {
                    ambiguous = true;
                }
                continue;
            }
            Err(_) => {
                ambiguous = true;
                continue;
            }
        };
        if dir_st.is_symlink_or_reparse {
            continue;
        }
        if !dir_st.is_dir {
            if fs.is_linux_smb_filesystem(&state.path) {
                ambiguous = true;
            }
            continue;
        }
        let held_st = match fs.lstat(&held) {
            Ok(st) => st,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) if is_enotdir_error(&err) => {
                if fs.is_linux_smb_filesystem(&state.path) {
                    ambiguous = true;
                }
                continue;
            }
            Err(_) => {
                ambiguous = true;
                continue;
            }
        };
        if held_st.is_symlink_or_reparse {
            continue;
        }
        if !held_st.is_dir {
            if fs.is_linux_smb_filesystem(&state.path) {
                ambiguous = true;
            }
            continue;
        }
        for tok in state.unsettled_tokens.iter().rev() {
            match fs.lstat(&held.join(protocol::owner_filename(tok))) {
                Ok(rec_st) if rec_st.is_file && !rec_st.is_symlink_or_reparse => {
                    return Some(tok.clone());
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(_) => {
                    ambiguous = true;
                }
            }
        }
    }
    if !ambiguous {
        return None;
    }
    let insp = inspect_lock_path(
        &state.path,
        false,
        &state.unsettled_tokens,
        f64::INFINITY,
        fs,
        clock,
    )
    .unwrap_or_else(|err| LockInspection::io_error(0.0, err.to_string()));
    if let Some(token) = insp.token() {
        if state.unsettled_tokens.iter().any(|t| t == token) {
            return Some(token.to_owned());
        }
    }
    match insp.kind {
        InspectionKind::Unexpected | InspectionKind::IoError => {
            state.unsettled_tokens.last().cloned()
        }
        _ => None,
    }
}

/// Releases `token` if `<lock>` holds it, and returns whether it did, with a note for the caller's
/// error: that `<lock>` may still hold the token, or which foreign entries keep it.
fn rollback_token(
    path: &Path,
    token: &str,
    give_up_at: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> (bool, Option<String>) {
    let mut last_err: Option<LockError> = None;
    for attempt in 0..ROLLBACK_ATTEMPTS {
        match release_checked_with_ops(path, token, Some(give_up_at), None, fs, clock) {
            Ok(released) => return (released, None),
            Err(LockError::ForeignEntriesLeftover { message, .. }) => return (true, Some(message)),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < ROLLBACK_ATTEMPTS {
                    clock.sleep(Duration::from_secs_f64(ROLLBACK_POLL_S));
                }
            }
        }
    }
    let cause = last_err.map_or_else(String::new, |e| format!(" ({e})"));
    let note = format!(
        "lock {} may still hold this process's record (token={token}): other processes wait until \
         this process exits, or until release_xflock({:?}, token={token:?}) releases it{cause}",
        path.display(),
        path.display().to_string()
    );
    (false, Some(note))
}

fn append_note_to_error(err: &mut LockError, note: &str) {
    let target = match err {
        LockError::Timeout { message, .. }
        | LockError::Lost { message, .. }
        | LockError::InvalidInput { message }
        | LockError::ParentNotFound { message, .. }
        | LockError::NotADirectory { message, .. }
        | LockError::WrongProcess { message, .. }
        | LockError::ForeignEntriesLeftover { message, .. }
        | LockError::InvalidContainer { message, .. }
        | LockError::Io { message, .. } => message,
    };
    target.push_str("; ");
    target.push_str(note);
}

/// Whether `stage-<token>` is still in `<lock>/`, which proves that no rename has published it.
///
/// Both calls set a timestamp, so that a network client asks the server instead of its cache: the
/// change to `<lock>/` makes an NFS client look the stage up again, and an SMB client sends the
/// change to the stage by path. If one of them fails, nothing is proven.
fn stage_is_still_staged(state: &AcquireState, fs: &dyn FsOps) -> bool {
    state.stage_dir.as_deref().is_some_and(|stage_dir| {
        touch_dir_nofollow(fs, &state.path) && touch_dir_nofollow(fs, stage_dir)
    })
}

fn rollback_failed_acquire(
    state: &AcquireState,
    mut err: Option<&mut LockError>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) {
    let give_up_at = clock.monotonic_s() + SMB_LEAKED_HANDLE_WAIT_S;
    // A publish rename can run and still report contention or a denial, and the inspection that
    // follows can fail. Only a stage that is still in place proves that it did not run.
    if !state.token.is_empty()
        && (state.rename_attempted
            || (state.stage_dir.is_some() && !stage_is_still_staged(state, fs)))
    {
        let (released, note) = rollback_token(&state.path, &state.token, give_up_at, fs, clock);
        if let (Some(n), Some(e)) = (note, err.as_deref_mut()) {
            append_note_to_error(e, &n);
        }
        if released {
            return;
        }
    }
    if let Some(tok) = find_unsettled_token(state, fs, clock) {
        let (_released, note) = rollback_token(&state.path, &tok, give_up_at, fs, clock);
        if let (Some(n), Some(e)) = (note, err) {
            append_note_to_error(e, &n);
        }
    }
}

fn is_own_committed_inspection(
    state: &mut AcquireState,
    insp: &LockInspection,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    if insp.kind != InspectionKind::Valid {
        return false;
    }
    let Some(tok) = insp.token() else {
        return false;
    };
    if tok == state.token {
        state.rename_attempted = true;
        return true;
    }
    let Some(pos) = state.unsettled_tokens.iter().position(|u| u == tok) else {
        return false;
    };
    if let Some(ref sd) = state.stage_dir {
        let own_file = protocol::owner_filename(&state.token);
        let _ = remove_flat_dir(sd, Some(&own_file), fs, clock);
    }
    state.unsettled_tokens.remove(pos);
    tok.clone_into(&mut state.token);
    state.rename_attempted = true;
    true
}

enum CommitOutcome {
    Committed,
    Contended,
    Restage,
}

/// Runs one atomic same-directory `rename(stage_dir, <lock>/held)` and classifies its outcome.
///
/// Whatever error it reports, this call does not hold the lock while its stage is in place, and it
/// waits until the deadline of the caller. (If the rename ran after all, the next attempt finds the
/// stage gone.) Fails at once if waiting cannot help: `<lock>` is missing, this user may not write
/// `<lock>`, or the disk is full.
fn try_commit_stage(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<CommitOutcome, LockError> {
    let stage_dir = state
        .stage_dir
        .clone()
        .expect("stage_dir present before commit");
    let held = protocol::held_dir(&state.path);
    let owner_name = protocol::owner_filename(&state.token);

    state.rename_attempted = true;
    if let Err(err) = fs.rename(&stage_dir, &held) {
        if err.kind() != ErrorKind::NotFound || stage_is_still_staged(state, fs) {
            state.rename_attempted = false;
            if is_space_exhausted_errno(&err) {
                return Err(LockError::io(err));
            }
            state.last_denied = if is_not_empty_error(&err) {
                None // The usual answer while somebody holds the lock.
            } else if is_permission_error(&err) && fs.platform_os() != PlatformOs::Win32 {
                let action = format!("cannot publish lock {}", state.path.display());
                let denied = with_cross_user_hint(err, &action);
                if !fs.may_write_dir(&state.path) {
                    return Err(denied);
                }
                Some(denied)
            } else {
                Some(LockError::io(err))
            };
            return Ok(CommitOutcome::Contended);
        }
        // The stage is gone. A pruner took it, or the rename ran and its reply was lost.
        drop_stale_dir_cache(fs, &state.path, &[&held]);
        if !path_is_dir(fs, &state.path)? {
            return Err(LockError::io(err)); // The rename may have run, so the cleanup checks.
        }
        if !is_record_in_place(&state.path, &owner_name, fs) {
            abandon_vanished_stage(state);
            return Ok(CommitOutcome::Restage);
        }
    }
    // A server can hold this rename back while a holder prunes the stage and releases. Samba then
    // moves the emptied directory to `<lock>/held` and reports success. Setting the timestamp of the
    // record asks the server instead of a cache.
    if !touch_owner_file_best_effort(fs, &held, &owner_name) {
        try_rmdir_empty_lock(&held, None, fs, clock);
        abandon_vanished_stage(state);
        return Ok(CommitOutcome::Restage);
    }
    Ok(CommitOutcome::Committed)
}

enum ContentionAction {
    Committed,
    RetryNow,
    Sleep(Box<LockInspection>),
}

fn handle_contention(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<ContentionAction, LockError> {
    let held = protocol::held_dir(&state.path);
    state.restage_retries = 0;

    let insp = look(state, fs, clock);

    if is_own_committed_inspection(state, &insp, fs, clock) {
        return Ok(ContentionAction::Committed);
    }

    if insp.kind == InspectionKind::NotADir {
        return Err(LockError::not_a_directory(
            state.path.clone(),
            format!("{}: {}", insp.detail, state.path.display()),
        ));
    }

    if insp.kind == InspectionKind::Absent {
        state.retried_after_empty = false;
        if clock.monotonic_s() >= state.deadline {
            return Err(build_timeout_error(state, &insp, liveness, clock));
        }
        if !state.retried_after_absent {
            state.retried_after_absent = true;
            return Ok(ContentionAction::RetryNow);
        }
        if let Some(parent) = state.path.parent() {
            revalidate_parent_dir(fs, parent);
        }
        drop_stale_dir_cache(fs, &state.path, &[&held]);
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    state.retried_after_absent = false;

    if insp.kind == InspectionKind::Empty {
        let removed = try_rmdir_empty_lock(&held, None, fs, clock);
        if !removed {
            state.retried_after_empty = false;
            drop_stale_dir_cache(fs, &state.path, &[&held]);
            return Ok(ContentionAction::Sleep(Box::new(insp)));
        }
        if clock.monotonic_s() < state.deadline {
            if !state.retried_after_empty {
                state.retried_after_empty = true;
                return Ok(ContentionAction::RetryNow);
            }
            return Ok(ContentionAction::Sleep(Box::new(insp)));
        }
        if state.post_deadline_empty_retries < 1 {
            state.post_deadline_empty_retries += 1;
            return Ok(ContentionAction::RetryNow);
        }
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    state.retried_after_empty = false;

    if insp.kind == InspectionKind::IoError {
        drop_stale_dir_cache(fs, &state.path, &[&held]);
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    if insp.kind == InspectionKind::Unexpected {
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    if state.reclaim_dead {
        if let Some(owner) = insp.owner() {
            if liveness.probe_owner_liveness(owner, Some(&state.path), insp.token()) == Some(false)
                && reclaim_dead_lock(&state.path, &insp, state.deadline, fs, clock)
            {
                if clock.monotonic_s() < state.deadline {
                    return Ok(ContentionAction::RetryNow);
                }
                if state.post_deadline_reclaim_retries < 1 {
                    state.post_deadline_reclaim_retries += 1;
                    return Ok(ContentionAction::RetryNow);
                }
            }
        }
    }

    Ok(ContentionAction::Sleep(Box::new(insp)))
}

struct AcquireGuard<'a> {
    state: AcquireState,
    fs: &'a dyn FsOps,
    clock: &'a dyn ClockOps,
    finished: bool,
}

impl Drop for AcquireGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            // Unwinding panic: roll back any committed/unsettled token without panicking.
            rollback_failed_acquire(&self.state, None, self.fs, self.clock);
        }
        if !self.state.stage_consumed {
            if let Some(ref sd) = self.state.stage_dir {
                let own_file = protocol::owner_filename(&self.state.token);
                let _ = remove_flat_dir(sd, Some(&own_file), self.fs, self.clock);
            }
        }
    }
}

pub(crate) fn acquire_xflock_with_ops(
    lock_path: &Path,
    options: &LockOptions,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<XfLock, LockError> {
    let fs: &dyn FsOps = &EintrRetry(fs);
    let path = protocol::validate_lock_path(lock_path)?;
    options.validate()?;

    let mut guard = AcquireGuard {
        state: AcquireState::new(path.clone(), options, clock),
        fs,
        clock,
        finished: false,
    };

    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    loop {
        match ensure_container_dir(
            &path,
            options.make_parents,
            options.private,
            guard.state.deadline,
            fs,
            clock,
        ) {
            Ok(EnsureOutcome::Ready) => {
                guard.state.container_verified = true;
                break;
            }
            Ok(EnsureOutcome::Vanished(err)) => {
                if !parent_is_dir(fs, &path).map_err(|e| e.with_lock_context(&path, None))? {
                    guard.finished = true;
                    return Err(LockError::io(err).with_lock_context(&path, None));
                }
                guard.state.stage_error = Some(err);
                break;
            }
            Err(LockError::Io { source, .. })
                if !is_sticky_ownership_error(&source)
                    && is_permission_error(&source)
                    && fs.platform_os() != PlatformOs::Win32 =>
            {
                guard.finished = true;
                return Err(with_cross_user_hint(
                    source,
                    &format!("cannot initialize lock {}", path.display()),
                )
                .with_lock_context(&path, None));
            }
            Err(LockError::Io { source, .. })
                if is_linux_smb_transient_error(fs, &source, &path) =>
            {
                let remaining = guard.state.deadline - clock.monotonic_s();
                if remaining <= 0.0 {
                    guard.finished = true;
                    let insp = LockInspection::io_error(0.0, source.to_string());
                    return Err(build_timeout_error(&guard.state, &insp, liveness, clock));
                }
                drop_stale_dir_cache(fs, parent, &[&path]);
                fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
            }
            Err(err) => {
                guard.finished = true;
                return Err(err.with_lock_context(&path, None));
            }
        }
    }

    let run = (|| -> Result<XfLock, LockError> {
        loop {
            let state = &mut guard.state;
            let outcome = if ensure_fresh_stage(state, fs, liveness, clock)? {
                try_commit_stage(state, fs, clock)?
            } else {
                CommitOutcome::Restage
            };
            let insp = match outcome {
                CommitOutcome::Committed => {
                    return Ok(finish_acquisition(state, fs, liveness, clock));
                }
                CommitOutcome::Restage => {
                    let remaining = state.deadline - clock.monotonic_s();
                    if remaining <= 0.0 {
                        let insp = look(state, fs, clock);
                        if is_own_committed_inspection(state, &insp, fs, clock) {
                            return Ok(finish_acquisition(state, fs, liveness, clock));
                        }
                        return Err(build_timeout_error(state, &insp, liveness, clock));
                    }
                    if state.restage_retries > 0 {
                        fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
                    }
                    state.restage_retries += 1;
                    continue;
                }
                CommitOutcome::Contended => match handle_contention(state, fs, liveness, clock)? {
                    ContentionAction::Committed => {
                        return Ok(finish_acquisition(state, fs, liveness, clock));
                    }
                    ContentionAction::RetryNow => continue,
                    ContentionAction::Sleep(insp) => insp,
                },
            };
            let remaining = state.deadline - clock.monotonic_s();
            if remaining <= 0.0 {
                return Err(build_timeout_error(state, &insp, liveness, clock));
            }
            let pause = state.poll_interval * poll_jitter(fs);
            fs::sleep_positive_secs(clock, pause.min(remaining));
        }
    })();

    match run {
        Ok(lease) => {
            guard.finished = true;
            Ok(lease)
        }
        Err(mut err) => {
            guard.finished = true;
            rollback_failed_acquire(&guard.state, Some(&mut err), fs, clock);
            Err(err.with_lock_context(&guard.state.path, None))
        }
    }
}

// ---- Public Entry Points ----

/// Acquire an exclusive directory lock at `lock_path` and return a bound [`XfLock`] handle.
///
/// Initializes or verifies the self-contained `f02` container `<lock>/` (with its immutable
/// 0-byte `<lock>/.xflock-f02` marker), stages `<lock>/stage-<token>/owner-<token>.json`,
/// flushes it by default (`options.fsync == true`), publishes it atomically to `<lock>/held/`
/// in one same-directory rename, refreshes `<lock>/held/`'s `mtime`, and periodically prunes
/// expired protocol entries (skipped when `timeout == 0` or on Linux SMB mounts). The `<lock>/`
/// container remains on disk after release; remove an unused container offline with
/// [`clean_xflock`].
pub fn acquire_xflock(
    lock_path: impl AsRef<Path>,
    options: &LockOptions,
) -> Result<XfLock, LockError> {
    let clock = RealClock::new();
    acquire_xflock_with_ops(lock_path.as_ref(), options, &RealFs, &RealLiveness, &clock)
}

fn inspect_unlocked_info(path: &Path, fs: &dyn FsOps) -> LockInfo {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let detail = match fs.lstat(parent) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            Some(String::from("parent directory does not exist"))
        }
        _ => None,
    };
    LockInfo {
        lock_path: path.to_path_buf(),
        status: LockStatus::Unlocked,
        holder_state: None,
        invalid_reason: None,
        owner: None,
        record_token: None,
        foreign_entries: Vec::new(),
        detail,
    }
}

fn inspect_after_churn(path: &Path, fs: &dyn FsOps) -> LockInfo {
    if matches!(fs.lstat(path), Err(ref err) if err.kind() == ErrorKind::NotFound) {
        return inspect_unlocked_info(path, fs);
    }
    if matches!(
        fs.lstat(&protocol::held_dir(path)),
        Err(ref err) if err.kind() == ErrorKind::NotFound
    ) {
        return LockInfo {
            lock_path: path.to_path_buf(),
            status: LockStatus::Unlocked,
            holder_state: None,
            invalid_reason: None,
            owner: None,
            record_token: None,
            foreign_entries: Vec::new(),
            detail: None,
        };
    }
    LockInfo {
        lock_path: path.to_path_buf(),
        status: LockStatus::Contended,
        holder_state: None,
        invalid_reason: None,
        owner: None,
        record_token: None,
        foreign_entries: Vec::new(),
        detail: Some(String::from("lock changed concurrently during inspection")),
    }
}

fn inspect_unmarked_container(
    path: &Path,
    entries: &[String],
    fs: &dyn FsOps,
) -> Result<Option<LockInfo>, LockError> {
    if entries.iter().any(|name| name == MARKER_FILE_NAME) {
        return Ok(None);
    }
    if entries.is_empty() {
        return Ok(Some(LockInfo {
            lock_path: path.to_path_buf(),
            status: LockStatus::Unlocked,
            holder_state: None,
            invalid_reason: None,
            owner: None,
            record_token: None,
            foreign_entries: Vec::new(),
            detail: None,
        }));
    }

    let mut owner_matches: Vec<(String, String)> = Vec::new();
    let mut raw_foreign: Vec<String> = Vec::new();
    for name in entries {
        if let Some(tok) = protocol::match_owner_file(name) {
            owner_matches.push((name.clone(), tok.to_owned()));
            continue;
        }
        if protocol::match_init_entry(name).is_none() {
            raw_foreign.push(name.clone());
            continue;
        }
        let ist = match fs.lstat(&path.join(name)) {
            Ok(st) => st,
            Err(err) if is_missing_error(&err) => return Ok(None),
            Err(err) => return Err(LockError::io(err).with_lock_context(path, None)),
        };
        if ist.is_symlink_or_reparse || !ist.is_file || ist.size != 0 {
            raw_foreign.push(name.clone());
        }
    }

    if !owner_matches.is_empty() {
        raw_foreign.sort();
        let capped: Vec<String> = raw_foreign
            .into_iter()
            .take(MAX_INSPECT_FOREIGN_ENTRIES)
            .collect();
        let rec_token = match verified_regular_owner_token(path, &owner_matches, true, fs)
            .map_err(|err| LockError::io(err).with_lock_context(path, None))?
        {
            VerifiedOwnerToken::Retry => return Ok(None),
            VerifiedOwnerToken::Token(tok) => Some(tok),
            VerifiedOwnerToken::None => None,
        };
        return Ok(Some(LockInfo {
            lock_path: path.to_path_buf(),
            status: LockStatus::Invalid,
            holder_state: None,
            invalid_reason: Some(LockInvalidReason::LegacyF01Lock),
            owner: None,
            record_token: rec_token,
            foreign_entries: capped,
            detail: Some(String::from(
                "lock directory uses legacy xflock f01 format (missing .xflock-f02 marker): \
                 stop legacy f01 callers, release or clear the lock, and upgrade to xflock f02",
            )),
        }));
    }

    if raw_foreign.is_empty() {
        return Ok(Some(LockInfo {
            lock_path: path.to_path_buf(),
            status: LockStatus::Unlocked,
            holder_state: None,
            invalid_reason: None,
            owner: None,
            record_token: None,
            foreign_entries: Vec::new(),
            detail: None,
        }));
    }

    raw_foreign.sort();
    let foreign_total = raw_foreign.len();
    let foreign_capped: Vec<String> = raw_foreign
        .into_iter()
        .take(MAX_INSPECT_FOREIGN_ENTRIES)
        .collect();
    let truncated_note = if foreign_total > foreign_capped.len() {
        format!(
            " (showing {} of {foreign_total} foreign entries)",
            foreign_capped.len()
        )
    } else {
        String::new()
    };
    let noun = if foreign_total == 1 {
        "entry"
    } else {
        "entries"
    };
    Ok(Some(LockInfo {
        lock_path: path.to_path_buf(),
        status: LockStatus::Invalid,
        holder_state: None,
        invalid_reason: Some(LockInvalidReason::NotALock),
        owner: None,
        record_token: None,
        foreign_entries: foreign_capped,
        detail: Some(format!(
            "directory has no {MARKER_FILE_NAME} marker and contains {foreign_total} unexpected \
             {noun}{truncated_note}"
        )),
    }))
}

struct ForeignSummary {
    capped: Vec<String>,
    total: usize,
    truncated_note: String,
}

fn inspect_single_owner_entry(
    path: &Path,
    entry: (&str, &str),
    foreign: ForeignSummary,
    attempt: usize,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<Option<LockInfo>, LockError> {
    let (entry_name, entry_token) = entry;
    let record_path = protocol::held_dir(path).join(entry_name);
    let read = retry_delete_pending(fs, clock, || {
        fs.read_regular_file(&record_path, MAX_OWNER_BYTES)
    });
    let (is_regular, raw) = match read {
        Ok(ReadRegularResult::Ok(bytes)) => (true, bytes),
        Ok(ReadRegularResult::Oversized) => (true, Vec::new()),
        Ok(ReadRegularResult::Invalid) => (false, Vec::new()),
        Err(err) if err.kind() == ErrorKind::NotFound || is_estale_error(&err) => {
            if attempt < INSPECT_TRANSITION_RETRIES {
                return Ok(None);
            }
            return Ok(Some(inspect_after_churn(path, fs)));
        }
        Err(err) if is_nofollow_or_nonreg_errno(&err) => (false, Vec::new()),
        Err(err) => return Err(LockError::io(err).with_lock_context(path, None)),
    };

    let record_token = is_regular.then(|| entry_token.to_owned());
    let aside = if foreign.total > 0 {
        " alongside foreign entries"
    } else {
        ""
    };

    let record = match protocol::parse_owner_record_with_detail(&raw, entry_name, Some(entry_token))
    {
        Ok(record) => record,
        Err(parse_detail) => {
            let reason = if parse_detail.starts_with(UNSUPPORTED_FORMAT_DETAIL) {
                LockInvalidReason::UnsupportedFormat
            } else {
                LockInvalidReason::UnreadableRecord
            };
            return Ok(Some(LockInfo {
                lock_path: path.to_path_buf(),
                status: LockStatus::Invalid,
                holder_state: None,
                invalid_reason: Some(reason),
                owner: None,
                record_token,
                foreign_entries: foreign.capped,
                detail: Some(format!("{parse_detail}{aside}{}", foreign.truncated_note)),
            }));
        }
    };

    let liveness_state =
        match liveness.probe_owner_liveness_verdict(&record.owner, Some(path), Some(entry_token)) {
            PidIdentityVerdict::Dead => {
                if !is_record_in_place(path, entry_name, fs) {
                    if attempt < INSPECT_TRANSITION_RETRIES {
                        return Ok(None);
                    }
                    return Ok(Some(inspect_after_churn(path, fs)));
                }
                LockOwnerLiveness::Dead
            }
            PidIdentityVerdict::Verified => LockOwnerLiveness::Running,
            PidIdentityVerdict::Unverified | PidIdentityVerdict::Unknown => {
                LockOwnerLiveness::Unknown
            }
        };

    let public_owner = record.to_public();
    if foreign.total > 0 {
        let noun = if foreign.total == 1 {
            "entry"
        } else {
            "entries"
        };
        return Ok(Some(LockInfo {
            lock_path: path.to_path_buf(),
            status: LockStatus::Invalid,
            holder_state: Some(liveness_state),
            invalid_reason: Some(LockInvalidReason::ForeignEntries),
            owner: Some(public_owner),
            record_token: Some(entry_token.to_owned()),
            foreign_entries: foreign.capped,
            detail: Some(format!(
                "lock directory contains {} foreign {noun} alongside owner record{}",
                foreign.total, foreign.truncated_note
            )),
        }));
    }

    Ok(Some(LockInfo {
        lock_path: path.to_path_buf(),
        status: LockStatus::Locked,
        holder_state: Some(liveness_state),
        invalid_reason: None,
        owner: Some(public_owner),
        record_token: Some(entry_token.to_owned()),
        foreign_entries: Vec::new(),
        detail: None,
    }))
}

/// Inspect `lock_path` strictly read-only without mutating the filesystem.
///
/// Never creates parent or container directories, never calls `rmdir`, `unlink`, `rename`, or
/// `utime` (including during Linux SMB parent rechecks), and never reclaims dead holders. Obeys
/// `XF-INS-05` unconditionally on Linux SMB mounts (returning [`LockStatus::Unlisted`]) and skips
/// the Linux FUSE acquire refusal (`XF-NAM-05`).
///
/// Note that on remote NFS mounts, a strictly read-only snapshot without timestamp refresh can
/// reflect a stale client cache view.
///
/// # Errors
///
/// Returns [`LockError::InvalidInput`] on invalid lock path syntax (`XF-NAM-02`, `XF-NAM-04`),
/// [`LockError::NotADirectory`] if `lock_path` is a symlink, reparse point, or non-directory
/// (`XF-INS-01`), or [`LockError::Io`] on operational filesystem errors (`XF-INS-04`).
pub fn inspect_xflock(lock_path: impl AsRef<Path>) -> Result<LockInfo, LockError> {
    let clock = RealClock::new();
    inspect_xflock_with_ops(lock_path.as_ref(), &RealFs, &RealLiveness, &clock)
}

pub(crate) fn inspect_xflock_with_ops(
    lock_path: &Path,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<LockInfo, LockError> {
    let fs: &dyn FsOps = &EintrRetry(fs);
    let path = protocol::validate_lock_path(lock_path)?;
    let held = protocol::held_dir(&path);

    for attempt in 1..=INSPECT_TRANSITION_RETRIES {
        let st = match retry_delete_pending(fs, clock, || {
            lstat_dir_or_recheck_smb_mode(fs, clock, &path, f64::INFINITY, true)
        }) {
            Ok(st) => st,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(inspect_unlocked_info(&path, fs));
            }
            Err(err) if is_enotdir_error(&err) => {
                return Err(LockError::not_a_directory(
                    path.clone(),
                    format!("lock path is not a directory: {}", path.display()),
                )
                .with_lock_context(&path, None));
            }
            Err(err) if is_nofollow_errno(&err) => {
                return Err(LockError::not_a_directory(
                    path.clone(),
                    format!("lock path is a symlink: {}", path.display()),
                )
                .with_lock_context(&path, None));
            }
            Err(err) if is_estale_error(&err) => {
                if attempt < INSPECT_TRANSITION_RETRIES {
                    continue;
                }
                return Ok(inspect_after_churn(&path, fs));
            }
            Err(err) => return Err(LockError::io(err).with_lock_context(&path, None)),
        };

        if st.is_symlink_or_reparse {
            return Err(LockError::not_a_directory(
                path.clone(),
                format!(
                    "lock path is a symlink or reparse point: {}",
                    path.display()
                ),
            )
            .with_lock_context(&path, None));
        }

        let has_marker = match check_marker_regular(&path, f64::INFINITY, true, fs, clock) {
            Ok(v) => v,
            Err(LockError::InvalidContainer {
                entries, message, ..
            }) => {
                return Ok(LockInfo {
                    lock_path: path,
                    status: LockStatus::Invalid,
                    holder_state: None,
                    invalid_reason: Some(LockInvalidReason::NotALock),
                    owner: None,
                    record_token: None,
                    foreign_entries: entries,
                    detail: Some(message),
                });
            }
            Err(LockError::Io { source, .. }) if is_estale_error(&source) => {
                if attempt < INSPECT_TRANSITION_RETRIES {
                    continue;
                }
                return Ok(inspect_after_churn(&path, fs));
            }
            Err(err) => return Err(err.with_lock_context(&path, None)),
        };

        if !has_marker {
            if !fs.may_look_into(&path) {
                return Ok(LockInfo {
                    lock_path: path,
                    status: LockStatus::Unlisted,
                    holder_state: None,
                    invalid_reason: None,
                    owner: None,
                    record_token: None,
                    foreign_entries: Vec::new(),
                    detail: Some(String::from(
                        "cannot list lock directory on this mount (XF-INS-05)",
                    )),
                });
            }
            let container_entries = match retry_delete_pending(fs, clock, || fs.listdir(&path)) {
                Ok(entries) => entries,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Ok(inspect_unlocked_info(&path, fs));
                }
                Err(err) if is_estale_error(&err) => {
                    if attempt < INSPECT_TRANSITION_RETRIES {
                        continue;
                    }
                    return Ok(inspect_after_churn(&path, fs));
                }
                Err(err) => return Err(LockError::io(err).with_lock_context(&path, None)),
            };
            if let Some(info) = inspect_unmarked_container(&path, &container_entries, fs)? {
                return Ok(info);
            }
            continue;
        }

        let hst = match retry_delete_pending(fs, clock, || {
            lstat_dir_or_recheck_smb_mode(fs, clock, &held, f64::INFINITY, true)
        }) {
            Ok(st) => st,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(LockInfo {
                    lock_path: path,
                    status: LockStatus::Unlocked,
                    holder_state: None,
                    invalid_reason: None,
                    owner: None,
                    record_token: None,
                    foreign_entries: Vec::new(),
                    detail: None,
                });
            }
            Err(err) if is_enotdir_error(&err) => {
                return Ok(LockInfo {
                    lock_path: path,
                    status: LockStatus::Invalid,
                    holder_state: None,
                    invalid_reason: Some(LockInvalidReason::NotALock),
                    owner: None,
                    record_token: None,
                    foreign_entries: vec![HELD_DIR_NAME.to_owned()],
                    detail: Some(format!(
                        "lock directory {HELD_DIR_NAME:?} entry is not a directory"
                    )),
                });
            }
            Err(err) if is_nofollow_errno(&err) => {
                return Ok(LockInfo {
                    lock_path: path,
                    status: LockStatus::Invalid,
                    holder_state: None,
                    invalid_reason: Some(LockInvalidReason::NotALock),
                    owner: None,
                    record_token: None,
                    foreign_entries: vec![HELD_DIR_NAME.to_owned()],
                    detail: Some(format!(
                        "lock directory {HELD_DIR_NAME:?} entry is a symlink"
                    )),
                });
            }
            Err(err) if is_estale_error(&err) => {
                if attempt < INSPECT_TRANSITION_RETRIES {
                    continue;
                }
                return Ok(inspect_after_churn(&path, fs));
            }
            Err(err) => return Err(LockError::io(err).with_lock_context(&path, None)),
        };

        if hst.is_symlink_or_reparse {
            return Ok(LockInfo {
                lock_path: path,
                status: LockStatus::Invalid,
                holder_state: None,
                invalid_reason: Some(LockInvalidReason::NotALock),
                owner: None,
                record_token: None,
                foreign_entries: vec![HELD_DIR_NAME.to_owned()],
                detail: Some(format!(
                    "lock directory {HELD_DIR_NAME:?} entry is a symlink or reparse point"
                )),
            });
        }

        if !fs.may_look_into(&path) {
            return Ok(LockInfo {
                lock_path: path,
                status: LockStatus::Unlisted,
                holder_state: None,
                invalid_reason: None,
                owner: None,
                record_token: None,
                foreign_entries: Vec::new(),
                detail: Some(String::from(
                    "cannot list lock directory on this mount (XF-INS-05)",
                )),
            });
        }

        let entries = match retry_delete_pending(fs, clock, || fs.listdir(&held)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(LockInfo {
                    lock_path: path,
                    status: LockStatus::Unlocked,
                    holder_state: None,
                    invalid_reason: None,
                    owner: None,
                    record_token: None,
                    foreign_entries: Vec::new(),
                    detail: None,
                });
            }
            Err(err) if is_estale_error(&err) => {
                if attempt < INSPECT_TRANSITION_RETRIES {
                    continue;
                }
                return Ok(inspect_after_churn(&path, fs));
            }
            Err(err) => return Err(LockError::io(err).with_lock_context(&path, None)),
        };

        if entries.is_empty() {
            return Ok(LockInfo {
                lock_path: path,
                status: LockStatus::Empty,
                holder_state: None,
                invalid_reason: None,
                owner: None,
                record_token: None,
                foreign_entries: Vec::new(),
                detail: None,
            });
        }

        let mut owner_matches: Vec<(String, String)> = Vec::new();
        let mut foreign_all: Vec<String> = Vec::new();
        for name in entries {
            if let Some(tok) = protocol::match_owner_file(&name) {
                let tok_owned = tok.to_owned();
                owner_matches.push((name, tok_owned));
            } else {
                foreign_all.push(name);
            }
        }
        foreign_all.sort();
        let foreign_total = foreign_all.len();
        let foreign_capped: Vec<String> = foreign_all
            .into_iter()
            .take(MAX_INSPECT_FOREIGN_ENTRIES)
            .collect();
        let truncated_note = if foreign_total > foreign_capped.len() {
            format!(
                " (showing {} of {foreign_total} foreign entries)",
                foreign_capped.len()
            )
        } else {
            String::new()
        };

        if owner_matches.is_empty() {
            let noun = if foreign_total == 1 {
                "entry"
            } else {
                "entries"
            };
            return Ok(LockInfo {
                lock_path: path,
                status: LockStatus::Invalid,
                holder_state: None,
                invalid_reason: Some(LockInvalidReason::NotALock),
                owner: None,
                record_token: None,
                foreign_entries: foreign_capped,
                detail: Some(format!(
                    "lock directory contains {foreign_total} non-owner {noun} with no owner \
                     record{truncated_note}"
                )),
            });
        }

        if owner_matches.len() > 1 {
            let extra = if foreign_total > 0 {
                let noun = if foreign_total == 1 {
                    "entry"
                } else {
                    "entries"
                };
                format!(" and {foreign_total} foreign {noun}")
            } else {
                String::new()
            };
            return Ok(LockInfo {
                lock_path: path,
                status: LockStatus::Invalid,
                holder_state: None,
                invalid_reason: Some(LockInvalidReason::MultipleOwners),
                owner: None,
                record_token: None,
                foreign_entries: foreign_capped,
                detail: Some(format!(
                    "lock directory contains {} owner records{extra}{truncated_note}",
                    owner_matches.len()
                )),
            });
        }

        let (entry_name, entry_token) = &owner_matches[0];
        let foreign = ForeignSummary {
            capped: foreign_capped,
            total: foreign_total,
            truncated_note,
        };
        if let Some(info) = inspect_single_owner_entry(
            &path,
            (entry_name, entry_token),
            foreign,
            attempt,
            fs,
            liveness,
            clock,
        )? {
            return Ok(info);
        }
    }

    Ok(inspect_after_churn(&path, fs))
}

/// Offline cleanup of an unused `f02` lock container at `lock_path`.
///
/// Call only when no process is acquiring, holding, or releasing `lock_path`. Because cleanup
/// intentionally lists `lock_path`, on Linux SMB (`cifs`/`smb3`) mounts (`XF-INS-05`) run it
/// strictly offline after every contender has stopped. Verifies that `lock_path` is a real
/// non-symlink directory whose sole entry is the 0-byte regular non-symlink
/// `<lock>/.xflock-f02` marker before unlinking the marker and calling non-recursive `rmdir`.
/// If `rmdir` fails (for example, a concurrent caller raced into the container), best-effort
/// recreates `.xflock-f02` so the container is not left unmarked, returning
/// [`LockError::InvalidContainer`] (`NotEmpty`) on `ENOTEMPTY`. Never deletes held locks,
/// in-flight stages, receipts, foreign files, legacy `f01` locks, or unmarked directories.
///
/// Returns `Ok(true)` if the verified empty container was removed, or `Ok(false)` if `lock_path`
/// does not exist.
///
/// # Errors
///
/// Returns [`LockError::InvalidInput`] on invalid lock path syntax, [`LockError::NotADirectory`]
/// if `lock_path` is a symlink, reparse point, or non-directory, [`LockError::InvalidContainer`]
/// if `lock_path` is not a verified `f02` container or contains entries besides `.xflock-f02`,
/// or [`LockError::Io`] on operational filesystem errors.
pub fn clean_xflock(lock_path: impl AsRef<Path>) -> Result<bool, LockError> {
    let clock = RealClock::new();
    clean_xflock_with_ops(lock_path.as_ref(), &RealFs, &clock)
}

pub(crate) fn clean_xflock_with_ops(
    lock_path: &Path,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    let fs: &dyn FsOps = &EintrRetry(fs);
    let path = protocol::validate_lock_path(lock_path)?;
    let run = (|| -> Result<bool, LockError> {
        let st = match retry_delete_pending(fs, clock, || {
            lstat_dir_or_recheck_smb(fs, clock, &path, f64::INFINITY)
        }) {
            Ok(st) => st,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) if is_enotdir_error(&err) => {
                return Err(LockError::not_a_directory(
                    path.clone(),
                    format!("lock path is not a directory: {}", path.display()),
                ));
            }
            Err(err) if is_nofollow_errno(&err) => {
                return Err(LockError::not_a_directory(
                    path.clone(),
                    format!("lock path is a symlink: {}", path.display()),
                ));
            }
            Err(err) => return Err(LockError::io(err)),
        };
        if st.is_symlink_or_reparse {
            return Err(LockError::not_a_directory(
                path.clone(),
                format!(
                    "lock path is a symlink or reparse point: {}",
                    path.display()
                ),
            ));
        }

        if !check_marker_regular(&path, f64::INFINITY, false, fs, clock)? {
            let entries = match retry_delete_pending(fs, clock, || fs.listdir(&path)) {
                Ok(entries) => entries,
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
                Err(err) => return Err(LockError::io(err)),
            };
            let owner_matches: Vec<(String, String)> = entries
                .iter()
                .filter_map(|name| {
                    protocol::match_owner_file(name).map(|tok| (name.clone(), tok.to_owned()))
                })
                .collect();
            let mut shown = entries;
            shown.sort();
            shown.truncate(MAX_INSPECT_FOREIGN_ENTRIES);
            if !owner_matches.is_empty() {
                let rec_token = match verified_regular_owner_token(&path, &owner_matches, false, fs)
                    .map_err(LockError::io)?
                {
                    VerifiedOwnerToken::Token(tok) => Some(tok),
                    VerifiedOwnerToken::None | VerifiedOwnerToken::Retry => None,
                };
                return Err(LockError::InvalidContainer {
                    lock_path: path.clone(),
                    reason: ContainerInvalidReason::LegacyF01Lock,
                    record_token: rec_token,
                    entries: shown,
                    message: format!(
                        "cannot clean {}: directory uses legacy xflock f01 format (missing \
                         {MARKER_FILE_NAME} marker)",
                        path.display()
                    ),
                });
            }
            return Err(LockError::InvalidContainer {
                lock_path: path.clone(),
                reason: ContainerInvalidReason::NotALock,
                record_token: None,
                entries: shown,
                message: format!(
                    "cannot clean {}: directory is not a verified xflock f02 container (missing \
                     {MARKER_FILE_NAME} marker)",
                    path.display()
                ),
            });
        }

        let entries = match retry_delete_pending(fs, clock, || fs.listdir(&path)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(LockError::io(err)),
        };
        if entries.len() != 1 || entries[0] != MARKER_FILE_NAME {
            if !entries.iter().any(|name| name == MARKER_FILE_NAME) {
                let mut shown = entries;
                shown.sort();
                shown.truncate(MAX_INSPECT_FOREIGN_ENTRIES);
                return Err(LockError::InvalidContainer {
                    lock_path: path.clone(),
                    reason: ContainerInvalidReason::NotALock,
                    record_token: None,
                    entries: shown,
                    message: format!(
                        "cannot clean {}: missing {MARKER_FILE_NAME} marker",
                        path.display()
                    ),
                });
            }
            let mut others: Vec<String> = entries
                .into_iter()
                .filter(|name| name != MARKER_FILE_NAME)
                .collect();
            others.sort();
            let total_others = others.len();
            others.truncate(MAX_INSPECT_FOREIGN_ENTRIES);
            let mut listed = others
                .iter()
                .take(10)
                .map(|n| format!("{n:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            if total_others > 10 {
                let _ = write!(listed, " (+{} more)", total_others - 10);
            }
            return Err(LockError::InvalidContainer {
                lock_path: path.clone(),
                reason: ContainerInvalidReason::NotEmpty,
                record_token: None,
                entries: others,
                message: format!(
                    "cannot clean lock container {}: directory contains entries other than \
                     {MARKER_FILE_NAME} ({listed})",
                    path.display()
                ),
            });
        }

        let marker = protocol::marker_file(&path);
        match retry_win_permission(fs, clock, None, || fs.unlink(&marker)) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(LockError::io(err)),
        }
        match retry_win_permission(fs, clock, None, || fs.rmdir(&path)) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(true),
            Err(err) => {
                // Best-effort restore `.xflock-f02` so a failed rmdir never strands an unmarked dir.
                let _ = fs.write_exclusive_file(&marker, b"", OWNER_FILE_MODE, false);
                if is_not_empty_error(&err) {
                    let mut rem = fs
                        .listdir(&path)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|name| name != MARKER_FILE_NAME)
                        .collect::<Vec<_>>();
                    rem.sort();
                    rem.truncate(MAX_INSPECT_FOREIGN_ENTRIES);
                    return Err(LockError::InvalidContainer {
                        lock_path: path.clone(),
                        reason: ContainerInvalidReason::NotEmpty,
                        record_token: None,
                        entries: rem,
                        message: format!(
                            "cannot clean lock container {}: directory became non-empty during \
                             cleanup",
                            path.display()
                        ),
                    });
                }
                Err(LockError::io(err))
            }
        }
    })();

    match run {
        Ok(v) => Ok(v),
        Err(LockError::Io { source, .. })
            if is_permission_error(&source) && fs.platform_os() != PlatformOs::Win32 =>
        {
            Err(
                with_cross_user_hint(source, &format!("cannot clean lock {}", path.display()))
                    .with_lock_context(&path, None),
            )
        }
        Err(err) => Err(err.with_lock_context(&path, None)),
    }
}

/// Release the acquisition of `lock_path` identified by `token` (Rule 4 operator release).
///
/// Use this for deliberate cross-process operator recovery after confirming out of band that
/// the holder named in `<lock_path>/held/owner-<token>.json` is no longer running. Always pass
/// the exact verified token — never a freshly re-read token.
pub fn release_xflock(lock_path: impl AsRef<Path>, token: &str) -> Result<bool, LockError> {
    let clock = RealClock::new();
    release_xflock_with_ops(lock_path.as_ref(), token, &RealFs, &clock)
}

/// On a `release_xflock` miss (`Ok(false)`), check via `lstat` only (zero `listdir`, safe on
/// Linux SMB) whether `<lock>/owner-<token>.json` is a legacy `f01` lock without `.xflock-f02`.
fn raise_if_legacy_f01_release_target(
    path: &Path,
    token: &str,
    fs: &dyn FsOps,
) -> Result<(), LockError> {
    match fs.lstat(&protocol::marker_file(path)) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        _ => return Ok(()),
    }
    let owner_name = protocol::owner_filename(token);
    if let Ok(ost) = fs.lstat(&path.join(&owner_name)) {
        if !ost.is_symlink_or_reparse && ost.is_file {
            return Err(LockError::InvalidContainer {
                lock_path: path.to_path_buf(),
                reason: ContainerInvalidReason::LegacyF01Lock,
                record_token: Some(token.to_owned()),
                entries: vec![owner_name.clone()],
                message: format!(
                    "cannot release legacy xflock f01 lock {} with xflock f02 ({owner_name}): \
                     stop every v0.1/v0.2 (f01) caller on this lock, release the legacy lock with \
                     v0.2 (or remove the stopped legacy lock and its sibling .locktmp directory), \
                     upgrade to xflock f02, and retry",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

pub(crate) fn release_xflock_with_ops(
    lock_path: &Path,
    token: &str,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    let fs: &dyn FsOps = &EintrRetry(fs);
    let path = protocol::validate_lock_path(lock_path)?;
    if !protocol::is_valid_token(token) {
        return Err(LockError::invalid_input(format!(
            "invalid lock token: {token:?}"
        )));
    }
    let released = release_checked_with_ops(&path, token, None, None, fs, clock)
        .map_err(|err| err.with_lock_context(&path, Some(token)))?;
    if !released {
        raise_if_legacy_f01_release_target(&path, token, fs)?;
    }
    Ok(released)
}

/// Hold an exclusive advisory directory lock at `lock_path` for the duration of closure `f`.
///
/// Matches Python's `with xflock(...) as lk:` semantics:
/// - If the lock cannot be acquired, `f` does not run: [`WithLockError::Acquire`].
/// - Calling `lk.release()` early inside `f` ends the critical section with no second release
///   and no [`LockError::Lost`] on normal return.
/// - Otherwise the lock is released once when `f` returns. If that fails after `Ok(v)`, the
///   result is [`WithLockError::Release`], with [`LockError::Lost`] if another process released
///   or reclaimed the lock. After `Err(e)` it is [`WithLockError::Body`], which holds `e` and
///   the release error, if any.
/// - An error of the release names the lock path and the token, so that the caller can repeat
///   it with [`release_xflock`].
/// - If `f` panics, [`XfLock`]'s panic-safe `Drop` releases the lock during unwind without
///   double-panicking.
/// - A forked child skips release on unwind, leaving the parent's lock intact.
pub fn with_xflock<T, E, F>(
    lock_path: impl AsRef<Path>,
    options: &LockOptions,
    f: F,
) -> Result<T, WithLockError<E>>
where
    F: FnOnce(&XfLock) -> Result<T, E>,
{
    let clock = RealClock::new();
    with_xflock_with_ops(
        lock_path.as_ref(),
        options,
        &RealFs,
        &RealLiveness,
        &clock,
        f,
    )
}

pub(crate) fn with_xflock_with_ops<T, E, F>(
    lock_path: &Path,
    options: &LockOptions,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
    f: F,
) -> Result<T, WithLockError<E>>
where
    F: FnOnce(&XfLock) -> Result<T, E>,
{
    let lease = acquire_xflock_with_ops(lock_path, options, fs, liveness, clock)
        .map_err(WithLockError::Acquire)?;
    let body = f(&lease);
    let release_error = match lease.release_for_context_exit_with_ops(fs, liveness, clock) {
        Ok(true) => None,
        Ok(false) => Some(LockError::Lost {
            lock_path: lease.lock_path.clone(),
            token: lease.token.clone(),
            message: format!(
                "lock {} was no longer held by this acquisition at release \
                 (token={}): another process released or reclaimed it, or it was \
                 removed by hand, so the critical section may not have been exclusive",
                lease.lock_path.display(),
                lease.token
            ),
        }),
        Err(err) => Some(err),
    };
    // One attempt is made for a scope. The caller has the result, so `Drop` must not repeat it.
    lease.drop_armed.store(false, Ordering::Release);
    match (body, release_error) {
        (Ok(val), None) => Ok(val),
        (Ok(_), Some(err)) => Err(WithLockError::Release(err)),
        (Err(error), release) => Err(WithLockError::Body { error, release }),
    }
}

#[cfg(test)]
mod fault_tests;
