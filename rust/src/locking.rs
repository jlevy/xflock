// Port of Python: python/src/xflock/locking.py

#![forbid(unsafe_code)]

//! Layer 3 (platform-neutral lock state machine): staging, atomic commit, lost-reply
//! reconciliation, inspection, Rule 5 bounded sidecar pruning, Rule 4 unified retirement
//! and dead-owner reclaim, in-process per-path serialization, and public [`XfLock`] API.
//!
//! Imports [`crate::protocol`], [`crate::fs`], and [`crate::liveness`].

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::fs::{
    self, ClockOps, EintrRetry, FsOps, ReadRegularResult, RealClock, RealFs, StatInfo,
    drop_stale_dir_cache, is_ebusy_error, is_enotdir_error, is_estale_error,
    is_linux_smb_silly_rename, is_linux_smb_transient_error, is_locktmp_fallback_errno,
    is_locktmp_race_error, is_nofollow_errno, is_nofollow_or_nonreg_errno, is_not_empty_error,
    is_path_absent_error, is_permission_error, is_space_exhausted_errno, lstat_dir_or_recheck_smb,
    require_real_dir, retry_win_permission, revalidate_parent_dir, touch_dir_nofollow,
    touch_owner_file_best_effort,
};
use crate::liveness::{ForkSafe, LivenessOps, RealLiveness, ReentrantLock, ReentrantLockGuard};
use crate::protocol::{
    self, CROSS_USER_HINT, InspectionKind, LOCK_FORMAT_VERSION, LockError, LockHolderState,
    LockInspection, LockOptions, MAX_OWNER_BYTES, OwnerRecord, PidIdentityVerdict, PlatformOs,
    REFERENCE_URL, SIDECAR_RETENTION_S, UNSUPPORTED_FORMAT_DETAIL, WithLockError,
};

const LOCKTMP_RACE_RETRIES: usize = 64;
const MAX_PRUNE_CANDIDATES_PER_ACQUIRE: usize = 64;
const MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER: usize = 4;
const MAX_PRUNE_SCAN_MULTIPLIER: usize = 16;
const MAX_LAST_PRUNE_ENTRIES: usize = 4096;
const LOCK_DIR_MODE: u32 = 0o775;
const OWNER_FILE_MODE: u32 = 0o664;
const STAGE_REFRESH_INTERVAL_S: f64 = SIDECAR_RETENTION_S / 4.0;
const SMB_NOT_A_DIR_RECHECK_S: f64 = 2.0;
const LOSS_RECHECKS: usize = 2;
const SMB_DENIED_GRACE_S: f64 = 2.0;
const SMB_READ_DELAY_S: f64 = 2.0;
const SMB_MAX_REMEMBERED_RECORDS: usize = 256;
const SMB_PHANTOM_AFTER_RETRIES: usize = 4;
const SMB_LEAKED_HANDLE_WAIT_S: f64 = 60.0;
const WIN_DELETE_PENDING_RETRIES: usize = 5;
const INSPECT_TRANSITION_RETRIES: usize = 4;
const RECONCILE_ATTEMPTS: usize = 3;
const RECONCILE_POLL_S: f64 = 0.01;

const ACL_XATTR_NAMES: &[&str] = &[
    "system.posix_acl_access",
    "system.posix_acl_default",
    "system.nfs4_acl",
];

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

#[derive(Default)]
struct SmbRecordCache {
    map: Mutex<HashMap<(OsString, String), Vec<u8>>>,
}

static RELEASE_LOCKS: ForkSafe<ReleaseLockTable> = ForkSafe::new();
static LAST_PRUNE_MONO: ForkSafe<PruneThrottleTable> = ForkSafe::new();
static SMB_RECORDS: ForkSafe<SmbRecordCache> = ForkSafe::new();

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
            released: AtomicBool::new(false),
            drop_armed: AtomicBool::new(true),
        }
    }

    fn is_acquiring_process(&self, liveness: &dyn LivenessOps) -> bool {
        liveness.current_pid() == self.owner_pid
            && liveness.current_fork_generation() == self.fork_generation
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
        if !self.is_acquiring_process(liveness) {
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
        if !self.is_acquiring_process(liveness) {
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
        let result = release_checked_with_ops(&self.lock_path, &self.token, None, fs, clock)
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
            && self.is_acquiring_process(&RealLiveness)
        {
            // Never panic inside Drop (panicking during unwind aborts the process).
            let _ = self.release();
        }
    }
}

// ---- Ephemeral `.<name>.locktmp/` and Directory Helpers ----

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

fn locktmp_retry_backoff(attempt: usize, clock: &dyn ClockOps) {
    if attempt < 4 {
        return;
    }
    if attempt < 16 {
        clock.sleep(Duration::from_millis(1));
    } else if attempt < 32 {
        clock.sleep(Duration::from_millis(10));
    } else {
        clock.sleep(Duration::from_millis(100));
    }
}

fn may_retry_locktmp(attempt: usize, deadline: Option<f64>, clock: &dyn ClockOps) -> bool {
    if attempt + 1 >= LOCKTMP_RACE_RETRIES {
        return false;
    }
    attempt < 4 || deadline.is_none_or(|dl| clock.monotonic_s() < dl)
}

fn ensure_locktmp_dir(
    lock_path: &Path,
    deadline: Option<f64>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<PathBuf, LockError> {
    let locktmp = protocol::locktmp_dir(lock_path);
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));
    for attempt in 0..LOCKTMP_RACE_RETRIES {
        match retry_win_permission(fs, clock, None, || fs.mkdir(&locktmp, LOCK_DIR_MODE)) {
            Ok(()) => return Ok(locktmp),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                match retry_win_permission(fs, clock, None, || {
                    lstat_dir_or_recheck_smb(fs, clock, &locktmp)
                }) {
                    Ok(st) => {
                        if st.is_symlink_or_reparse || !st.is_dir {
                            return Err(LockError::not_a_directory(
                                locktmp.clone(),
                                format!(
                                    "lock administration path is not a directory: {}",
                                    locktmp.display()
                                ),
                            ));
                        }
                        return Ok(locktmp);
                    }
                    Err(lerr) => {
                        if (is_locktmp_race_error(&lerr)
                            || is_linux_smb_transient_error(fs, &lerr, lock_path))
                            && may_retry_locktmp(attempt, deadline, clock)
                            && parent_is_dir(fs, lock_path)?
                        {
                            if is_estale_error(&lerr) {
                                let _ = fs.rmdir(&locktmp);
                            }
                            revalidate_parent_dir(fs, parent);
                            locktmp_retry_backoff(attempt, clock);
                            continue;
                        }
                        return Err(LockError::io(lerr));
                    }
                }
            }
            Err(err) => {
                if is_linux_smb_transient_error(fs, &err, lock_path)
                    && may_retry_locktmp(attempt, deadline, clock)
                    && parent_is_dir(fs, lock_path)?
                {
                    revalidate_parent_dir(fs, parent);
                    locktmp_retry_backoff(attempt, clock);
                    continue;
                }
                return Err(LockError::io(err));
            }
        }
    }
    unreachable!("LOCKTMP_RACE_RETRIES loop always returns")
}

fn replace_phantom_locktmp(lock_path: &Path, fs: &dyn FsOps, clock: &dyn ClockOps) -> bool {
    if !fs.is_linux_smb_filesystem(lock_path) {
        return false;
    }
    let locktmp = protocol::locktmp_dir(lock_path);
    match fs.lstat(&locktmp) {
        Ok(st) => {
            if !st.is_dir || st.is_symlink_or_reparse {
                return false;
            }
            match fs.utime_now(&locktmp, false) {
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Ok(()) | Err(_) => return false,
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    let Ok(tok) = new_lock_token(fs, clock) else {
        return false;
    };
    let parent = locktmp.parent().unwrap_or_else(|| Path::new(""));
    let fresh = parent.join(format!(".locktmp-{tok}"));
    if fs.mkdir(&fresh, LOCK_DIR_MODE).is_ok() {
        if fs.rename(&fresh, &locktmp).is_ok() {
            return true;
        }
        let _ = fs.rmdir(&fresh);
    }
    false
}

fn try_remove_empty_locktmp(lock_path: &Path, fs: &dyn FsOps) {
    let locktmp = protocol::locktmp_dir(lock_path);
    let Ok(st) = fs.lstat(&locktmp) else {
        return;
    };
    if st.is_symlink_or_reparse || !st.is_dir {
        return;
    }
    let _ = fs.rmdir(&locktmp);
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

fn probe_fs_now(lock_path: &Path, fs: &dyn FsOps, clock: &dyn ClockOps) -> f64 {
    let Ok(tok) = new_lock_token(fs, clock) else {
        return clock.wall_time_s();
    };
    let locktmp = protocol::locktmp_dir(lock_path);
    let candidate = locktmp.join(format!("retire-{tok}.json"));
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));
    let mut created = false;
    let mut result = clock.wall_time_s();

    for attempt in 0..LOCKTMP_RACE_RETRIES {
        if ensure_locktmp_dir(lock_path, None, fs, clock).is_err() {
            break;
        }
        match retry_win_permission(fs, clock, None, || {
            fs.write_exclusive_file(&candidate, b"", OWNER_FILE_MODE, false)
        }) {
            Ok(()) => {
                created = true;
                if let Ok(st) = fs.lstat(&candidate) {
                    result = st.mtime_s;
                }
                break;
            }
            Err(err) => {
                if is_locktmp_race_error(&err)
                    && attempt + 1 < LOCKTMP_RACE_RETRIES
                    && matches!(parent_is_dir(fs, lock_path), Ok(true))
                {
                    drop_stale_dir_cache(fs, parent, &[&locktmp]);
                    locktmp_retry_backoff(attempt, clock);
                    continue;
                }
                break;
            }
        }
    }

    if created {
        let _ = fs.unlink(&candidate);
    }
    try_remove_empty_locktmp(lock_path, fs);
    result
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
    let Ok(live) = fs.lstat(dir_path) else {
        return (SidecarVerdict::Skip, None);
    };
    if live.is_symlink_or_reparse
        || !live.is_dir
        || (st.ino != 0 && (live.dev, live.ino) != (st.dev, st.ino))
    {
        return (SidecarVerdict::Skip, None);
    }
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

#[expect(
    clippy::too_many_arguments,
    reason = "Direct port of Python _prune_verified_sidecar_dir with injected FsOps/ClockOps"
)]
fn prune_verified_sidecar_dir(
    locktmp: &Path,
    entry_path: &Path,
    kind: SidecarDirKind,
    suffix_token: Option<&str>,
    retention_s: f64,
    now_s: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let Ok(st) = fs.lstat(entry_path) else {
        return false;
    };
    if st.is_symlink_or_reparse || !st.is_dir || (now_s - st.mtime_s) <= retention_s {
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
    retention_s: f64,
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
        || retire_receipt_age_s(&st, now_s, platform) <= retention_s
    {
        return false;
    }
    let Ok(ReadRegularResult::Ok(raw)) = fs.read_regular_file(&file_path, MAX_OWNER_BYTES) else {
        return false;
    };
    if !raw.is_empty() && protocol::parse_owner_record(&raw, None).is_none() {
        return false;
    }
    let Ok(cur) = fs.lstat(&file_path) else {
        return false;
    };
    if cur.is_symlink_or_reparse
        || !cur.is_file
        || (st.ino != 0 && (cur.dev, cur.ino) != (st.dev, st.ino))
        || retire_receipt_age_s(&cur, now_s, platform) <= retention_s
    {
        return false;
    }
    retry_win_permission(fs, clock, None, || fs.unlink(&file_path)).is_ok()
}

pub(crate) fn prune_expired_sidecars(
    lock_path: &Path,
    retention_s: f64,
    now_s: Option<f64>,
    exclude_names: &HashSet<String>,
    max_entries: Option<usize>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let locktmp = protocol::locktmp_dir(lock_path);
    let Ok(st_lt) = fs.lstat(&locktmp) else {
        return false;
    };
    if st_lt.is_symlink_or_reparse || !st_lt.is_dir {
        return false;
    }

    let max_expired_attempts = max_entries.map(|m| m * MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER);
    let max_scanned = max_entries.map_or(usize::MAX, |m| (m * MAX_PRUNE_SCAN_MULTIPLIER).max(1024));
    let Ok(names) = fs.scan_dir_names(&locktmp, max_scanned) else {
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
        if exclude_names.contains(&name) {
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
        if stage_tok.is_none() && retire_tok.is_none() && clean_tok.is_none() {
            continue;
        }
        let entry_path = locktmp.join(&name);
        let Ok(est) = fs.lstat(&entry_path) else {
            continue;
        };
        if est.is_symlink_or_reparse {
            continue;
        }
        if est.is_dir && (stage_tok.is_some() || clean_tok.is_some()) {
            let cur_now = *resolved_now.get_or_insert_with(|| probe_fs_now(lock_path, fs, clock));
            if (cur_now - est.mtime_s) <= retention_s {
                continue;
            }
            expired_attempts += 1;
            let kind = if stage_tok.is_some() {
                SidecarDirKind::Stage
            } else {
                SidecarDirKind::Clean
            };
            if prune_verified_sidecar_dir(
                &locktmp,
                &entry_path,
                kind,
                stage_tok,
                retention_s,
                cur_now,
                fs,
                clock,
            ) {
                pruned_any = true;
                pruned_count += 1;
            }
        } else if retire_tok.is_some() && est.is_file {
            let cur_now = *resolved_now.get_or_insert_with(|| probe_fs_now(lock_path, fs, clock));
            if retire_receipt_age_s(&est, cur_now, platform) <= retention_s {
                continue;
            }
            expired_attempts += 1;
            if prune_verified_retire_file(&locktmp, &name, retention_s, cur_now, fs, clock) {
                pruned_any = true;
                pruned_count += 1;
            }
        }
    }

    try_remove_empty_locktmp(lock_path, fs);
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
    if state.timeout == 0.0 {
        return false;
    }
    let table = LAST_PRUNE_MONO.get();
    let interval = state.retention_s / 4.0;
    let key = normcase_key(&state.path, fs.platform_os());
    let now_mono = clock.monotonic_s();

    {
        let _rguard = table.guard.lock();
        let mut map = table
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&last) = map.get(&key) {
            if (now_mono - last) < interval {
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

    let now_s = fs.lstat(&state.path).ok().map(|st| st.mtime_s);
    let empty_excludes = HashSet::new();
    let res = prune_expired_sidecars(
        &state.path,
        state.retention_s,
        now_s,
        &empty_excludes,
        Some(MAX_PRUNE_CANDIDATES_PER_ACQUIRE),
        fs,
        clock,
    );
    rb.completed = true;
    res
}

// ---- Staging & Durability (Rule 3.2) ----

enum StageOutcome {
    Ready(PathBuf, StatInfo),
    Vanished(io::Error),
}

fn prepare_stage_dir(
    lock_path: &Path,
    token: &str,
    fsync: bool,
    deadline: Option<f64>,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<StageOutcome, LockError> {
    let lock_name = lock_path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let owner = liveness.build_owner_identity();
    let encoded = protocol::serialize_owner_record(&lock_name, token, &owner);
    let owner_name = protocol::owner_filename(token);
    let locktmp = protocol::locktmp_dir(lock_path);
    let candidate = locktmp.join(format!("stage-{token}"));
    let parent = lock_path.parent().unwrap_or_else(|| Path::new(""));

    let mut stage_dir: Option<PathBuf> = None;
    let mut replaced_phantom = false;

    let cleanup_stage = |sd: &Option<PathBuf>| {
        if let Some(dir) = sd {
            let _ = remove_flat_dir(dir, Some(&owner_name), fs, clock);
        }
        try_remove_empty_locktmp(lock_path, fs);
    };

    for attempt in 0..LOCKTMP_RACE_RETRIES {
        if let Err(err) = ensure_locktmp_dir(lock_path, deadline, fs, clock) {
            cleanup_stage(&stage_dir);
            return match err {
                LockError::Io { source, .. }
                    if is_locktmp_race_error(&source) && parent_is_dir(fs, lock_path)? =>
                {
                    Ok(StageOutcome::Vanished(source))
                }
                err => Err(err),
            };
        }

        match retry_win_permission(fs, clock, None, || fs.mkdir(&candidate, LOCK_DIR_MODE)) {
            Ok(()) => {
                stage_dir = Some(candidate.clone());
                break;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                // Retransmitted NFS MKDIR whose first reply was lost; clean empty dir & restage.
                let _ = fs.rmdir(&candidate);
                cleanup_stage(&stage_dir);
                return Ok(StageOutcome::Vanished(err));
            }
            Err(err) => {
                if (is_locktmp_race_error(&err)
                    || is_linux_smb_transient_error(fs, &err, lock_path))
                    && may_retry_locktmp(attempt, deadline, clock)
                    && parent_is_dir(fs, lock_path).inspect_err(|_| cleanup_stage(&stage_dir))?
                {
                    drop_stale_dir_cache(fs, parent, &[&locktmp]);
                    if attempt >= SMB_PHANTOM_AFTER_RETRIES {
                        replace_phantom_locktmp(lock_path, fs, clock);
                    }
                    locktmp_retry_backoff(attempt, clock);
                    continue;
                }
                if err.kind() == ErrorKind::NotFound || is_estale_error(&err) {
                    if !replaced_phantom
                        && attempt + 1 < LOCKTMP_RACE_RETRIES
                        && replace_phantom_locktmp(lock_path, fs, clock)
                    {
                        replaced_phantom = true;
                        continue;
                    }
                    cleanup_stage(&stage_dir);
                    return Ok(StageOutcome::Vanished(err));
                }
                cleanup_stage(&stage_dir);
                return Err(LockError::io(err));
            }
        }
    }

    let Some(ref sd) = stage_dir else {
        cleanup_stage(&stage_dir);
        return Err(LockError::io(io::Error::new(
            ErrorKind::NotFound,
            "exhausted retries preparing stage directory",
        )));
    };

    let owner_path = sd.join(&owner_name);
    if let Err(err) = fs.write_exclusive_file(&owner_path, &encoded, OWNER_FILE_MODE, fsync) {
        // Check whether `stage_dir` actually vanished BEFORE `cleanup_stage` removes it!
        // A flush/close FileNotFoundError (e.g., Win32 ERROR_BAD_NETPATH=53 / ERROR_BAD_NET_NAME=67)
        // while `stage_dir` still exists must fail fast as Io rather than spinning as vanished.
        let stage_vanished = err.kind() == ErrorKind::AlreadyExists
            || (err.kind() == ErrorKind::NotFound
                && fs.lstat(sd).is_err_and(|e| e.kind() == ErrorKind::NotFound));
        cleanup_stage(&stage_dir);
        if stage_vanished {
            return Ok(StageOutcome::Vanished(err));
        }
        return Err(LockError::io(err));
    }

    if fsync {
        match fs.fsync_dir_if_supported(sd) {
            Ok(true) => {}
            Ok(false) => {
                cleanup_stage(&stage_dir);
                return Ok(StageOutcome::Vanished(io::Error::new(
                    ErrorKind::NotFound,
                    format!("stage directory vanished: {}", sd.display()),
                )));
            }
            Err(err) => {
                cleanup_stage(&stage_dir);
                return Err(LockError::io(err));
            }
        }
    }

    match fs.lstat(sd) {
        Ok(st) => Ok(StageOutcome::Ready(sd.clone(), st)),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            cleanup_stage(&stage_dir);
            Ok(StageOutcome::Vanished(err))
        }
        Err(err) => {
            cleanup_stage(&stage_dir);
            Err(LockError::io(err))
        }
    }
}

// ---- Lock Path Inspection (Rule 2) ----

fn remember_smb_record(lock_path: &Path, token: &str, raw: &[u8], fs: &dyn FsOps) {
    let key = (lock_path.as_os_str().to_owned(), token.to_owned());
    let cache = SMB_RECORDS.get();
    {
        let map = cache
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.contains_key(&key) {
            return;
        }
    }
    if !fs.is_linux_smb_filesystem(lock_path) {
        return;
    }
    let mut map = cache
        .map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.len() >= SMB_MAX_REMEMBERED_RECORDS {
        map.clear();
    }
    map.insert(key, raw.to_vec());
}

fn get_remembered_smb_record(lock_path: &Path, token: &str) -> Option<Vec<u8>> {
    let key = (lock_path.as_os_str().to_owned(), token.to_owned());
    let cache = SMB_RECORDS.get();
    let map = cache
        .map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(&key).cloned()
}

fn forget_smb_record(lock_path: &Path, token: &str) {
    let key = (lock_path.as_os_str().to_owned(), token.to_owned());
    let cache = SMB_RECORDS.get();
    let mut map = cache
        .map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.remove(&key);
}

/// Whether the file IDs prove that `a` and `b` are two objects. An ID of 0 is unknown: Windows gives
/// none for a path that it does not let us open, and it can do so at one moment and not at another.
fn is_other_object(a: &StatInfo, b: &StatInfo) -> bool {
    a.ino != 0 && b.ino != 0 && (a.dev, a.ino) != (b.dev, b.ino)
}

pub(crate) fn inspect_lock_path(
    lock_path: &Path,
    raise_on_error: bool,
    target_token: Option<&str>,
    mut defer_read: Option<&mut dyn FnMut(&str) -> bool>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<LockInspection, io::Error> {
    let platform = fs.platform_os();
    let mut dir_st: Option<StatInfo> = None;

    for dp_attempt in 0..WIN_DELETE_PENDING_RETRIES {
        match lstat_dir_or_recheck_smb(fs, clock, lock_path) {
            Ok(st) => {
                dir_st = Some(st);
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(LockInspection::absent());
            }
            Err(err) if is_enotdir_error(&err) => {
                return Ok(LockInspection::not_a_dir("lock path is not a directory"));
            }
            Err(err) if is_permission_error(&err) => {
                if platform == PlatformOs::Win32 && dp_attempt + 1 < WIN_DELETE_PENDING_RETRIES {
                    clock.sleep(Duration::from_secs_f64(fs::WIN_RETRY_POLL_S));
                    continue;
                }
                if raise_on_error {
                    return Err(err);
                }
                return Ok(LockInspection {
                    kind: InspectionKind::IoError,
                    detail: err.to_string(),
                    ..LockInspection::absent()
                });
            }
            Err(err) => {
                if is_nofollow_errno(&err) {
                    return Ok(LockInspection::not_a_dir("lock path is a symlink"));
                }
                if raise_on_error {
                    return Err(err);
                }
                if is_estale_error(&err) {
                    return Ok(LockInspection::absent());
                }
                return Ok(LockInspection {
                    kind: InspectionKind::IoError,
                    detail: err.to_string(),
                    ..LockInspection::absent()
                });
            }
        }
    }

    let mut dir_st = dir_st.expect("delete-pending loop exits with StatInfo or returns");
    if dir_st.is_symlink_or_reparse {
        return Ok(LockInspection::not_a_dir(
            "lock path is a symlink or reparse point",
        ));
    }
    if !dir_st.is_dir {
        return Ok(LockInspection::not_a_dir("lock path is not a directory"));
    }

    let lstat_live_dir =
        |fs: &dyn FsOps, clock: &dyn ClockOps| -> Result<Option<StatInfo>, io::Error> {
            match lstat_dir_or_recheck_smb(fs, clock, lock_path) {
                Ok(live) => {
                    if live.is_symlink_or_reparse || !live.is_dir {
                        Ok(None)
                    } else {
                        Ok(Some(live))
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound || is_enotdir_error(&err) => Ok(None),
                Err(err) => {
                    if raise_on_error {
                        Err(err)
                    } else {
                        Ok(None)
                    }
                }
            }
        };

    let still_same_dir =
        |cur: &StatInfo, fs: &dyn FsOps, clock: &dyn ClockOps| -> Result<bool, io::Error> {
            let Some(live) = lstat_live_dir(fs, clock)? else {
                return Ok(false);
            };
            Ok(!is_other_object(cur, &live))
        };

    let make_bad = |cur: &StatInfo, detail: String| LockInspection {
        kind: InspectionKind::Unexpected,
        dev: cur.dev,
        ino: cur.ino,
        mtime: cur.mtime_s,
        record: None,
        owner_file: None,
        detail,
        uid: cur.uid,
        gid: cur.gid,
    };

    let make_io_err = |cur: &StatInfo, detail: String| LockInspection {
        kind: InspectionKind::IoError,
        dev: cur.dev,
        ino: cur.ino,
        mtime: cur.mtime_s,
        record: None,
        owner_file: None,
        detail,
        uid: cur.uid,
        gid: cur.gid,
    };

    let mut last_detail = String::new();
    for attempt in 0..INSPECT_TRANSITION_RETRIES {
        let mut entries_opt: Option<Vec<String>> = None;
        for dp_attempt in 0..WIN_DELETE_PENDING_RETRIES {
            match fs.listdir(lock_path) {
                Ok(list) => {
                    entries_opt = Some(list);
                    break;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Ok(LockInspection::absent());
                }
                Err(err) if is_permission_error(&err) => {
                    if platform == PlatformOs::Win32 && dp_attempt + 1 < WIN_DELETE_PENDING_RETRIES
                    {
                        clock.sleep(Duration::from_secs_f64(fs::WIN_RETRY_POLL_S));
                        if !still_same_dir(&dir_st, fs, clock)? {
                            return Ok(LockInspection::absent());
                        }
                        continue;
                    }
                    if !still_same_dir(&dir_st, fs, clock)? {
                        return Ok(LockInspection::absent());
                    }
                    if raise_on_error {
                        return Err(err);
                    }
                    return Ok(make_io_err(&dir_st, err.to_string()));
                }
                Err(err) => {
                    if !still_same_dir(&dir_st, fs, clock)? {
                        return Ok(LockInspection::absent());
                    }
                    if raise_on_error {
                        return Err(err);
                    }
                    if is_estale_error(&err) {
                        return Ok(LockInspection::absent());
                    }
                    return Ok(make_io_err(&dir_st, err.to_string()));
                }
            }
        }
        let entries = entries_opt.expect("listdir loop exits with entries or returns");
        let Some(live_dir) = lstat_live_dir(fs, clock)? else {
            return Ok(LockInspection::absent());
        };
        dir_st = live_dir;

        let visible_entries: Vec<String> = entries
            .into_iter()
            .filter(|name| !is_linux_smb_silly_rename(fs, name, lock_path))
            .collect();
        if visible_entries.is_empty() {
            return Ok(LockInspection {
                kind: InspectionKind::Empty,
                dev: dir_st.dev,
                ino: dir_st.ino,
                mtime: dir_st.mtime_s,
                record: None,
                owner_file: None,
                detail: String::new(),
                uid: dir_st.uid,
                gid: dir_st.gid,
            });
        }

        let entry = if visible_entries.len() > 1 {
            if let Some(target_tok) = target_token {
                let target_name = protocol::owner_filename(target_tok);
                if visible_entries.iter().any(|n| n == &target_name) {
                    target_name
                } else if visible_entries
                    .iter()
                    .any(|n| protocol::match_owner_file(n).is_some())
                {
                    return Ok(LockInspection::absent());
                } else {
                    return Ok(make_bad(
                        &dir_st,
                        format!("lock directory contains {} entries", visible_entries.len()),
                    ));
                }
            } else {
                return Ok(make_bad(
                    &dir_st,
                    format!("lock directory contains {} entries", visible_entries.len()),
                ));
            }
        } else {
            visible_entries[0].clone()
        };

        let Some(filename_token_str) = protocol::match_owner_file(&entry) else {
            return Ok(make_bad(
                &dir_st,
                format!("unexpected entry {entry:?} in lock directory"),
            ));
        };
        let filename_token = filename_token_str.to_owned();
        let rec_path = lock_path.join(&entry);

        let mut raw: Option<Vec<u8>> = get_remembered_smb_record(lock_path, &filename_token);
        if raw.is_none() {
            if let Some(ref mut defer_fn) = defer_read {
                if defer_fn(&filename_token) {
                    return Ok(LockInspection {
                        kind: InspectionKind::Unread,
                        dev: dir_st.dev,
                        ino: dir_st.ino,
                        mtime: dir_st.mtime_s,
                        record: None,
                        owner_file: Some(entry),
                        detail: String::from("record not read yet"),
                        uid: dir_st.uid,
                        gid: dir_st.gid,
                    });
                }
            }
        }

        let mut read_error: Option<io::Error> = None;
        let mut bad_result: Option<LockInspection> = None;
        for dp_attempt in 0..WIN_DELETE_PENDING_RETRIES {
            if raw.is_some() {
                break;
            }
            match fs.read_regular_file(&rec_path, MAX_OWNER_BYTES) {
                Ok(ReadRegularResult::Invalid) => {
                    if !still_same_dir(&dir_st, fs, clock)? {
                        return Ok(LockInspection::absent());
                    }
                    bad_result = Some(make_bad(&dir_st, format!("invalid {entry}")));
                    break;
                }
                Ok(ReadRegularResult::Oversized) => {
                    if !still_same_dir(&dir_st, fs, clock)? {
                        return Ok(LockInspection::absent());
                    }
                    bad_result = Some(make_bad(&dir_st, format!("{entry} exceeds max size")));
                    break;
                }
                Ok(ReadRegularResult::Ok(bytes)) => {
                    raw = Some(bytes);
                    break;
                }
                Err(err) if is_permission_error(&err) => {
                    if platform == PlatformOs::Win32 && dp_attempt + 1 < WIN_DELETE_PENDING_RETRIES
                    {
                        clock.sleep(Duration::from_secs_f64(fs::WIN_RETRY_POLL_S));
                        if !still_same_dir(&dir_st, fs, clock)? {
                            return Ok(LockInspection::absent());
                        }
                        continue;
                    }
                    read_error = Some(err);
                    break;
                }
                Err(err) => {
                    read_error = Some(err);
                    break;
                }
            }
        }

        if let Some(bad) = bad_result {
            return Ok(bad);
        }
        if let Some(err) = read_error {
            if err.kind() == ErrorKind::NotFound {
                if !still_same_dir(&dir_st, fs, clock)? {
                    return Ok(LockInspection::absent());
                }
                last_detail = err.to_string();
                if attempt + 1 < INSPECT_TRANSITION_RETRIES {
                    continue;
                }
                if try_rmdir_empty_lock(lock_path, None, fs, clock)
                    || !still_same_dir(&dir_st, fs, clock)?
                {
                    return Ok(LockInspection::absent());
                }
                return Ok(make_io_err(&dir_st, format!("missing {entry}")));
            }
            if !still_same_dir(&dir_st, fs, clock)? {
                return Ok(LockInspection::absent());
            }
            if is_estale_error(&err) {
                last_detail = err.to_string();
                if raise_on_error {
                    let still_listed = fs
                        .listdir(lock_path)
                        .is_ok_and(|list| list.iter().any(|n| n == &entry));
                    if still_listed {
                        if try_rmdir_empty_lock(lock_path, None, fs, clock)
                            || !still_same_dir(&dir_st, fs, clock)?
                        {
                            return Ok(LockInspection::absent());
                        }
                        return Err(err);
                    }
                }
                if attempt + 1 < INSPECT_TRANSITION_RETRIES {
                    continue;
                }
                if try_rmdir_empty_lock(lock_path, None, fs, clock)
                    || !still_same_dir(&dir_st, fs, clock)?
                {
                    return Ok(LockInspection::absent());
                }
                if raise_on_error {
                    return Err(err);
                }
                return Ok(make_io_err(&dir_st, last_detail));
            }
            if is_nofollow_or_nonreg_errno(&err) {
                return Ok(make_bad(&dir_st, format!("invalid {entry}")));
            }
            if raise_on_error {
                return Err(err);
            }
            return Ok(make_io_err(&dir_st, err.to_string()));
        }

        let raw_bytes = raw.expect("raw bytes present when no read error or bad result");
        if raw_bytes.len() > MAX_OWNER_BYTES {
            if !still_same_dir(&dir_st, fs, clock)? {
                return Ok(LockInspection::absent());
            }
            return Ok(make_bad(&dir_st, format!("{entry} exceeds max size")));
        }

        let parsed =
            protocol::parse_owner_record_with_detail(&raw_bytes, &entry, Some(&filename_token));
        let Some(live_after) = lstat_live_dir(fs, clock)? else {
            return Ok(LockInspection::absent());
        };
        let record: OwnerRecord = match parsed {
            Ok(rec) => rec,
            Err(parse_detail) => {
                if is_other_object(&dir_st, &live_after) && attempt + 1 < INSPECT_TRANSITION_RETRIES
                {
                    dir_st = live_after;
                    continue;
                }
                return Ok(make_bad(&dir_st, parse_detail));
            }
        };
        dir_st = live_after;
        if defer_read.is_some() || target_token.is_some() {
            remember_smb_record(lock_path, &filename_token, &raw_bytes, fs);
        }
        return Ok(LockInspection {
            kind: InspectionKind::Valid,
            dev: dir_st.dev,
            ino: dir_st.ino,
            mtime: dir_st.mtime_s,
            record: Some(record),
            owner_file: Some(entry),
            detail: String::new(),
            uid: dir_st.uid,
            gid: dir_st.gid,
        });
    }

    let msg = if last_detail.is_empty() {
        String::from("lock directory changed repeatedly during inspection")
    } else {
        last_detail
    };
    Ok(make_io_err(&dir_st, msg))
}

// ---- Cross-User Helpers & Timeout Diagnostics ----

fn with_cross_user_hint(err: io::Error, action: &str) -> LockError {
    let msg = format!("{err} ({action}; {CROSS_USER_HINT})");
    LockError::io_with_message(err, msg)
}

fn is_transient_denial(err: &io::Error) -> bool {
    is_permission_error(err) || is_ebusy_error(err)
}

fn is_other_users_lock(insp: &LockInspection, own_uid: Option<u32>) -> bool {
    matches!((own_uid, insp.uid), (Some(own), Some(other)) if other != own)
}

pub(crate) fn locktmp_shuts_out_holder(
    lock_path: &Path,
    insp: &LockInspection,
    fs: &dyn FsOps,
) -> bool {
    let Some(holder_uid) = insp.uid else {
        return false;
    };
    if holder_uid == 0 {
        return false;
    }
    let locktmp = protocol::locktmp_dir(lock_path);
    let Ok(st) = fs.lstat(&locktmp) else {
        return false;
    };
    if st.uid == Some(holder_uid) {
        return false;
    }
    let group_wx = 0o030u32; // S_IWGRP | S_IXGRP
    if (st.mode & group_wx) == group_wx && insp.gid.is_some() && st.gid == insp.gid {
        return false;
    }
    let other_wx = 0o003u32; // S_IWOTH | S_IXOTH
    if (st.mode & other_wx) == other_wx {
        return false;
    }
    let xattrs = fs.list_xattr_names(&locktmp);
    !xattrs
        .iter()
        .any(|attr| ACL_XATTR_NAMES.contains(&attr.as_str()))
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
        InspectionKind::Absent | InspectionKind::Empty | InspectionKind::Unread => {
            TimeoutVerdict::Contended
        }
        InspectionKind::Valid => {
            let (Some(token), Some(owner)) = (insp.token(), insp.owner()) else {
                return TimeoutVerdict::Unknown;
            };
            match liveness.probe_owner_liveness(owner, Some(lock_path), Some(token)) {
                None => TimeoutVerdict::Unknown,
                Some(false) => TimeoutVerdict::Dead,
                Some(true) => match liveness.pid_identity(owner) {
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
                },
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
    timeout: f64,
    insp: &LockInspection,
    now_s: f64,
    verdict: TimeoutVerdict,
    reclaim_dead: bool,
    reclaim_denied: bool,
    last_denied: Option<&io::Error>,
    stage_error: Option<&io::Error>,
    liveness: &dyn LivenessOps,
    platform: PlatformOs,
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
                String::from(
                    "a newer version of xflock may hold this lock: do not remove it; use the same \
                     version in every process that shares the lock",
                )
            } else {
                format!(
                    "this is not a valid {LOCK_FORMAT_VERSION} lock: check that this is the path \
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
                    protocol::escape_diagnostic_str(&o.host, 255),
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
                TimeoutVerdict::Dead if reclaim_denied => format!(
                    "the holder is not running, but this process may not reclaim its lock \
                     (permission denied; {CROSS_USER_HINT}): once you have confirmed that, \
                     release the lock as a user who may replace it, with {release}"
                ),
                TimeoutVerdict::Dead => format!(
                    "the holder is not running, but its lock was not reclaimed before the timeout: \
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
                protocol::locktmp_dir(lock_path).display()
            );
            let a = String::from(
                "other processes may be removing that directory at the same time, or this machine \
                 may see an outdated copy of it on a network drive: retry, or pass a longer timeout",
            );
            (d, a)
        }
        _ => (
            String::from("contended by another process"),
            String::from("retry, or pass a longer timeout"),
        ),
    };

    let mut message = format!(
        "could not acquire lock {} within {timeout}s ({detail}); {action}",
        lock_path.display()
    );
    if let Some(denied) = last_denied {
        if platform == PlatformOs::Win32 && is_permission_error(denied) {
            use std::fmt::Write as _;
            let _ = write!(message, "; transient permission error: {denied}");
        } else {
            use std::fmt::Write as _;
            let _ = write!(
                message,
                "; the last attempt to publish the lock was refused with {denied}, which was \
                 treated as contention because the lock belongs to this user"
            );
        }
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
        InspectionKind::Absent | InspectionKind::Empty => Ok(false),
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
        InspectionKind::Valid | InspectionKind::Unread => Ok(insp.token() == Some(token)),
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
        let st_lt = match lstat_dir_or_recheck_smb(fs, clock, locktmp) {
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
        if st_lt.is_symlink_or_reparse || !st_lt.is_dir {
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

fn finalize_lock_dir_after_retire(
    path: &Path,
    token: &str,
    effective_deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<(), LockError> {
    let Ok(st) = fs.lstat(path) else {
        return Ok(());
    };
    if st.is_symlink_or_reparse || !st.is_dir {
        return Ok(());
    }
    let rmdir_res = if fs.platform_os() == PlatformOs::Win32 {
        let dl = effective_deadline.min(clock.monotonic_s() + 0.1);
        retry_win_permission(fs, clock, Some(dl), || fs.rmdir(path))
    } else {
        fs.rmdir(path)
    };
    let err = match rmdir_res {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => e,
    };
    if !is_not_empty_error(&err) {
        return Ok(());
    }
    let Ok(entries) = fs.listdir(path) else {
        return Ok(());
    };
    if entries.is_empty() {
        let _ = fs.rmdir(path);
        return Ok(());
    }
    let foreign: Vec<String> = entries
        .into_iter()
        .filter(|name| !is_linux_smb_silly_rename(fs, name, path))
        .collect();
    if foreign.is_empty() {
        for _ in 0..5 {
            let remaining = effective_deadline - clock.monotonic_s();
            if remaining <= 0.0 {
                return Ok(());
            }
            fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
            match fs.rmdir(path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(_) => {}
            }
        }
        return Ok(());
    }
    if foreign
        .iter()
        .any(|name| protocol::match_owner_file(name).is_some())
    {
        // A successor legitimately acquired `<lock>` right after our retirement.
        return Ok(());
    }
    let mut shown = foreign;
    shown.sort();
    let mut listed = shown
        .iter()
        .take(10)
        .map(|n| format!("{n:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    if shown.len() > 10 {
        use std::fmt::Write as _;
        let _ = write!(listed, " (+{} more)", shown.len() - 10);
    }
    let message = format!(
        "released lock {} (retired {}), but could not remove {} \
         because unexpected foreign entries remain: {listed}",
        path.display(),
        protocol::owner_filename(token),
        path.display()
    );
    Err(LockError::ForeignEntriesLeftover {
        lock_path: path.to_path_buf(),
        token: token.to_owned(),
        entries: shown,
        source: err,
        message,
    })
}

fn retire_via_direct_unlink<F>(
    path: &Path,
    token: &str,
    effective_deadline: f64,
    mut has_receipt: F,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError>
where
    F: FnMut() -> bool,
{
    let target = path.join(protocol::owner_filename(token));
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let mut smb_unlink_eio_attempted = false;
    let mut absence_rechecks = 0usize;

    loop {
        let mut unlink_started = false;
        let step_res = (|| -> io::Result<()> {
            require_real_dir(
                fs,
                clock,
                path,
                &format!(
                    "refusing to release lock path {}: not a directory",
                    path.display()
                ),
            )?;
            unlink_started = true;
            retry_win_permission(fs, clock, Some(effective_deadline), || fs.unlink(&target))
        })();

        match step_res {
            Ok(()) => break,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if smb_unlink_eio_attempted {
                    break;
                }
                if has_receipt() {
                    break;
                }
                if absence_rechecks < LOSS_RECHECKS {
                    absence_rechecks += 1;
                    drop_stale_dir_cache(fs, parent, &[path]);
                    continue;
                }
                return Ok(false);
            }
            Err(err) => {
                let is_smb_eio = is_linux_smb_transient_error(fs, &err, path);
                let is_smb_enotdir =
                    unlink_started && is_enotdir_error(&err) && fs.is_linux_smb_filesystem(path);
                if is_smb_eio || is_smb_enotdir {
                    if unlink_started && is_smb_eio {
                        smb_unlink_eio_attempted = true;
                    }
                    let remaining = effective_deadline - clock.monotonic_s();
                    if remaining > 0.0 {
                        revalidate_parent_dir(fs, parent);
                        fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
                        continue;
                    }
                    if smb_unlink_eio_attempted {
                        revalidate_parent_dir(fs, path);
                        if fs
                            .lstat(&target)
                            .is_err_and(|e| e.kind() == ErrorKind::NotFound)
                        {
                            break;
                        }
                    }
                }
                if is_enotdir_error(&err) && !unlink_started {
                    return Err(LockError::not_a_directory(
                        path.to_path_buf(),
                        err.to_string(),
                    ));
                }
                return Err(LockError::io(err));
            }
        }
    }

    finalize_lock_dir_after_retire(path, token, effective_deadline, fs, clock)?;
    try_remove_empty_locktmp(path, fs);
    Ok(true)
}

struct CleanupLocktmp<'a> {
    path: &'a Path,
    fs: &'a dyn FsOps,
}

impl Drop for CleanupLocktmp<'_> {
    fn drop(&mut self) {
        try_remove_empty_locktmp(self.path, self.fs);
    }
}

pub(crate) fn retire_lock(
    path: &Path,
    token: &str,
    retry_deadline: Option<f64>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    with_serialized_in_process_release(fs, path, || {
        let now_mono = clock.monotonic_s();
        let cap = now_mono + fs::WIN_RETRY_S;
        let mut effective_deadline = retry_deadline.map_or(cap, |dl| cap.min(dl));
        let owner_name = protocol::owner_filename(token);
        let attempt_id = new_lock_token(fs, clock).map_err(LockError::io)?;
        let retire_name = format!("retire-{attempt_id}.json");
        let mut locktmp = protocol::locktmp_dir(path);
        let parent = path.parent().unwrap_or_else(|| Path::new(""));
        let platform = fs.platform_os();

        let mut vanish_retries = 0usize;
        let mut smb_rename_eio_retries = 0usize;
        let mut rename_tried = false;
        let mut touched = false;
        let mut loss_rechecks = 0usize;

        let confirm_loss = |rechecks: &mut usize| -> bool {
            if *rechecks >= LOSS_RECHECKS {
                return true;
            }
            *rechecks += 1;
            drop_stale_dir_cache(fs, parent, &[path]);
            false
        };

        let check_has_receipt = |tried: bool, lt: &Path| -> bool {
            if !tried {
                return false;
            }
            revalidate_parent_dir(fs, lt);
            verify_retire_receipt(lt, &retire_name, token, fs, clock)
        };

        let _cleanup_guard = CleanupLocktmp { path, fs };

        loop {
            let insp = match retry_win_permission(fs, clock, Some(effective_deadline), || {
                inspect_lock_path(path, true, Some(token), None, fs, clock)
            }) {
                Ok(i) => i,
                Err(err) => {
                    if is_linux_smb_transient_error(fs, &err, path) {
                        let remaining = effective_deadline - clock.monotonic_s();
                        if remaining > 0.0 {
                            revalidate_parent_dir(fs, parent);
                            fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
                            continue;
                        }
                    }
                    return Err(LockError::io(err));
                }
            };

            if !check_release_inspection(path, &insp, token)? {
                if check_has_receipt(rename_tried, &locktmp) {
                    break;
                }
                if !confirm_loss(&mut loss_rechecks) {
                    continue;
                }
                return Ok(false);
            }

            if !touched {
                touch_owner_file_best_effort(fs, path, &owner_name);
                touched = true;
            }

            match retry_win_permission(fs, clock, Some(effective_deadline), || {
                require_real_dir(
                    fs,
                    clock,
                    path,
                    &format!(
                        "refusing to release lock path {}: not a directory",
                        path.display()
                    ),
                )
            }) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    if check_has_receipt(rename_tried, &locktmp) {
                        break;
                    }
                    if !confirm_loss(&mut loss_rechecks) {
                        continue;
                    }
                    return Ok(false);
                }
                Err(err) if is_enotdir_error(&err) => {
                    return Err(LockError::not_a_directory(
                        path.to_path_buf(),
                        err.to_string(),
                    ));
                }
                Err(err) => {
                    if is_linux_smb_transient_error(fs, &err, path) {
                        let remaining = effective_deadline - clock.monotonic_s();
                        if remaining > 0.0 {
                            revalidate_parent_dir(fs, parent);
                            fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
                            continue;
                        }
                    }
                    return Err(LockError::io(err));
                }
            }

            match ensure_locktmp_dir(path, None, fs, clock) {
                Ok(lt) => locktmp = lt,
                Err(LockError::Io { source, .. }) => {
                    if is_space_exhausted_errno(&source) || is_estale_error(&source) {
                        let lt_ref = locktmp.clone();
                        let released = retire_via_direct_unlink(
                            path,
                            token,
                            effective_deadline,
                            || check_has_receipt(rename_tried, &lt_ref),
                            fs,
                            clock,
                        )?;
                        if released && rename_tried {
                            unlink_retire_receipt(&locktmp, &retire_name, fs, clock);
                        }
                        return Ok(released);
                    }
                    let is_smb_eio = is_linux_smb_transient_error(fs, &source, path);
                    if (is_transient_denial(&source) || is_smb_eio)
                        && clock.monotonic_s() < effective_deadline
                    {
                        if is_smb_eio {
                            revalidate_parent_dir(fs, parent);
                        } else {
                            try_remove_empty_locktmp(path, fs);
                        }
                        let rem = (effective_deadline - clock.monotonic_s()).max(0.0);
                        fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(rem));
                        continue;
                    }
                    if is_locktmp_fallback_errno(&source) {
                        let lt_ref = locktmp.clone();
                        let released = retire_via_direct_unlink(
                            path,
                            token,
                            effective_deadline,
                            || check_has_receipt(rename_tried, &lt_ref),
                            fs,
                            clock,
                        )?;
                        if released && rename_tried {
                            unlink_retire_receipt(&locktmp, &retire_name, fs, clock);
                        }
                        return Ok(released);
                    }
                    return Err(LockError::io(source));
                }
                Err(err) => return Err(err),
            }

            rename_tried = true;
            match fs.rename_file_for_retire(&path.join(&owner_name), &locktmp.join(&retire_name)) {
                Ok(()) => break,
                Err(err) => {
                    // No errno proves that the rename did not run, but this attempt's receipt
                    // proves that it did, so look for that before anything else. A failed rename
                    // also makes an NFS client cache our owner file as missing, so refresh <lock>
                    // as well as `.locktmp` before looking.
                    drop_stale_dir_cache(fs, parent, &[&locktmp, path]);
                    if verify_retire_receipt(&locktmp, &retire_name, token, fs, clock) {
                        break;
                    }
                    if is_space_exhausted_errno(&err) {
                        let lt_ref = locktmp.clone();
                        let released = retire_via_direct_unlink(
                            path,
                            token,
                            effective_deadline,
                            || check_has_receipt(rename_tried, &lt_ref),
                            fs,
                            clock,
                        )?;
                        if released && rename_tried {
                            unlink_retire_receipt(&locktmp, &retire_name, fs, clock);
                        }
                        return Ok(released);
                    }

                    let is_smb_eio = is_linux_smb_transient_error(fs, &err, path);
                    let is_smb_enotdir = is_enotdir_error(&err) && fs.is_linux_smb_filesystem(path);
                    if is_transient_denial(&err) || is_smb_eio || is_smb_enotdir {
                        if is_smb_eio || is_smb_enotdir {
                            revalidate_parent_dir(fs, &locktmp);
                            if verify_retire_receipt(&locktmp, &retire_name, token, fs, clock) {
                                break;
                            }
                        }
                        if is_smb_eio {
                            // Never unlink in place on Linux SMB EIO: leaked handles keep deletes
                            // pending inside `<lock>` and wedge it; retry rename across the 60s window.
                            if smb_rename_eio_retries == 0 {
                                let smb_cap = now_mono + SMB_LEAKED_HANDLE_WAIT_S;
                                effective_deadline =
                                    retry_deadline.map_or(smb_cap, |dl| smb_cap.min(dl));
                            }
                            smb_rename_eio_retries += 1;
                            revalidate_parent_dir(fs, parent);
                        } else if is_smb_enotdir {
                            revalidate_parent_dir(fs, parent);
                        } else if !(platform == PlatformOs::Win32
                            && err.raw_os_error() == Some(fs::WIN_ERROR_SHARING_VIOLATION))
                        {
                            try_remove_empty_locktmp(path, fs);
                        }
                        if platform != PlatformOs::Win32
                            && is_locktmp_fallback_errno(&err)
                            && fs.lstat(&locktmp).is_ok()
                            && !fs.access_wx(&locktmp)
                        {
                            let lt_ref = locktmp.clone();
                            let released = retire_via_direct_unlink(
                                path,
                                token,
                                effective_deadline,
                                || check_has_receipt(rename_tried, &lt_ref),
                                fs,
                                clock,
                            )?;
                            if released && rename_tried {
                                unlink_retire_receipt(&locktmp, &retire_name, fs, clock);
                            }
                            return Ok(released);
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

                    if is_locktmp_race_error(&err)
                        || (platform == PlatformOs::Win32 && err.kind() == ErrorKind::AlreadyExists)
                    {
                        if vanish_retries == 0 {
                            forget_smb_record(path, token);
                        }
                        let fresh = inspect_lock_path(path, true, Some(token), None, fs, clock)
                            .map_err(LockError::io)?;
                        if check_release_inspection(path, &fresh, token)? {
                            vanish_retries += 1;
                            revalidate_parent_dir(fs, parent);
                            if vanish_retries >= LOCKTMP_RACE_RETRIES
                                && clock.monotonic_s() >= effective_deadline
                            {
                                return Err(LockError::io_with_message(
                                    err,
                                    format!(
                                        "lock administration directory {} vanished during release; \
                                         lock {} is still held (retry the release)",
                                        locktmp.display(),
                                        path.display()
                                    ),
                                ));
                            }
                            if vanish_retries > SMB_PHANTOM_AFTER_RETRIES {
                                replace_phantom_locktmp(path, fs, clock);
                            }
                            locktmp_retry_backoff(vanish_retries - 1, clock);
                            continue;
                        }
                        if !confirm_loss(&mut loss_rechecks) {
                            continue;
                        }
                        return Ok(false);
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
        unlink_retire_receipt(&locktmp, &retire_name, fs, clock);
        try_remove_empty_locktmp(path, fs);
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
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    let fs: &dyn FsOps = &EintrRetry(fs);
    match retire_lock(path, token, retry_deadline, fs, clock) {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReclaimOutcome {
    Reclaimed,
    Failed,
    Denied,
}

fn reclaim_dead_lock(
    lock_path: &Path,
    inspection: &LockInspection,
    own_uid: Option<u32>,
    deadline: Option<f64>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> ReclaimOutcome {
    let Some(token) = inspection.token() else {
        return ReclaimOutcome::Failed;
    };
    if fs.platform_os() != PlatformOs::Win32
        && own_uid != Some(0)
        && fs.parent_is_sticky(lock_path)
        && (is_other_users_lock(inspection, own_uid)
            || (own_uid.is_some() && fs.linux_overflow_uid() == own_uid))
    {
        return ReclaimOutcome::Denied;
    }
    match retire_lock(lock_path, token, deadline, fs, clock) {
        Ok(true) => ReclaimOutcome::Reclaimed,
        Ok(false) => match inspect_lock_path(lock_path, false, None, None, fs, clock) {
            Ok(cur) if matches!(cur.kind, InspectionKind::Absent | InspectionKind::Empty) => {
                ReclaimOutcome::Reclaimed
            }
            _ => ReclaimOutcome::Failed,
        },
        Err(LockError::Io { source, .. })
            if fs.platform_os() != PlatformOs::Win32
                && is_transient_denial(&source)
                && is_other_users_lock(inspection, own_uid) =>
        {
            ReclaimOutcome::Denied
        }
        Err(_) => ReclaimOutcome::Failed,
    }
}

// ---- Acquisition Helpers & Core State Machine ----

fn reconcile_lost_rename(
    path: &Path,
    token: &str,
    stage_stat: &StatInfo,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<Option<LockInspection>, LockError> {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let mut last_detail = String::new();
    for attempt in 0..RECONCILE_ATTEMPTS {
        revalidate_parent_dir(fs, parent);
        let insp = inspect_lock_path(path, true, None, None, fs, clock).map_err(LockError::io)?;
        let same_inode = stage_stat.ino != 0
            && insp.ino != 0
            && (insp.dev, insp.ino) == (stage_stat.dev, stage_stat.ino);
        if insp.kind == InspectionKind::Valid {
            return Ok((insp.token() == Some(token)).then_some(insp));
        }
        if !matches!(
            insp.kind,
            InspectionKind::Unexpected | InspectionKind::IoError
        ) || !same_inode
        {
            return Ok(None);
        }
        last_detail = insp.detail;
        if attempt + 1 < RECONCILE_ATTEMPTS {
            clock.sleep(Duration::from_secs_f64(RECONCILE_POLL_S));
        }
    }
    let detail = if last_detail.is_empty() {
        String::from("its record is unreadable")
    } else {
        last_detail
    };
    Err(LockError::io(io::Error::other(format!(
        "could not confirm whether lock {} was acquired: the lock path holds the staged \
         directory, but {detail}",
        path.display()
    ))))
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "Direct 1-to-1 port of Python _AcquireState protocol flags"
)]
struct AcquireState {
    path: PathBuf,
    timeout: f64,
    poll_interval: f64,
    reclaim_dead: bool,
    fsync: bool,
    retention_s: f64,
    deadline: f64,
    token: String,
    stage_dir: Option<PathBuf>,
    stage_stat: Option<StatInfo>,
    stage_consumed: bool,
    /// False means that a failed acquire asks its stage directory whether the rename ran.
    rename_attempted: bool,
    unsettled_tokens: Vec<String>,
    post_deadline_reclaim_retries: usize,
    post_deadline_empty_retries: usize,
    last_refresh_mono: f64,
    last_denied: Option<io::Error>,
    stage_error: Option<io::Error>,
    denied_while_absent: bool,
    smb_denied_since: Option<f64>,
    retried_after_absent: bool,
    retried_after_empty: bool,
    rename_enoent_retries: usize,
    restage_retries: usize,
    reclaim_denied_token: Option<String>,
    on_linux_smb: Option<bool>,
    smb_holder: Option<String>,
    smb_holder_seen_mono: f64,
}

impl AcquireState {
    fn new(path: PathBuf, options: &LockOptions, clock: &dyn ClockOps) -> Self {
        let timeout = options.timeout.as_secs_f64();
        let now = clock.monotonic_s();
        Self {
            path,
            timeout,
            poll_interval: options.poll_interval.as_secs_f64(),
            reclaim_dead: options.reclaim_dead,
            fsync: options.fsync,
            retention_s: SIDECAR_RETENTION_S.max(timeout + SIDECAR_RETENTION_S),
            deadline: now + timeout,
            token: String::new(),
            stage_dir: None,
            stage_stat: None,
            stage_consumed: false,
            rename_attempted: false,
            unsettled_tokens: Vec::new(),
            post_deadline_reclaim_retries: 0,
            post_deadline_empty_retries: 0,
            last_refresh_mono: now,
            last_denied: None,
            stage_error: None,
            denied_while_absent: false,
            smb_denied_since: None,
            retried_after_absent: false,
            retried_after_empty: false,
            rename_enoent_retries: 0,
            restage_retries: 0,
            reclaim_denied_token: None,
            on_linux_smb: None,
            smb_holder: None,
            smb_holder_seen_mono: 0.0,
        }
    }
}

fn stage_for_acquire(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<Option<(String, PathBuf, StatInfo)>, LockError> {
    let stage_token = new_lock_token(fs, clock).map_err(LockError::io)?;
    match prepare_stage_dir(
        &state.path,
        &stage_token,
        state.fsync,
        Some(state.deadline),
        fs,
        liveness,
        clock,
    ) {
        Ok(StageOutcome::Ready(dir, st)) => {
            state.stage_error = None;
            Ok(Some((stage_token, dir, st)))
        }
        Ok(StageOutcome::Vanished(err)) => {
            if !parent_is_dir(fs, &state.path)? {
                return Err(LockError::io(err));
            }
            state.stage_error = Some(err);
            Ok(None)
        }
        Err(LockError::Io { source, .. })
            if is_permission_error(&source) && fs.platform_os() != PlatformOs::Win32 =>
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
    state.stage_stat = None;
}

fn ensure_fresh_stage(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    if state.stage_dir.is_none() || state.stage_stat.is_none() {
        let Some((tok, dir, st)) = stage_for_acquire(state, fs, liveness, clock)? else {
            return Ok(false);
        };
        state.token = tok;
        state.stage_dir = Some(dir);
        state.stage_stat = Some(st);
        state.last_refresh_mono = clock.monotonic_s();
        return Ok(true);
    }
    let now = clock.monotonic_s();
    if (now - state.last_refresh_mono) >= STAGE_REFRESH_INTERVAL_S {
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
    insp_opt: Option<LockInspection>,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> LockError {
    let insp = insp_opt.unwrap_or_else(|| {
        inspect_lock_path(&state.path, false, None, None, fs, clock).unwrap_or_else(|e| {
            LockInspection {
                kind: InspectionKind::IoError,
                detail: e.to_string(),
                ..LockInspection::absent()
            }
        })
    });
    let verdict = judge_holder_at_timeout(&insp, &state.path, liveness);
    let reclaim_denied =
        insp.token().is_some() && insp.token() == state.reclaim_denied_token.as_deref();
    let message = format_timeout_message(
        &state.path,
        state.timeout,
        &insp,
        clock.wall_time_s(),
        verdict,
        state.reclaim_dead,
        reclaim_denied,
        state.last_denied.as_ref(),
        state.stage_error.as_ref(),
        liveness,
        fs.platform_os(),
    );
    LockError::Timeout {
        lock_path: state.path.clone(),
        holder_token: (insp.kind == InspectionKind::Valid)
            .then(|| insp.token().map(str::to_owned))
            .flatten(),
        holder_state: verdict.holder_state(),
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
    let _ = touch_dir_nofollow(fs, &state.path);
    let _ = maybe_prune_expired_sidecars(state, fs, clock);
    try_remove_empty_locktmp(&state.path, fs);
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
    let parent = state.path.parent().unwrap_or_else(|| Path::new(""));
    let mut insp = inspect_lock_path(&state.path, false, None, None, fs, clock)
        .unwrap_or_else(|_| LockInspection::absent());
    for attempt in 0..=LOSS_RECHECKS {
        if attempt > 0 {
            drop_stale_dir_cache(fs, parent, &[&state.path]);
            insp = inspect_lock_path(&state.path, false, None, None, fs, clock)
                .unwrap_or_else(|_| LockInspection::absent());
        }
        if let Some(tok) = insp.token() {
            if state.unsettled_tokens.iter().any(|u| u == tok) {
                return Some(tok.to_owned());
            }
        }
        if insp.kind == InspectionKind::Valid {
            return None;
        }
    }
    if matches!(insp.kind, InspectionKind::Absent | InspectionKind::Empty) {
        None
    } else {
        state.unsettled_tokens.last().cloned()
    }
}

fn rollback_token(
    path: &Path,
    token: &str,
    give_up_at: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> (bool, Option<String>) {
    let mut last_err: Option<LockError> = None;
    for attempt in 0..RECONCILE_ATTEMPTS {
        match release_checked_with_ops(path, token, Some(give_up_at), fs, clock) {
            Ok(released) => return (released, None),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < RECONCILE_ATTEMPTS {
                    clock.sleep(Duration::from_secs_f64(RECONCILE_POLL_S));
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
        | LockError::Io { message, .. } => message,
    };
    target.push_str("; ");
    target.push_str(note);
}

/// Whether `stage-<token>` is still in `.locktmp`, which proves that no rename has published it.
///
/// Both calls set a timestamp, so that a network client asks the server instead of its cache: the
/// change to `.locktmp` makes an NFS client look the stage up again, and an SMB client sends the
/// change to the stage by path. If one of them fails, nothing is proven.
fn stage_is_still_staged(state: &AcquireState, fs: &dyn FsOps) -> bool {
    state.stage_dir.as_deref().is_some_and(|stage_dir| {
        touch_dir_nofollow(fs, &protocol::locktmp_dir(&state.path))
            && touch_dir_nofollow(fs, stage_dir)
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
    if state.stage_stat.is_some() && (state.rename_attempted || !stage_is_still_staged(state, fs)) {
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

fn inspect_as_waiter(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> LockInspection {
    let on_smb = *state
        .on_linux_smb
        .get_or_insert_with(|| fs.is_linux_smb_filesystem(&state.path));

    if !on_smb {
        return inspect_lock_path(&state.path, false, None, None, fs, clock).unwrap_or_else(|e| {
            LockInspection {
                kind: InspectionKind::IoError,
                detail: e.to_string(),
                ..LockInspection::absent()
            }
        });
    }

    let path = &state.path;
    let own_token = state.token.as_str();
    let unsettled = state.unsettled_tokens.as_slice();
    let timeout = state.timeout;
    let deadline = state.deadline;
    let smb_holder = &mut state.smb_holder;
    let smb_seen = &mut state.smb_holder_seen_mono;

    let mut defer_fn = |tok: &str| -> bool {
        if tok == own_token || unsettled.iter().any(|u| u == tok) || timeout < SMB_READ_DELAY_S {
            return false;
        }
        let now = clock.monotonic_s();
        if smb_holder.as_deref() != Some(tok) {
            *smb_holder = Some(tok.to_owned());
            *smb_seen = now;
        }
        now < (*smb_seen + SMB_READ_DELAY_S).min(deadline)
    };

    inspect_lock_path(path, false, None, Some(&mut defer_fn), fs, clock).unwrap_or_else(|e| {
        LockInspection {
            kind: InspectionKind::IoError,
            detail: e.to_string(),
            ..LockInspection::absent()
        }
    })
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
    true
}

fn path_is_symlink(fs: &dyn FsOps, path: &Path) -> bool {
    fs.lstat(path).is_ok_and(|st| st.is_symlink_or_reparse)
}

fn recheck_smb_not_a_dir(
    state: &mut AcquireState,
    mut insp: LockInspection,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> LockInspection {
    if insp.kind != InspectionKind::NotADir
        || !fs.is_linux_smb_filesystem(&state.path)
        || path_is_symlink(fs, &state.path)
    {
        return insp;
    }
    let parent = state
        .path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    let give_up = state
        .deadline
        .min(clock.monotonic_s() + SMB_NOT_A_DIR_RECHECK_S);
    while insp.kind == InspectionKind::NotADir && !path_is_symlink(fs, &state.path) {
        let remaining = give_up - clock.monotonic_s();
        if remaining <= 0.0 {
            break;
        }
        fs::sleep_positive_secs(clock, (5.0 * fs::WIN_RETRY_POLL_S).min(remaining));
        revalidate_parent_dir(fs, &parent);
        insp = inspect_as_waiter(state, fs, clock);
    }
    if insp.kind == InspectionKind::NotADir
        && !path_is_symlink(fs, &state.path)
        && (give_up - state.deadline).abs() < f64::EPSILON
    {
        return LockInspection {
            kind: InspectionKind::IoError,
            detail: format!(
                "{}, but an SMB mount can say so wrongly for up to {SMB_NOT_A_DIR_RECHECK_S} s, \
                 and the timeout ended before that",
                insp.detail
            ),
            ..LockInspection::absent()
        };
    }
    insp
}

enum CommitOutcome {
    Committed,
    Contended(Option<LockInspection>),
    Restage,
    RetryNow,
    WinAbsentSleep(LockInspection),
}

fn try_commit_stage(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<CommitOutcome, LockError> {
    let stage_dir = state
        .stage_dir
        .clone()
        .expect("stage_dir present before commit");
    let stage_stat = state.stage_stat.expect("stage_stat present before commit");
    let parent = state
        .path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    let locktmp = protocol::locktmp_dir(&state.path);
    let platform = fs.platform_os();

    state.rename_attempted = true;
    match fs.rename(&stage_dir, &state.path) {
        Ok(()) => Ok(CommitOutcome::Committed),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            drop_stale_dir_cache(fs, &parent, &[&locktmp]);
            if !parent_is_dir(fs, &state.path)? {
                return Err(LockError::io(err));
            }
            if reconcile_lost_rename(&state.path, &state.token, &stage_stat, fs, clock)?.is_some() {
                return Ok(CommitOutcome::Committed);
            }
            if fs.lstat(&stage_dir).is_err() {
                abandon_vanished_stage(state);
                return Ok(CommitOutcome::Restage);
            }
            if state.rename_enoent_retries < 3 {
                state.rename_enoent_retries += 1;
                state.rename_attempted = false;
                if state.rename_enoent_retries > 1 {
                    clock.sleep(Duration::from_secs_f64(fs::WIN_RETRY_POLL_S));
                }
                return Ok(CommitOutcome::RetryNow);
            }
            state.rename_attempted = false;
            Err(LockError::io(err))
        }
        Err(err) if is_enotdir_error(&err) => {
            if fs.is_linux_smb_filesystem(&state.path) {
                revalidate_parent_dir(fs, &parent);
                let raw_insp = inspect_as_waiter(state, fs, clock);
                let insp = recheck_smb_not_a_dir(state, raw_insp, fs, clock);
                if is_own_committed_inspection(state, &insp, fs, clock) {
                    state.rename_attempted = true;
                    return Ok(CommitOutcome::Committed);
                }
                if insp.kind != InspectionKind::NotADir {
                    state.rename_attempted = false;
                    state.last_denied = Some(err);
                    return Ok(CommitOutcome::Contended(Some(insp)));
                }
            }
            if fs.lstat(&stage_dir).is_ok() {
                state.rename_attempted = false;
            }
            Err(LockError::not_a_directory(
                state.path.clone(),
                err.to_string(),
            ))
        }
        Err(err) => {
            if is_not_empty_error(&err) {
                state.rename_attempted = false;
                return Ok(CommitOutcome::Contended(None));
            }
            if is_permission_error(&err) && platform == PlatformOs::Win32 {
                let win_insp = inspect_as_waiter(state, fs, clock);
                if is_own_committed_inspection(state, &win_insp, fs, clock) {
                    return Ok(CommitOutcome::Committed);
                }
                state.rename_attempted = false;
                if win_insp.kind == InspectionKind::NotADir {
                    return Err(LockError::not_a_directory(
                        state.path.clone(),
                        format!("{}: {}", win_insp.detail, state.path.display()),
                    ));
                }
                state.last_denied = Some(err);
                if win_insp.kind == InspectionKind::Absent {
                    return Ok(CommitOutcome::WinAbsentSleep(win_insp));
                }
                return Ok(CommitOutcome::Contended(Some(win_insp)));
            }
            let is_smb_eio = is_linux_smb_transient_error(fs, &err, &state.path);
            if is_transient_denial(&err) || is_smb_eio {
                if is_smb_eio {
                    revalidate_parent_dir(fs, &parent);
                }
                let insp = inspect_as_waiter(state, fs, clock);
                if is_own_committed_inspection(state, &insp, fs, clock) {
                    return Ok(CommitOutcome::Committed);
                }
                state.rename_attempted = false;
                if insp.kind == InspectionKind::Absent {
                    if !is_permission_error(&err) {
                        state.last_denied = Some(err);
                        return Ok(CommitOutcome::Contended(Some(insp)));
                    }
                    if fs.is_linux_smb_filesystem(&state.path) {
                        let now = clock.monotonic_s();
                        let since = *state.smb_denied_since.get_or_insert(now);
                        if now - since < SMB_DENIED_GRACE_S {
                            state.last_denied = Some(err);
                            return Ok(CommitOutcome::Contended(Some(insp)));
                        }
                        return Err(with_cross_user_hint(
                            err,
                            &format!("cannot publish lock {}", state.path.display()),
                        ));
                    }
                    if state.denied_while_absent {
                        return Err(with_cross_user_hint(
                            err,
                            &format!("cannot publish lock {}", state.path.display()),
                        ));
                    }
                    state.denied_while_absent = true;
                    return Ok(CommitOutcome::RetryNow);
                }
                if is_permission_error(&err) && is_other_users_lock(&insp, stage_stat.uid) {
                    let uid = insp.uid.unwrap_or(0);
                    return Err(with_cross_user_hint(
                        err,
                        &format!(
                            "cannot publish lock {}: it belongs to uid {uid}",
                            state.path.display()
                        ),
                    ));
                }
                state.last_denied = Some(err);
                return Ok(CommitOutcome::Contended(Some(insp)));
            }
            // Leave rename_attempted = true so outer cleanup reconciles ambiguous errors (EIO).
            Err(LockError::io(err))
        }
    }
}

enum ContentionAction {
    Committed,
    RetryNow,
    Sleep(Box<LockInspection>),
}

fn handle_contention(
    state: &mut AcquireState,
    insp_opt: Option<LockInspection>,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<ContentionAction, LockError> {
    let stage_stat = state.stage_stat.expect("stage_stat present in contention");
    let parent = state
        .path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    state.denied_while_absent = false;
    state.rename_enoent_retries = 0;
    state.restage_retries = 0;

    let raw_insp = insp_opt.unwrap_or_else(|| inspect_as_waiter(state, fs, clock));
    let insp = recheck_smb_not_a_dir(state, raw_insp, fs, clock);

    if is_own_committed_inspection(state, &insp, fs, clock) {
        state.rename_attempted = true;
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
            return Err(build_timeout_error(state, Some(insp), fs, liveness, clock));
        }
        if !state.retried_after_absent {
            state.retried_after_absent = true;
            return Ok(ContentionAction::RetryNow);
        }
        drop_stale_dir_cache(fs, &parent, &[&state.path]);
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    state.retried_after_absent = false;
    state.smb_denied_since = None;

    if insp.kind == InspectionKind::Empty {
        let removed = try_rmdir_empty_lock(&state.path, None, fs, clock);
        if !removed {
            state.retried_after_empty = false;
            drop_stale_dir_cache(fs, &parent, &[&state.path]);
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

    if fs.platform_os() != PlatformOs::Win32
        && insp.kind == InspectionKind::Valid
        && is_other_users_lock(&insp, stage_stat.uid)
        && locktmp_shuts_out_holder(&state.path, &insp, fs)
    {
        let uid = insp.uid.unwrap_or(0);
        let err = io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "cannot wait for lock {}: it belongs to uid {uid}, who could not release it while \
                 this process waits ({CROSS_USER_HINT})",
                state.path.display()
            ),
        );
        return Err(LockError::io(err));
    }

    if insp.kind == InspectionKind::Unread {
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    if insp.kind == InspectionKind::IoError {
        drop_stale_dir_cache(fs, &parent, &[&state.path]);
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    if insp.kind == InspectionKind::Unexpected {
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    if state.reclaim_dead {
        if let Some(owner) = insp.owner() {
            if liveness.probe_owner_liveness(owner, Some(&state.path), insp.token()) == Some(false)
            {
                let outcome = reclaim_dead_lock(
                    &state.path,
                    &insp,
                    stage_stat.uid,
                    Some(state.deadline),
                    fs,
                    clock,
                );
                match outcome {
                    ReclaimOutcome::Denied => {
                        state.reclaim_denied_token = insp.token().map(str::to_owned);
                    }
                    ReclaimOutcome::Reclaimed => {
                        if clock.monotonic_s() < state.deadline {
                            return Ok(ContentionAction::RetryNow);
                        }
                        if state.post_deadline_reclaim_retries < 1 {
                            state.post_deadline_reclaim_retries += 1;
                            return Ok(ContentionAction::RetryNow);
                        }
                    }
                    ReclaimOutcome::Failed => {}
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
                try_remove_empty_locktmp(&self.state.path, self.fs);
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

    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    if !parent_is_dir(fs, &path).map_err(|err| err.with_lock_context(&path, None))? {
        if !options.make_parents {
            return Err(LockError::ParentNotFound {
                parent: parent.to_path_buf(),
                message: format!(
                    "lock parent directory does not exist (pass make_parents=True to create it): {}",
                    parent.display()
                ),
            });
        }
        fs.mkdir_all(parent).map_err(|err| {
            let err = if is_enotdir_error(&err) {
                let message = format!("{err}: {}", parent.display());
                LockError::not_a_directory(parent.to_path_buf(), message)
            } else {
                LockError::io(err)
            };
            err.with_lock_context(&path, None)
        })?;
    }

    let mut guard = AcquireGuard {
        state: AcquireState::new(path, options, clock),
        fs,
        clock,
        finished: false,
    };

    let backoff_for_restage = |state: &mut AcquireState| -> Result<(), LockError> {
        let remaining = state.deadline - clock.monotonic_s();
        if remaining <= 0.0 {
            return Err(build_timeout_error(state, None, fs, liveness, clock));
        }
        if state.restage_retries > 0 {
            fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
        }
        state.restage_retries += 1;
        Ok(())
    };

    let run = (|| -> Result<XfLock, LockError> {
        loop {
            if !ensure_fresh_stage(&mut guard.state, fs, liveness, clock)? {
                backoff_for_restage(&mut guard.state)?;
                continue;
            }

            match try_commit_stage(&mut guard.state, fs, clock)? {
                CommitOutcome::Committed => {
                    return Ok(finish_acquisition(&mut guard.state, fs, liveness, clock));
                }
                CommitOutcome::Restage => {
                    backoff_for_restage(&mut guard.state)?;
                }
                CommitOutcome::RetryNow => {}
                CommitOutcome::WinAbsentSleep(insp) => {
                    let remaining = guard.state.deadline - clock.monotonic_s();
                    if remaining <= 0.0 {
                        return Err(build_timeout_error(
                            &guard.state,
                            Some(insp),
                            fs,
                            liveness,
                            clock,
                        ));
                    }
                    fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
                }
                CommitOutcome::Contended(insp_opt) => {
                    match handle_contention(&mut guard.state, insp_opt, fs, liveness, clock)? {
                        ContentionAction::Committed => {
                            return Ok(finish_acquisition(&mut guard.state, fs, liveness, clock));
                        }
                        ContentionAction::RetryNow => {}
                        ContentionAction::Sleep(insp) => {
                            if clock.monotonic_s() >= guard.state.deadline
                                && insp.kind != InspectionKind::Unread
                            {
                                return Err(build_timeout_error(
                                    &guard.state,
                                    Some(*insp),
                                    fs,
                                    liveness,
                                    clock,
                                ));
                            }
                            let remaining = guard.state.deadline - clock.monotonic_s();
                            if remaining > 0.0 && guard.state.poll_interval > 0.0 {
                                let sleep_s =
                                    (guard.state.poll_interval * poll_jitter(fs)).min(remaining);
                                fs::sleep_positive_secs(clock, sleep_s);
                            }
                        }
                    }
                }
            }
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
/// Stages `.<name>.locktmp/stage-<token>/owner-<token>.json`, flushes it by default
/// (`options.fsync == true`), publishes it atomically to `lock_path`, refreshes `lock_path`'s
/// `mtime`, periodically prunes expired sidecars (skipped when `timeout == 0`), and removes
/// `.<name>.locktmp/` whenever empty.
pub fn acquire_xflock(
    lock_path: impl AsRef<Path>,
    options: &LockOptions,
) -> Result<XfLock, LockError> {
    let clock = RealClock::new();
    acquire_xflock_with_ops(lock_path.as_ref(), options, &RealFs, &RealLiveness, &clock)
}

/// Release the acquisition of `lock_path` identified by `token` (Rule 4 operator release).
///
/// Use this for deliberate cross-process operator recovery after confirming out of band that
/// the holder named in `<lock_path>/owner-<token>.json` is no longer running. Always pass
/// the exact verified token — never a freshly re-read token.
pub fn release_xflock(lock_path: impl AsRef<Path>, token: &str) -> Result<bool, LockError> {
    let clock = RealClock::new();
    release_xflock_with_ops(lock_path.as_ref(), token, &RealFs, &clock)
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
    release_checked_with_ops(&path, token, None, fs, clock)
        .map_err(|err| err.with_lock_context(&path, Some(token)))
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
