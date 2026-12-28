// Port of Python: python/src/xflock/locking.py

#![forbid(unsafe_code)]

//! Layer 3 (platform-neutral lock state machine): staging, atomic commit, lost-reply
//! reconciliation, inspection, Rule 5 bounded pruning of expired entries, Rule 4 unified retirement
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
    self, ClockOps, EintrRetry, FsOps, ReadRegularResult, RealClock, RealFs, StatInfo,
    drop_stale_dir_cache, is_ebusy_error, is_enotdir_error, is_estale_error,
    is_linux_smb_transient_error, is_missing_error, is_nofollow_errno, is_nofollow_or_nonreg_errno,
    is_not_empty_error, is_path_absent_error, is_permission_error, is_space_exhausted_errno,
    lstat_dir_or_recheck_smb, lstat_dir_or_recheck_smb_mode, retry_win_permission,
    revalidate_parent_dir, touch_dir_nofollow, touch_owner_file_best_effort,
};
use crate::liveness::{ForkSafe, LivenessOps, RealLiveness, ReentrantLock, ReentrantLockGuard};
use crate::protocol::{
    self, CROSS_USER_HINT, ENTRY_RETENTION_S, InspectionKind, LockError, LockHolderState, LockInfo,
    LockInspection, LockInvalidReason, LockOptions, LockOwnerLiveness, LockStatus,
    MAX_INSPECT_FOREIGN_ENTRIES, MAX_OWNER_BYTES, PidIdentityVerdict, PlatformOs, REFERENCE_URL,
    UNSUPPORTED_FORMAT_DETAIL, WithLockError,
};

const MAX_PRUNE_CANDIDATES_PER_ACQUIRE: usize = 64;
const MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER: usize = 4;
const MAX_PRUNE_SCAN_MULTIPLIER: usize = 16;
const MAX_LAST_PRUNE_ENTRIES: usize = 4096;
const LOCK_DIR_MODE: u32 = 0o775;
const OWNER_FILE_MODE: u32 = 0o664;
/// How often a waiter refreshes its stage, and how often one process prunes the entries of a lock.
const REFRESH_INTERVAL_S: f64 = ENTRY_RETENTION_S / 4.0;
const LOSS_RECHECKS: usize = 2;
const SMB_LEAKED_HANDLE_WAIT_S: f64 = 60.0;
const WIN_DELETE_PENDING_S: f64 = 0.05;
const INSPECT_TRANSITION_RETRIES: usize = 4;
const ROLLBACK_ATTEMPTS: usize = 3;
const ROLLBACK_POLL_S: f64 = 0.01;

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

// ---- Lock Directory Helpers ----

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

/// Create the lock directory `<lock>` of `held` if it is missing (refusing symlinks/non-dirs).
///
/// Nothing in xflock removes it again. A directory that disappears while others use it would make
/// every step in it fail in ways that differ between file systems.
fn ensure_lock_dir(
    held: &Path,
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<(), LockError> {
    let lock = protocol::lock_dir_of(held);
    let made = retry_win_permission(fs, clock, None, || {
        fs.mkdir(lock, LOCK_DIR_MODE).map_err(|err| {
            // A directory that exists in a parent this user may not write can make `mkdir` fail
            // with a permission error (Windows, some network file systems). It may still be usable.
            if is_permission_error(&err) && fs.lstat(lock).is_ok() {
                io::Error::from(ErrorKind::AlreadyExists)
            } else {
                err
            }
        })
    });
    match made {
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let detail = match lstat_dir_or_recheck_smb(fs, clock, lock, deadline) {
                Ok(st) if !st.is_symlink_or_reparse => return Ok(()),
                Err(err) if !is_enotdir_error(&err) => return Err(LockError::io(err)),
                Ok(_) => "lock path is a symlink or reparse point",
                Err(_) => "lock path is not a directory",
            };
            let message = format!("{detail}: {}", lock.display());
            Err(LockError::not_a_directory(lock.to_path_buf(), message))
        }
        result => result.map_err(LockError::io),
    }
}

/// Refuses a lock directory that is a symlink, a reparse point, or not a directory. Whether it is
/// there, and every other error, is for the steps that follow to see.
fn refuse_lock_dir_that_is_not_one(
    lock: &Path,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<(), LockError> {
    let detail = match lstat_dir_or_recheck_smb(fs, clock, lock, f64::INFINITY) {
        Ok(st) if st.is_symlink_or_reparse => "lock path is a symlink or reparse point",
        Err(err) if is_enotdir_error(&err) => "lock path is not a directory",
        _ => return Ok(()),
    };
    let message = format!("{detail}: {}", lock.display());
    Err(LockError::not_a_directory(lock.to_path_buf(), message))
}

/// The refusal of the lock directory `lock` if it is in a sticky directory that everyone may write,
/// and belongs neither to the owner of that directory nor to `record_owner`, the user that the file
/// system gives the record that this process has just staged in it (POSIX). Whoever owns `lock`
/// could remove or replace every entry of the lock. As `fs.protected_regular=1` of Linux does for
/// files, a sticky directory that only a group may write (`1770`) is trusted. Only a directory
/// that is both makes `lock` worth a look. A lookup that fails gives no answer, and is the error.
fn refuse_foreign_lock_dir(
    lock: &Path,
    record_owner: Option<u32>,
    fs: &dyn FsOps,
) -> io::Result<Option<LockError>> {
    let Some(us) = record_owner.filter(|_| fs.platform_os() != PlatformOs::Win32) else {
        return Ok(None);
    };
    let parent = lock.parent().unwrap_or_else(|| Path::new(""));
    let parent_st = fs.stat(parent)?;
    if parent_st.mode & 0o1002 != 0o1002 {
        return Ok(None);
    }
    let owner = fs.lstat(lock)?.uid;
    if owner == parent_st.uid || owner == us {
        return Ok(None);
    }
    let message = format!(
        "refusing to use lock directory {lock}: it belongs to another user, and {parent} has the \
         sticky bit: use a directory that only the programs that share this lock can write, or \
         let the owner of {parent} create {lock}",
        lock = lock.display(),
        parent = parent.display(),
    );
    #[cfg(unix)]
    let source = io::Error::from_raw_os_error(libc::EPERM);
    #[cfg(not(unix))]
    let source = io::Error::from(ErrorKind::PermissionDenied);
    Ok(Some(LockError::io_with_message(source, message)))
}

/// The refusal of the lock directory `lock` if it holds a record of xflock 0.2 or earlier, which
/// published its record directly in it (rule 9). Those versions publish only onto an absent or
/// empty directory, and a stage of this process in `lock`, made before the listing, keeps them out
/// until `held` exists. With several old records, it names the first in sorted order.
///
/// Listing `lock` on a Linux SMB mount can stall the others for seconds, so there a clean listing
/// leaves the empty file `.xflock`, which keeps `lock` from being empty from then on, and spares
/// every later stage the listing (XF-LAY-07). Making it is best effort: the next stage lists again.
fn refuse_old_layout_lock(lock: &Path, fs: &dyn FsOps) -> io::Result<Option<LockError>> {
    let marker = lock.join(protocol::SMB_MARKER_NAME);
    // As for `held`: this asks about the mount of its parent, and `lock` can be a mount point.
    let smb = !fs.may_look_into(&lock.join(protocol::HELD_DIR_NAME));
    if smb {
        match fs.lstat(&marker) {
            Ok(_) => return Ok(None), // Whatever it is.
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    let old_record = fs
        .listdir(lock)?
        .into_iter()
        .filter(|name| protocol::match_owner_file(name).is_some())
        .min();
    if let Some(name) = old_record {
        return Ok(Some(old_layout_lock_error(lock, &name)));
    }
    if smb {
        let _ = fs.write_exclusive_file(&marker, b"", OWNER_FILE_MODE, false);
    }
    Ok(None)
}

fn old_layout_lock_error(lock: &Path, owner_file: &str) -> LockError {
    let message = protocol::old_layout_lock_message(lock, owner_file);
    let source = io::Error::new(ErrorKind::Unsupported, message.clone());
    LockError::io_with_message(source, message)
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

fn probe_fs_now(held: &Path, fs: &dyn FsOps, clock: &dyn ClockOps) -> f64 {
    let Ok(tok) = new_lock_token(fs, clock) else {
        return clock.wall_time_s();
    };
    let probe = protocol::lock_dir_of(held).join(format!("retire-{tok}.json"));
    let created = retry_win_permission(fs, clock, None, || {
        fs.write_exclusive_file(&probe, b"", OWNER_FILE_MODE, false)
    });
    let now = created.and_then(|_| fs.lstat(&probe));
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

// ---- Pruning Expired Entries (Rule 5) ----

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryDirKind {
    Stage,
    Clean,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryVerdict {
    Empty,
    Abandoned,
    Valid,
    Skip,
}

fn verify_entry_dir(
    dir_path: &Path,
    kind: EntryDirKind,
    suffix_token: Option<&str>,
    fs: &dyn FsOps,
) -> (EntryVerdict, Option<String>) {
    let Ok(st) = fs.lstat(dir_path) else {
        return (EntryVerdict::Skip, None);
    };
    if st.is_symlink_or_reparse || !st.is_dir {
        return (EntryVerdict::Skip, None);
    }
    let Ok(entries) = fs.listdir(dir_path) else {
        return (EntryVerdict::Skip, None);
    };
    if entries.is_empty() {
        return (EntryVerdict::Empty, None);
    }
    if entries.len() != 1 {
        return (EntryVerdict::Skip, None);
    }
    let entry = &entries[0];
    let Some(file_token) = protocol::match_owner_file(entry) else {
        return (EntryVerdict::Skip, None);
    };
    if kind == EntryDirKind::Stage && suffix_token != Some(file_token) {
        return (EntryVerdict::Skip, None);
    }
    if kind == EntryDirKind::Clean {
        if let Some(suf) = suffix_token {
            if file_token != suf {
                return (EntryVerdict::Skip, None);
            }
        }
    }
    let Ok(ReadRegularResult::Ok(raw)) =
        fs.read_regular_file(&dir_path.join(entry), MAX_OWNER_BYTES)
    else {
        return (EntryVerdict::Skip, None);
    };
    if raw.is_empty() {
        return (EntryVerdict::Abandoned, Some(entry.clone()));
    }
    if protocol::parse_owner_record(&raw, Some(file_token)).is_none() {
        return (EntryVerdict::Skip, None);
    }
    (EntryVerdict::Valid, Some(entry.clone()))
}

fn remove_verified_cleanup_dir(
    cleanup_path: &Path,
    suffix_token: Option<&str>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let (verdict, owner_entry) =
        verify_entry_dir(cleanup_path, EntryDirKind::Clean, suffix_token, fs);
    if verdict == EntryVerdict::Skip {
        return false;
    }
    if matches!(verdict, EntryVerdict::Valid | EntryVerdict::Abandoned) {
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

fn prune_verified_entry_dir(
    lock_dir: &Path,
    entry_path: &Path,
    kind: EntryDirKind,
    suffix_token: Option<&str>,
    now_s: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let Ok(st) = fs.lstat(entry_path) else {
        return false;
    };
    if st.is_symlink_or_reparse || !st.is_dir || (now_s - st.mtime_s) <= ENTRY_RETENTION_S {
        return false;
    }
    let (verdict, _) = verify_entry_dir(entry_path, kind, suffix_token, fs);
    match verdict {
        EntryVerdict::Skip => false,
        EntryVerdict::Empty => {
            retry_win_permission(fs, clock, None, || fs.rmdir(entry_path)).is_ok()
        }
        EntryVerdict::Valid | EntryVerdict::Abandoned => {
            if kind == EntryDirKind::Clean {
                return remove_verified_cleanup_dir(entry_path, None, fs, clock);
            }
            // Detach expired `stage-<token>/` into `clean-<id>/` BEFORE unlinking `owner-<token>.json`
            // so a paused acquirer can never publish an emptied staging directory as `<lock>/held`.
            let Ok(clean_tok) = new_lock_token(fs, clock) else {
                return false;
            };
            let cleanup_path = lock_dir.join(format!("clean-{clean_tok}"));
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
    lock_dir: &Path,
    name: &str,
    now_s: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let file_path = lock_dir.join(name);
    let platform = fs.platform_os();
    let Ok(st) = fs.lstat(&file_path) else {
        return false;
    };
    if st.is_symlink_or_reparse
        || !st.is_file
        || st.size > MAX_OWNER_BYTES as u64
        || retire_receipt_age_s(&st, now_s, platform) <= ENTRY_RETENTION_S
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

/// Prunes the expired entries of the lock directory of `held`. Every name that is not of a stage,
/// a receipt, or a cleanup is left alone: `held` itself, and any foreign file.
pub(crate) fn prune_expired_entries(
    held: &Path,
    now_s: Option<f64>,
    exclude_names: &HashSet<String>,
    max_entries: Option<usize>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let lock_dir = protocol::lock_dir_of(held).to_path_buf();
    let Ok(st_lt) = fs.lstat(&lock_dir) else {
        return false;
    };
    if st_lt.is_symlink_or_reparse || !st_lt.is_dir {
        return false;
    }

    let max_expired_attempts = max_entries.map(|m| m * MAX_PRUNE_EXPIRED_ATTEMPT_MULTIPLIER);
    let max_scanned = max_entries.map_or(usize::MAX, |m| (m * MAX_PRUNE_SCAN_MULTIPLIER).max(1024));
    let Ok(names) = fs.scan_dir_names(&lock_dir, max_scanned) else {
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
        let entry_path = lock_dir.join(&name);
        let Ok(est) = fs.lstat(&entry_path) else {
            continue;
        };
        if est.is_symlink_or_reparse {
            continue;
        }
        if est.is_dir && (stage_tok.is_some() || clean_tok.is_some()) {
            let cur_now = *resolved_now.get_or_insert_with(|| probe_fs_now(held, fs, clock));
            if (cur_now - est.mtime_s) <= ENTRY_RETENTION_S {
                continue;
            }
            expired_attempts += 1;
            let kind = if stage_tok.is_some() {
                EntryDirKind::Stage
            } else {
                EntryDirKind::Clean
            };
            if prune_verified_entry_dir(&lock_dir, &entry_path, kind, stage_tok, cur_now, fs, clock)
            {
                pruned_any = true;
                pruned_count += 1;
            }
        } else if retire_tok.is_some() && est.is_file {
            let cur_now = *resolved_now.get_or_insert_with(|| probe_fs_now(held, fs, clock));
            if retire_receipt_age_s(&est, cur_now, platform) <= ENTRY_RETENTION_S {
                continue;
            }
            expired_attempts += 1;
            if prune_verified_retire_file(&lock_dir, &name, cur_now, fs, clock) {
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

fn maybe_prune_expired_entries(state: &AcquireState, fs: &dyn FsOps, clock: &dyn ClockOps) -> bool {
    if state.timeout == 0.0 {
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
            if (now_mono - last) < REFRESH_INTERVAL_S {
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
    let res = prune_expired_entries(
        &state.path,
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
    Ready(PathBuf),
    Vanished(io::Error),
    /// The lock directory may not be used, and the error says why.
    Refused(LockError),
}

fn prepare_stage_dir(
    held: &Path,
    token: &str,
    fsync: bool,
    deadline: f64,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<StageOutcome, LockError> {
    let owner = liveness.build_owner_identity();
    let encoded = protocol::serialize_owner_record(token, &owner);
    let owner_name = protocol::owner_filename(token);
    let lock_dir = protocol::lock_dir_of(held);
    let stage_dir = lock_dir.join(format!("stage-{token}"));
    let parent = lock_dir.parent().unwrap_or_else(|| Path::new(""));

    for attempt in 0..2 {
        let made = ensure_lock_dir(held, deadline, fs, clock).and_then(|()| {
            retry_win_permission(fs, clock, None, || fs.mkdir(&stage_dir, LOCK_DIR_MODE))
                .map_err(LockError::io)
        });
        match made {
            Ok(()) => break,
            Err(LockError::Io { source, .. }) if source.kind() == ErrorKind::AlreadyExists => {
                // Retransmitted NFS MKDIR whose first reply was lost; clean empty dir & restage.
                let _ = fs.rmdir(&stage_dir);
                return Ok(StageOutcome::Vanished(source));
            }
            Err(LockError::Io { source, .. })
                if is_missing_error(&source) || is_linux_smb_transient_error(fs, &source, held) =>
            {
                // Someone deleted `<lock>`, or this client has an old view of it.
                drop_stale_dir_cache(fs, parent, &[lock_dir]);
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
    let record_owner = match fs.write_exclusive_file(&owner_path, &encoded, OWNER_FILE_MODE, fsync)
    {
        Ok(owner) => owner,
        Err(err) => {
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
    };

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

    // Rules 10 and 9 look at the lock directory while this stage is in it.
    let refused =
        refuse_foreign_lock_dir(lock_dir, record_owner, fs).and_then(|refused| match refused {
            Some(refused) => Ok(Some(refused)),
            None => refuse_old_layout_lock(lock_dir, fs),
        });
    match refused {
        Ok(None) => Ok(StageOutcome::Ready(stage_dir)),
        Ok(Some(refused)) => {
            cleanup_stage();
            Ok(StageOutcome::Refused(refused))
        }
        Err(err) => {
            cleanup_stage();
            if is_missing_error(&err) || is_linux_smb_transient_error(fs, &err, lock_dir) {
                // The lock directory is gone, or this client has an old view of it.
                drop_stale_dir_cache(fs, parent, &[lock_dir]);
                return Ok(StageOutcome::Vanished(err));
            }
            Err(LockError::io(err))
        }
    }
}

// ---- Lock Path Inspection (Rule 2) ----

/// `lstat` of `lock_path` if it is a real directory, otherwise the inspection that says what it is
/// (`Absent`, `NotADir`, or `IoError`). Lists nothing.
fn lstat_lock_dir(
    lock_path: &Path,
    raise_on_error: bool,
    deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> io::Result<Result<StatInfo, LockInspection>> {
    let st = match retry_delete_pending(fs, clock, || {
        lstat_dir_or_recheck_smb(fs, clock, lock_path, deadline)
    }) {
        Ok(st) => st,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Err(LockInspection::absent())),
        Err(err) if is_enotdir_error(&err) => {
            return Ok(Err(LockInspection::not_a_dir(
                "lock path is not a directory",
            )));
        }
        Err(err) if is_nofollow_errno(&err) => {
            return Ok(Err(LockInspection::not_a_dir("lock path is a symlink")));
        }
        Err(err) if raise_on_error => return Err(err),
        Err(err) if is_estale_error(&err) => return Ok(Err(LockInspection::absent())),
        Err(err) => return Ok(Err(LockInspection::io_error(0.0, err.to_string()))),
    };
    Ok(if st.is_symlink_or_reparse {
        Err(LockInspection::not_a_dir(
            "lock path is a symlink or reparse point",
        ))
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

/// Whether `lstat` shows a real directory at `lock_path` and a regular file `owner_name` in it. The
/// name carries the token, so nothing needs to be listed or read to know the holder.
fn is_record_in_place(lock_path: &Path, owner_name: &str, fs: &dyn FsOps) -> bool {
    fs.lstat(lock_path)
        .is_ok_and(|st| st.is_dir && !st.is_symlink_or_reparse)
        && fs
            .lstat(&lock_path.join(owner_name))
            .is_ok_and(|st| st.is_file && !st.is_symlink_or_reparse)
}

/// Inspects `<lock>/held`. `deadline` limits the recheck of a path that is not a directory (Linux SMB).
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
    let mtime = match lstat_lock_dir(lock_path, raise_on_error, deadline, fs, clock)? {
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
    // What an error from inside `held` means, which may be gone by now.
    let failed =
        |err: io::Error| match lstat_lock_dir(lock_path, raise_on_error, deadline, fs, clock)? {
            Err(insp) => Ok(insp),
            Ok(_) if raise_on_error => Err(err),
            Ok(_) => Ok(LockInspection::io_error(mtime, err.to_string())),
        };

    let wanted: Vec<String> = tokens.iter().map(|t| protocol::owner_filename(t)).collect();
    if !fs.may_look_into(lock_path) {
        // If one process lists `held`, or opens a record in it, while others publish or release,
        // the server can block them all for 5 to 9 s (Samba `source3/lib/g_lock.c`), again and
        // again (XF-INS-05). So only look for records whose names are known. `lstat` can still
        // show one that is gone, while setting its timestamp asks the server.
        for entry in wanted {
            match fs.lstat(&lock_path.join(&entry)) {
                Ok(st) if st.is_file && touch_owner_file_best_effort(fs, lock_path, &entry) => {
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
        let names = match retry_delete_pending(fs, clock, || fs.listdir(lock_path)) {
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
                return bad(format!(
                    "the held directory contains {} entries",
                    names.len()
                ));
            }
        }
        let Some(filename_token) = protocol::match_owner_file(&entry) else {
            return bad(format!("unexpected entry {entry:?} in the held directory"));
        };

        let record_path = lock_path.join(&entry);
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
                if try_rmdir_empty_lock(lock_path, None, fs, clock) {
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
    timeout: f64,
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
                String::from(
                    "a newer version of xflock holds this lock: do not remove it; upgrade \
                     xflock in this program",
                )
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
                    "; xflock does not look for the holder on a Linux SMB mount, but the held \
                     directory of the lock shows it (see Operator Recovery in {REFERENCE_URL})"
                );
            }
            (String::from("contended by another process"), a)
        }
    };

    let mut message = format!(
        "could not acquire lock {} within {timeout}s ({detail}); {action}",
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
    held: &Path,
    insp: &LockInspection,
    token: &str,
) -> Result<bool, LockError> {
    let refusal = || {
        format!(
            "refusing to release lock path {}: {}",
            protocol::lock_dir_of(held).display(),
            insp.detail
        )
    };
    match insp.kind {
        InspectionKind::Absent | InspectionKind::Empty | InspectionKind::Unlisted => Ok(false),
        InspectionKind::NotADir => Err(LockError::not_a_directory(
            held.to_path_buf(),
            format!("{}: {}", refusal(), held.display()),
        )),
        InspectionKind::Unexpected | InspectionKind::IoError => {
            Err(LockError::io(io::Error::other(refusal())))
        }
        InspectionKind::Valid => Ok(insp.token() == Some(token)),
    }
}

fn verify_retire_receipt(
    lock_dir: &Path,
    retire_name: &str,
    token: &str,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> bool {
    let parent = lock_dir.parent().unwrap_or_else(|| Path::new(""));
    for attempt in 0..3 {
        let st_lt = match lstat_dir_or_recheck_smb(fs, clock, lock_dir, f64::INFINITY) {
            Ok(s) => s,
            Err(err) => {
                if is_linux_smb_transient_error(fs, &err, lock_dir) && attempt < 2 {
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
        let raw = match fs.read_regular_file(&lock_dir.join(retire_name), MAX_OWNER_BYTES) {
            Ok(ReadRegularResult::Ok(b)) => b,
            Ok(ReadRegularResult::Invalid | ReadRegularResult::Oversized) => return false,
            Err(err) => {
                if is_linux_smb_transient_error(fs, &err, lock_dir) && attempt < 2 {
                    revalidate_parent_dir(fs, lock_dir);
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

fn unlink_retire_receipt(lock_dir: &Path, retire_name: &str, fs: &dyn FsOps, clock: &dyn ClockOps) {
    let _ = retry_win_permission(fs, clock, None, || fs.unlink(&lock_dir.join(retire_name)));
}

/// Removes `<lock>/held` after its record was retired, and reports foreign entries that prevent it.
///
/// A release that finds `held` not empty lists it only where `FsOps::may_look_into` allows it
/// (XF-INS-05). On Linux SMB, it is usually the lock of a successor by then, but foreign entries are
/// not reported there.
fn finalize_lock_dir_after_retire(
    path: &Path,
    token: &str,
    effective_deadline: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<(), LockError> {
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
    if !is_not_empty_error(&err) || !fs.may_look_into(path) {
        return Ok(());
    }
    let Ok(entries) = fs.listdir(path) else {
        return Ok(());
    };
    if entries.is_empty() {
        let _ = fs.rmdir(path);
        return Ok(());
    }
    if entries
        .iter()
        .any(|name| protocol::match_owner_file(name).is_some())
    {
        // A successor legitimately acquired the lock right after our retirement.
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
    let lock = protocol::lock_dir_of(path);
    let message = format!(
        "released lock {} (retired {}), but could not remove {} \
         because unexpected foreign entries remain: {listed}",
        lock.display(),
        protocol::owner_filename(token),
        path.display()
    );
    Err(LockError::ForeignEntriesLeftover {
        lock_path: lock.to_path_buf(),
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
        let lock_dir = protocol::lock_dir_of(path);
        let platform = fs.platform_os();
        refuse_lock_dir_that_is_not_one(lock_dir, fs, clock)?;

        let mut missing_retries = 0usize;
        let mut smb_rename_eio_retries = 0usize;
        // It may have run on the server even if it reported an error.
        let mut rename_tried = false;
        let mut in_place = false;
        let mut touched = false;
        let mut loss_rechecks = 0usize;
        // Whether to inspect `held` although `lstat` shows the record in place.
        let mut look_first = false;

        let confirm_loss = |rechecks: &mut usize| -> bool {
            if *rechecks >= LOSS_RECHECKS {
                return true;
            }
            *rechecks += 1;
            drop_stale_dir_cache(fs, lock_dir, &[path]);
            false
        };

        // Whether a retire rename of this release ran although it reported an error.
        let has_receipt = |tried: bool| -> bool {
            if !tried {
                return false;
            }
            revalidate_parent_dir(fs, lock_dir);
            verify_retire_receipt(lock_dir, &retire_name, token, fs, clock)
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
                                revalidate_parent_dir(fs, lock_dir);
                                fs::sleep_positive_secs(clock, fs::WIN_RETRY_POLL_S.min(remaining));
                                continue;
                            }
                        }
                        return Err(LockError::io(err));
                    }
                };

                if !check_release_inspection(path, &insp, token)? {
                    if has_receipt(rename_tried) {
                        break;
                    }
                    if !confirm_loss(&mut loss_rechecks) {
                        continue;
                    }
                    return Ok(false);
                }
            }

            if !touched {
                touch_owner_file_best_effort(fs, path, &owner_name);
                touched = true;
            }

            let owner_path = path.join(&owner_name);
            let retired = if in_place {
                retry_win_permission(fs, clock, Some(effective_deadline), || {
                    fs.unlink(&owner_path)
                })
            } else {
                rename_tried = true;
                fs.rename_file_for_retire(&owner_path, &lock_dir.join(&retire_name))
            };
            match retired {
                Ok(()) => break,
                Err(err) => {
                    // No errno proves that the rename did not run, but this attempt's receipt
                    // proves that it did, so look for that before anything else. A failed rename
                    // also makes an NFS client cache our owner file as missing, so refresh `held` as
                    // well as `<lock>`, which can look absent itself, before looking.
                    let parent = lock_dir.parent().unwrap_or_else(|| Path::new(""));
                    drop_stale_dir_cache(fs, parent, &[lock_dir, path]);
                    if rename_tried
                        && verify_retire_receipt(lock_dir, &retire_name, token, fs, clock)
                    {
                        break;
                    }
                    if is_space_exhausted_errno(&err) && !in_place {
                        in_place = true;
                        continue;
                    }
                    let is_smb_eio = is_linux_smb_transient_error(fs, &err, path);
                    let is_smb_enotdir = is_enotdir_error(&err) && fs.is_linux_smb_filesystem(path);
                    if is_transient_denial(&err) || is_smb_eio || is_smb_enotdir {
                        if is_smb_eio || is_smb_enotdir {
                            revalidate_parent_dir(fs, lock_dir);
                            if verify_retire_receipt(lock_dir, &retire_name, token, fs, clock) {
                                break;
                            }
                        }
                        if is_smb_eio {
                            // Do not unlink the record in place here. If a handle to it leaked, the
                            // delete stays pending inside `held` and nobody can remove that
                            // directory. The rename works once the server gives up on the handle,
                            // so keep trying.
                            if smb_rename_eio_retries == 0 {
                                let smb_cap = now_mono + SMB_LEAKED_HANDLE_WAIT_S;
                                effective_deadline =
                                    retry_deadline.map_or(smb_cap, |dl| smb_cap.min(dl));
                            }
                            smb_rename_eio_retries += 1;
                            revalidate_parent_dir(fs, lock_dir);
                        } else if is_smb_enotdir {
                            revalidate_parent_dir(fs, lock_dir);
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
                        // answer from that view, so inspect `held` before the next attempt.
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
        unlink_retire_receipt(lock_dir, &retire_name, fs, clock);
        if let Some(err) = leftover_err {
            return Err(err);
        }
        Ok(true)
    })
}

/// Releases the lock `path` (`<lock>`, not its `held` directory) if `token` holds it.
pub(crate) fn release_checked_with_ops(
    path: &Path,
    token: &str,
    retry_deadline: Option<f64>,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> Result<bool, LockError> {
    let fs: &dyn FsOps = &EintrRetry(fs);
    match retire_lock(&protocol::held_dir(path), token, retry_deadline, fs, clock) {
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
        .is_some_and(|token| retire_lock(lock_path, token, Some(deadline), fs, clock).is_ok())
}

// ---- Acquisition Helpers & Core State Machine ----

#[expect(
    clippy::struct_excessive_bools,
    reason = "Direct 1-to-1 port of Python _AcquireState protocol flags"
)]
struct AcquireState {
    /// `<lock>/held`, which a commit publishes. The lock path is its parent.
    path: PathBuf,
    timeout: f64,
    poll_interval: f64,
    reclaim_dead: bool,
    fsync: bool,
    deadline: f64,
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
        let timeout = options.timeout.as_secs_f64();
        let now = clock.monotonic_s();
        Self {
            path,
            timeout,
            poll_interval: options.poll_interval.as_secs_f64(),
            reclaim_dead: options.reclaim_dead,
            fsync: options.fsync,
            deadline: now + timeout,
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

    /// The lock path `<lock>` of the caller.
    fn lock_path(&self) -> &Path {
        protocol::lock_dir_of(&self.path)
    }
}

fn stage_for_acquire(
    state: &mut AcquireState,
    fs: &dyn FsOps,
    liveness: &dyn LivenessOps,
    clock: &dyn ClockOps,
) -> Result<Option<(String, PathBuf)>, LockError> {
    let stage_token = new_lock_token(fs, clock).map_err(LockError::io)?;
    match prepare_stage_dir(
        &state.path,
        &stage_token,
        state.fsync,
        state.deadline,
        fs,
        liveness,
        clock,
    ) {
        Ok(StageOutcome::Ready(dir)) => {
            state.stage_error = None;
            Ok(Some((stage_token, dir)))
        }
        Ok(StageOutcome::Vanished(err)) => {
            if !parent_is_dir(fs, state.lock_path())? {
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
                &format!("cannot stage lock {}", state.lock_path().display()),
            ))
        }
        // A refusal says why already: the hint above would replace it.
        Ok(StageOutcome::Refused(err)) | Err(err) => Err(err),
    }
}

fn abandon_vanished_stage(state: &mut AcquireState) {
    if !state.token.is_empty() {
        state.unsettled_tokens.push(state.token.clone());
    }
    state.rename_attempted = false;
    state.stage_dir = None;
}

/// Stages a new record if there is none, or keeps the one there fresh. `false` if it is gone.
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
    if (now - state.last_refresh_mono) >= REFRESH_INTERVAL_S {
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
        state.lock_path(),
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
        lock_path: state.lock_path().to_path_buf(),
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
    let _ = maybe_prune_expired_entries(state, fs, clock);
    // Construct XfLock only after post-commit housekeeping completes; if housekeeping
    // unwinds, AcquireGuard rolls back the committed lock via the injected FsOps/ClockOps.
    XfLock::new(
        state.lock_path().to_path_buf(),
        state.token.clone(),
        liveness,
    )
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
    let mut ambiguous = false;
    for attempt in 0..=LOSS_RECHECKS {
        if attempt > 0 {
            drop_stale_dir_cache(fs, parent, &[&state.path]);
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
        for tok in state.unsettled_tokens.iter().rev() {
            match fs.lstat(&state.path.join(protocol::owner_filename(tok))) {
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

/// Releases `token` if the lock `path` holds it, and returns whether it did, with a note for the
/// caller's error: that the lock may still hold the token, or which foreign entries keep it.
fn rollback_token(
    path: &Path,
    token: &str,
    give_up_at: f64,
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
) -> (bool, Option<String>) {
    let mut last_err: Option<LockError> = None;
    for attempt in 0..ROLLBACK_ATTEMPTS {
        match release_checked_with_ops(path, token, Some(give_up_at), fs, clock) {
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
        | LockError::Io { message, .. } => message,
    };
    target.push_str("; ");
    target.push_str(note);
}

/// Whether `stage-<token>` is still in `<lock>`, which proves that no rename has published it.
///
/// Both calls set a timestamp, so that a network client asks the server instead of its cache: the
/// change to `<lock>` makes an NFS client look the stage up again, and an SMB client sends the
/// change to the stage by path. If one of them fails, nothing is proven.
fn stage_is_still_staged(state: &AcquireState, fs: &dyn FsOps) -> bool {
    state.stage_dir.as_deref().is_some_and(|stage_dir| {
        touch_dir_nofollow(fs, state.lock_path()) && touch_dir_nofollow(fs, stage_dir)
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
        let (released, note) =
            rollback_token(state.lock_path(), &state.token, give_up_at, fs, clock);
        if let (Some(n), Some(e)) = (note, err.as_deref_mut()) {
            append_note_to_error(e, &n);
        }
        if released {
            return;
        }
    }
    if let Some(tok) = find_unsettled_token(state, fs, clock) {
        let (_released, note) = rollback_token(state.lock_path(), &tok, give_up_at, fs, clock);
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

/// Runs one atomic `rename(stage_dir, <lock>/held)` and classifies its outcome.
///
/// Whatever error it reports, this call does not hold the lock while its stage is in place, and it
/// waits until the deadline of the caller. (If the rename ran after all, the next attempt finds the
/// stage gone.) Fails at once if waiting cannot help: `<parent>` is missing, this user may not write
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
    let lock = state.lock_path().to_path_buf();
    let owner_name = protocol::owner_filename(&state.token);

    state.rename_attempted = true;
    if let Err(err) = fs.rename(&stage_dir, &state.path) {
        if err.kind() != ErrorKind::NotFound || stage_is_still_staged(state, fs) {
            state.rename_attempted = false;
            if is_space_exhausted_errno(&err) {
                return Err(LockError::io(err));
            }
            state.last_denied = if is_not_empty_error(&err) {
                None // The usual answer while somebody holds the lock.
            } else if is_permission_error(&err) && fs.platform_os() != PlatformOs::Win32 {
                let action = format!("cannot publish lock {}", lock.display());
                let denied = with_cross_user_hint(err, &action);
                if !fs.may_write_dir(&lock) {
                    return Err(denied);
                }
                Some(denied)
            } else {
                Some(LockError::io(err))
            };
            return Ok(CommitOutcome::Contended);
        }
        // The stage is gone. A pruner took it, or the rename ran and its reply was lost.
        drop_stale_dir_cache(fs, &lock, &[&state.path]);
        if !parent_is_dir(fs, &lock)? {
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
    if !touch_owner_file_best_effort(fs, &state.path, &owner_name) {
        try_rmdir_empty_lock(&state.path, None, fs, clock);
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
    let parent = state
        .path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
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
        drop_stale_dir_cache(fs, &parent, &[&state.path]);
        return Ok(ContentionAction::Sleep(Box::new(insp)));
    }

    state.retried_after_absent = false;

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
        // Look at the deepest directory that exists first, so that a refused mount stays untouched.
        let existing = parent
            .ancestors()
            .find(|dir| fs.stat(dir).is_ok_and(|st| st.is_dir));
        refuse_fuse_mount(fs, existing.unwrap_or(parent), &path)?;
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
    refuse_fuse_mount(fs, parent, &path)?;

    let mut guard = AcquireGuard {
        state: AcquireState::new(protocol::held_dir(&path), options, clock),
        fs,
        clock,
        finished: false,
    };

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
            Err(err.with_lock_context(guard.state.lock_path(), None))
        }
    }
}

// ---- Public Entry Points ----

/// Acquire an exclusive directory lock at `lock_path` and return a bound [`XfLock`] handle.
///
/// Stages `<lock_path>/stage-<token>/owner-<token>.json`, flushes it by default
/// (`options.fsync == true`), publishes it atomically as `<lock_path>/held`, refreshes the `mtime` of
/// `held`, and periodically prunes expired entries of `lock_path` (skipped when `timeout == 0`).
/// The directory `lock_path` stays when the lock is released.
pub fn acquire_xflock(
    lock_path: impl AsRef<Path>,
    options: &LockOptions,
) -> Result<XfLock, LockError> {
    let clock = RealClock::new();
    acquire_xflock_with_ops(lock_path.as_ref(), options, &RealFs, &RealLiveness, &clock)
}

/// Whether the lock `path` is unlocked: no `<lock>`, or no `held` in it. In the second case, a record
/// of xflock 0.2 or earlier may be directly in `<lock>`, and makes it invalid.
fn inspect_unlocked_info(path: &Path, fs: &dyn FsOps) -> Result<LockInfo, LockError> {
    let unlocked = |detail: Option<String>| LockInfo {
        lock_path: path.to_path_buf(),
        status: LockStatus::Unlocked,
        holder_state: None,
        invalid_reason: None,
        owner: None,
        record_token: None,
        foreign_entries: Vec::new(),
        detail,
    };
    // The marker says that there is no such record (XF-LAY-07), which spares others the stall that
    // a listing can cause on Linux SMB. If the look at it fails, the listing gives the answer.
    let marked = !fs.may_look_into(&path.join(protocol::HELD_DIR_NAME))
        && fs.lstat(&path.join(protocol::SMB_MARKER_NAME)).is_ok();
    let names = if marked {
        Ok(Vec::new())
    } else {
        fs.listdir(path)
    };
    let old_record = match names {
        Ok(names) => names
            .into_iter()
            .filter(|name| protocol::match_owner_file(name).is_some())
            .min(),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(LockError::io(err).with_lock_context(path, None)),
    };
    if let Some(name) = old_record {
        return Ok(LockInfo {
            status: LockStatus::Invalid,
            invalid_reason: Some(LockInvalidReason::UnsupportedFormat),
            detail: Some(protocol::old_layout_lock_message(path, &name)),
            ..unlocked(None)
        });
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let detail = match fs.lstat(parent) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            Some(String::from("parent directory does not exist"))
        }
        _ => None,
    };
    Ok(unlocked(detail))
}

fn inspect_after_churn(held: &Path, fs: &dyn FsOps) -> Result<LockInfo, LockError> {
    let path = protocol::lock_dir_of(held);
    match fs.lstat(held) {
        Err(err) if err.kind() == ErrorKind::NotFound => return inspect_unlocked_info(path, fs),
        _ => {}
    }
    Ok(LockInfo {
        lock_path: path.to_path_buf(),
        status: LockStatus::Contended,
        holder_state: None,
        invalid_reason: None,
        owner: None,
        record_token: None,
        foreign_entries: Vec::new(),
        detail: Some(String::from("lock changed concurrently during inspection")),
    })
}

struct ForeignSummary {
    capped: Vec<String>,
    total: usize,
    truncated_note: String,
}

/// Inspects the record `entry` in the lock directory `path` (`<lock>/held`).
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
    let lock = protocol::lock_dir_of(path);
    let record_path = path.join(entry_name);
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
            return inspect_after_churn(path, fs).map(Some);
        }
        Err(err) if is_nofollow_or_nonreg_errno(&err) => (false, Vec::new()),
        Err(err) => return Err(LockError::io(err).with_lock_context(lock, None)),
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
                lock_path: lock.to_path_buf(),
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
                    return inspect_after_churn(path, fs).map(Some);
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
            lock_path: lock.to_path_buf(),
            status: LockStatus::Invalid,
            holder_state: Some(liveness_state),
            invalid_reason: Some(LockInvalidReason::ForeignEntries),
            owner: Some(public_owner),
            record_token: Some(entry_token.to_owned()),
            foreign_entries: foreign.capped,
            detail: Some(format!(
                "the held directory contains {} foreign {noun} alongside owner record{}",
                foreign.total, foreign.truncated_note
            )),
        }));
    }

    Ok(Some(LockInfo {
        lock_path: lock.to_path_buf(),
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
/// Never creates parent or lock directories, never calls `rmdir`, `unlink`, `rename`, or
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
/// [`LockError::NotADirectory`] if `lock_path` or its `held` directory is a symlink, reparse point,
/// or non-directory (`XF-INS-01`), or [`LockError::Io`] on operational filesystem errors
/// (`XF-INS-04`).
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
    let lock = protocol::validate_lock_path(lock_path)?;
    let path = protocol::held_dir(&lock);
    let not_a_dir = |at: &Path, detail: &str| {
        LockError::not_a_directory(at.to_path_buf(), format!("{detail}: {}", at.display()))
            .with_lock_context(&lock, None)
    };

    'attempts: for attempt in 1..=INSPECT_TRANSITION_RETRIES {
        // `<lock>` first: through a link, `held` would be that of another lock.
        for at in [&lock, &path] {
            match retry_delete_pending(fs, clock, || {
                lstat_dir_or_recheck_smb_mode(fs, clock, at, f64::INFINITY, true)
            }) {
                Ok(st) if st.is_symlink_or_reparse => {
                    return Err(not_a_dir(at, "lock path is a symlink or reparse point"));
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return inspect_unlocked_info(&lock, fs);
                }
                Err(err) if is_enotdir_error(&err) => {
                    return Err(not_a_dir(at, "lock path is not a directory"));
                }
                Err(err) if is_nofollow_errno(&err) => {
                    return Err(not_a_dir(at, "lock path is a symlink"));
                }
                Err(err) if is_estale_error(&err) => {
                    if attempt < INSPECT_TRANSITION_RETRIES {
                        continue 'attempts;
                    }
                    return inspect_after_churn(&path, fs);
                }
                Err(err) => return Err(LockError::io(err).with_lock_context(&lock, None)),
            }
        }

        if !fs.may_look_into(&path) {
            return Ok(LockInfo {
                lock_path: lock,
                status: LockStatus::Unlisted,
                holder_state: None,
                invalid_reason: None,
                owner: None,
                record_token: None,
                foreign_entries: Vec::new(),
                detail: Some(String::from(
                    "cannot list the held directory on this mount (XF-INS-05)",
                )),
            });
        }

        let entries = match retry_delete_pending(fs, clock, || fs.listdir(&path)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return inspect_unlocked_info(&lock, fs);
            }
            Err(err) if is_enotdir_error(&err) => {
                return Err(not_a_dir(&path, "lock path is not a directory"));
            }
            Err(err) if is_estale_error(&err) => {
                if attempt < INSPECT_TRANSITION_RETRIES {
                    continue;
                }
                return inspect_after_churn(&path, fs);
            }
            Err(err) => return Err(LockError::io(err).with_lock_context(&lock, None)),
        };

        if entries.is_empty() {
            return Ok(LockInfo {
                lock_path: lock,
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
                lock_path: lock,
                status: LockStatus::Invalid,
                holder_state: None,
                invalid_reason: Some(LockInvalidReason::NotALock),
                owner: None,
                record_token: None,
                foreign_entries: foreign_capped,
                detail: Some(format!(
                    "the held directory contains {foreign_total} non-owner {noun} with no owner record{truncated_note}"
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
                lock_path: lock,
                status: LockStatus::Invalid,
                holder_state: None,
                invalid_reason: Some(LockInvalidReason::MultipleOwners),
                owner: None,
                record_token: None,
                foreign_entries: foreign_capped,
                detail: Some(format!(
                    "the held directory contains {} owner records{extra}{truncated_note}",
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

    inspect_after_churn(&path, fs)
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
