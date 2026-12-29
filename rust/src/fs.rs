// Port of Python: python/src/xflock/_fs.py

//! Layer 1 (OS and filesystem primitives): narrow internal [`FsOps`] and [`ClockOps`] traits,
//! non-replacing Win32 `MoveFileExW(..., 0)`, checked Unix `libc::fsync` + single `libc::close`,
//! non-blocking `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` regular-file reads, verified
//! local-only filesystem gates, Linux SMB transient anomaly detection, and stale-cache refresh.
//!
//! Imports only [`crate::protocol`].

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
use crate::protocol;
use crate::protocol::{HELD_DIR_NAME, LINUX_FUSE_FS_MAGIC, LINUX_SMB_FS_MAGICS, PlatformOs};

pub(crate) const WIN_RETRY_S: f64 = 1.0;
pub(crate) const WIN_RETRY_POLL_S: f64 = 0.01;
// Default `cifs.ko` `actimeo` is 1 s; heavy SMB contention can hit 2–3 consecutive stale
// `S_IFREG`/`ENOTDIR` windows (~2.0–3.2 s) before revalidation clears, so wait up to 4 s.
const SMB_NOT_A_DIR_RECHECK_S: f64 = 4.0;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN_ERROR_INVALID_FUNCTION: i32 = 1;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN_ERROR_ACCESS_DENIED: i32 = 5;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN_ERROR_SHARING_VIOLATION: i32 = 32;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN_ERROR_NOT_SUPPORTED: i32 = 50;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN_ERROR_INVALID_PARAMETER: i32 = 87;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN_ERROR_DIR_NOT_EMPTY: i32 = 145;

/// Portable file metadata snapshot returned by [`FsOps::lstat`] and [`FsOps::stat`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct StatInfo {
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink_or_reparse: bool,
    pub size: u64,
    pub mtime_s: f64,
    pub ctime_s: f64,
    pub mode: u32,
    pub uid: u32,
}

/// Outcome of a bounded non-blocking regular-file read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ReadRegularResult {
    /// Successfully read a regular non-symlink/non-reparse file `<= max_bytes`.
    Ok(Vec<u8>),
    /// Target is a symlink, reparse point, FIFO, device node, or directory.
    Invalid,
    /// Target exceeds `max_bytes`.
    Oversized,
}

/// Outcome of server-authoritative ownership verification for [`crate::XfLock::assert_owned`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum VerifyOwnerResult {
    /// `<lock>/held/owner-<token>.json` is still a real regular file linked in `<lock>/held/`.
    Owned,
    /// Container, `<lock>/held/`, or owner record is missing, replaced, retired, or non-regular.
    Lost(String),
}

/// Clock and sleep abstraction enabling deterministic fault-injection tests.
pub(crate) trait ClockOps: Send + Sync {
    fn monotonic_s(&self) -> f64;
    fn wall_time_s(&self) -> f64;
    fn sleep(&self, dur: Duration);
}

/// Production clock. Every [`RealClock`] of a process measures from the same origin.
#[derive(Debug, Default)]
pub(crate) struct RealClock;

impl RealClock {
    pub(crate) fn new() -> Self {
        Self
    }
}

impl ClockOps for RealClock {
    #[cfg(unix)]
    fn monotonic_s(&self) -> f64 {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        #[expect(
            unsafe_code,
            reason = "Reading the system-wide monotonic clock, without a process-wide origin"
        )]
        // SAFETY: `now` is valid writable memory for one `timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
        debug_assert_eq!(rc, 0, "CLOCK_MONOTONIC is always supported");
        // The fields have 32 or 64 bits, depending on the target. This clock is never negative.
        let seconds = u64::try_from(now.tv_sec).unwrap_or_default();
        let nanos = u32::try_from(now.tv_nsec).unwrap_or_default();
        Duration::new(seconds, nanos).as_secs_f64()
    }

    #[cfg(not(unix))]
    fn monotonic_s(&self) -> f64 {
        #[expect(clippy::disallowed_types, reason = "no fork on Windows")]
        static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        ORIGIN
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs_f64()
    }

    fn wall_time_s(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    }

    fn sleep(&self, dur: Duration) {
        if !dur.is_zero() {
            thread::sleep(dur);
        }
    }
}

/// Narrow internal OS/filesystem seam implemented by [`RealFs`] and fault-injection harnesses.
pub(crate) trait FsOps: Send + Sync {
    fn platform_os(&self) -> PlatformOs;
    fn lstat(&self, path: &Path) -> io::Result<StatInfo>;
    fn stat(&self, path: &Path) -> io::Result<StatInfo>;
    fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()>;
    fn mkdir_all(&self, path: &Path) -> io::Result<()>;
    fn mkdir_all_mode(&self, path: &Path, mode: u32) -> io::Result<()> {
        let _ = mode;
        self.mkdir_all(path)
    }
    fn rmdir(&self, path: &Path) -> io::Result<()>;
    fn unlink(&self, path: &Path) -> io::Result<()>;
    fn rename(&self, src: &Path, dst: &Path) -> io::Result<()>;
    /// Atomically rename an owner file for Rule 4 retirement (`owner-<token>.json` ->
    /// `retire-<attempt_id>.json`).
    ///
    /// On Windows, `MoveFileExW` opens `src` with `FILE_SHARE_DELETE`, allowing two concurrent
    /// retirers to open the same MFT entry before either renames it so both succeed. This method
    /// instead opens `src` without `FILE_SHARE_DELETE` and renames via
    /// `SetFileInformationByHandle(FileRenameInfo)` so at most one concurrent retirer wins.
    fn rename_file_for_retire(&self, src: &Path, dst: &Path) -> io::Result<()>;
    fn listdir(&self, path: &Path) -> io::Result<Vec<String>>;
    fn scan_dir_names(&self, path: &Path, max_scan: usize) -> io::Result<Vec<String>>;
    fn write_exclusive_file(
        &self,
        path: &Path,
        data: &[u8],
        mode: u32,
        fsync: bool,
    ) -> io::Result<()>;
    fn fsync_dir_if_supported(&self, path: &Path) -> io::Result<bool>;
    fn read_regular_file(&self, path: &Path, max_bytes: usize) -> io::Result<ReadRegularResult>;
    fn utime_now(&self, path: &Path, follow_symlinks: bool) -> io::Result<()>;
    fn verify_owner_file_live(
        &self,
        clock: &dyn ClockOps,
        lock_path: &Path,
        owner_name: &str,
    ) -> io::Result<VerifyOwnerResult> {
        verify_owner_file_live_no_open(self, clock, lock_path, owner_name)
    }
    fn is_verified_local_filesystem(&self, path: &Path) -> bool;
    fn is_linux_smb_filesystem(&self, path: &Path) -> bool;
    /// Whether the lock directory `path` may be listed, and a record in it opened. Not on a Linux
    /// SMB mount (XF-INS-05), and not on Linux if `statfs` fails, as it can on a soft SMB mount
    /// while it reconnects.
    fn may_look_into(&self, path: &Path) -> bool;
    fn is_linux_fuse_mount(&self, dir: &Path) -> bool;
    /// Whether this user may create and rename entries in the directory `path` (POSIX `access`).
    fn may_write_dir(&self, path: &Path) -> bool;
    /// Effective POSIX UID of the current process (used for sticky-parent check `XF-PUB-08`), or
    /// `None` on platforms without POSIX UIDs.
    fn current_euid(&self) -> Option<u32> {
        None
    }
    fn realpath(&self, path: &Path) -> PathBuf;
    fn fill_random_bytes(&self, buf: &mut [u8]) -> io::Result<()>;
}

// ---- Interrupted System Calls (`EINTR`) ----

/// Return `op()`, issuing the call again at once while it fails with `EINTR`.
///
/// This holds for every call except `close`. An interrupted call may have taken effect. Its repeat
/// then fails with another error (such as `ENOENT` for `rename`), and that error takes the caller's
/// normal path.
pub(crate) fn retry_eintr<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Issue one raw system call, again on `EINTR`, and turn its `-1` into the `errno` error.
#[cfg(unix)]
fn raw_call<T: From<i8> + PartialEq>(mut call: impl FnMut() -> T) -> io::Result<T> {
    retry_eintr(|| {
        let result = call();
        if result == T::from(-1) {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    })
}

/// Applies [`retry_eintr`] to every fallible call of the [`FsOps`] in use.
///
/// `std::fs` does not repeat calls such as `rename`, `mkdir`, and `lstat`. A [`RealFs`] method that
/// makes several calls repeats each of them itself, so that it is never run again as a whole after
/// a part of it took effect.
pub(crate) struct EintrRetry<'a>(pub(crate) &'a dyn FsOps);

impl FsOps for EintrRetry<'_> {
    fn platform_os(&self) -> PlatformOs {
        self.0.platform_os()
    }

    fn lstat(&self, path: &Path) -> io::Result<StatInfo> {
        retry_eintr(|| self.0.lstat(path))
    }

    fn stat(&self, path: &Path) -> io::Result<StatInfo> {
        retry_eintr(|| self.0.stat(path))
    }

    fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()> {
        retry_eintr(|| self.0.mkdir(path, mode))
    }

    fn mkdir_all(&self, path: &Path) -> io::Result<()> {
        retry_eintr(|| self.0.mkdir_all(path))
    }

    fn mkdir_all_mode(&self, path: &Path, mode: u32) -> io::Result<()> {
        retry_eintr(|| self.0.mkdir_all_mode(path, mode))
    }

    fn rmdir(&self, path: &Path) -> io::Result<()> {
        retry_eintr(|| self.0.rmdir(path))
    }

    fn unlink(&self, path: &Path) -> io::Result<()> {
        retry_eintr(|| self.0.unlink(path))
    }

    fn rename(&self, src: &Path, dst: &Path) -> io::Result<()> {
        retry_eintr(|| self.0.rename(src, dst))
    }

    fn rename_file_for_retire(&self, src: &Path, dst: &Path) -> io::Result<()> {
        retry_eintr(|| self.0.rename_file_for_retire(src, dst))
    }

    fn listdir(&self, path: &Path) -> io::Result<Vec<String>> {
        retry_eintr(|| self.0.listdir(path))
    }

    fn scan_dir_names(&self, path: &Path, max_scan: usize) -> io::Result<Vec<String>> {
        retry_eintr(|| self.0.scan_dir_names(path, max_scan))
    }

    fn write_exclusive_file(
        &self,
        path: &Path,
        data: &[u8],
        mode: u32,
        fsync: bool,
    ) -> io::Result<()> {
        retry_eintr(|| self.0.write_exclusive_file(path, data, mode, fsync))
    }

    fn fsync_dir_if_supported(&self, path: &Path) -> io::Result<bool> {
        retry_eintr(|| self.0.fsync_dir_if_supported(path))
    }

    fn read_regular_file(&self, path: &Path, max_bytes: usize) -> io::Result<ReadRegularResult> {
        retry_eintr(|| self.0.read_regular_file(path, max_bytes))
    }

    fn utime_now(&self, path: &Path, follow_symlinks: bool) -> io::Result<()> {
        retry_eintr(|| self.0.utime_now(path, follow_symlinks))
    }

    fn verify_owner_file_live(
        &self,
        clock: &dyn ClockOps,
        lock_path: &Path,
        owner_name: &str,
    ) -> io::Result<VerifyOwnerResult> {
        retry_eintr(|| self.0.verify_owner_file_live(clock, lock_path, owner_name))
    }

    fn is_verified_local_filesystem(&self, path: &Path) -> bool {
        self.0.is_verified_local_filesystem(path)
    }

    fn is_linux_smb_filesystem(&self, path: &Path) -> bool {
        self.0.is_linux_smb_filesystem(path)
    }

    fn may_look_into(&self, path: &Path) -> bool {
        self.0.may_look_into(path)
    }

    fn is_linux_fuse_mount(&self, dir: &Path) -> bool {
        self.0.is_linux_fuse_mount(dir)
    }

    fn may_write_dir(&self, path: &Path) -> bool {
        self.0.may_write_dir(path)
    }

    fn current_euid(&self) -> Option<u32> {
        self.0.current_euid()
    }

    fn realpath(&self, path: &Path) -> PathBuf {
        self.0.realpath(path)
    }

    fn fill_random_bytes(&self, buf: &mut [u8]) -> io::Result<()> {
        retry_eintr(|| self.0.fill_random_bytes(buf))
    }
}

// ---- Cross-Platform Error Classification Helpers ----

pub(crate) fn is_nofollow_errno(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if let Some(code) = err.raw_os_error() {
            if code == libc::ELOOP || code == libc::EMLINK {
                return true;
            }
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))]
            if code == libc::EFTYPE {
                return true;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = err;
    }
    false
}

pub(crate) fn is_nofollow_or_nonreg_errno(err: &io::Error) -> bool {
    let base = is_nofollow_errno(err)
        || matches!(
            err.kind(),
            ErrorKind::NotADirectory | ErrorKind::IsADirectory
        );
    #[cfg(unix)]
    {
        base || matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::EISDIR))
    }
    #[cfg(not(unix))]
    {
        base
    }
}

/// `EIO` with an explanation, which an OS error cannot carry.
#[derive(Debug)]
pub(crate) struct ExplainedEio(pub(crate) String);

impl std::fmt::Display for ExplainedEio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ExplainedEio {}

#[cfg(all(test, not(unix)))]
#[derive(Debug)]
pub(crate) struct SyntheticEstale;

#[cfg(all(test, not(unix)))]
impl std::fmt::Display for SyntheticEstale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ESTALE")
    }
}

#[cfg(all(test, not(unix)))]
impl std::error::Error for SyntheticEstale {}

#[cfg(all(test, not(unix)))]
#[derive(Debug)]
pub(crate) struct SyntheticPosixEinval;

#[cfg(all(test, not(unix)))]
impl std::fmt::Display for SyntheticPosixEinval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EINVAL")
    }
}

#[cfg(all(test, not(unix)))]
impl std::error::Error for SyntheticPosixEinval {}

#[cfg(all(test, not(unix)))]
fn has_synthetic_error<E: std::error::Error + 'static>(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync + 'static>::is::<E>)
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct SyntheticEremoteio;

#[cfg(test)]
impl std::fmt::Display for SyntheticEremoteio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EREMOTEIO")
    }
}

#[cfg(test)]
impl std::error::Error for SyntheticEremoteio {}

pub(crate) fn is_eremoteio_error(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    let os_match = err.raw_os_error() == Some(libc::EREMOTEIO);
    #[cfg(not(target_os = "linux"))]
    let os_match = {
        let _ = err;
        false
    };
    #[cfg(test)]
    {
        os_match
            || err.get_ref().is_some_and(
                <dyn std::error::Error + Send + Sync + 'static>::is::<SyntheticEremoteio>,
            )
    }
    #[cfg(not(test))]
    {
        os_match
    }
}

pub(crate) fn is_estale_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ESTALE)
    }
    #[cfg(all(test, not(unix)))]
    {
        has_synthetic_error::<SyntheticEstale>(err)
    }
    #[cfg(not(any(unix, test)))]
    {
        let _ = err;
        false
    }
}

pub(crate) fn is_ebusy_error(err: &io::Error) -> bool {
    let base = err.kind() == ErrorKind::ResourceBusy;
    #[cfg(unix)]
    {
        base || err.raw_os_error() == Some(libc::EBUSY)
    }
    #[cfg(not(unix))]
    {
        base
    }
}

pub(crate) fn is_enotdir_error(err: &io::Error) -> bool {
    let base = err.kind() == ErrorKind::NotADirectory;
    #[cfg(unix)]
    {
        base || err.raw_os_error() == Some(libc::ENOTDIR)
    }
    #[cfg(not(unix))]
    {
        base
    }
}

/// Whether `err` says that there is no such path. Any other error leaves that open. The Windows
/// codes are: not ready, bad network path or name, invalid name, bad path name, name too long,
/// and unresolvable name.
pub(crate) fn is_path_absent_error(err: &io::Error) -> bool {
    let base = err.kind() == ErrorKind::NotFound || is_enotdir_error(err);
    #[cfg(unix)]
    {
        base || matches!(err.raw_os_error(), Some(libc::EBADF | libc::ELOOP))
    }
    #[cfg(windows)]
    {
        base || matches!(
            err.raw_os_error(),
            Some(21 | 53 | 67 | 123 | 161 | 206 | 1921)
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        base
    }
}

pub(crate) fn is_eio_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EIO) {
        return true;
    }
    err.get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync + 'static>::is::<ExplainedEio>)
}

pub(crate) fn is_permission_error(err: &io::Error) -> bool {
    if err.kind() == ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
    }
    #[cfg(windows)]
    {
        matches!(
            err.raw_os_error(),
            Some(WIN_ERROR_ACCESS_DENIED | WIN_ERROR_SHARING_VIOLATION)
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

pub(crate) fn is_not_empty_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::DirectoryNotEmpty | ErrorKind::AlreadyExists
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST))
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(WIN_ERROR_DIR_NOT_EMPTY)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

pub(crate) fn is_space_exhausted_errno(err: &io::Error) -> bool {
    let base = err.kind() == ErrorKind::StorageFull;
    #[cfg(unix)]
    {
        base || matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
    }
    #[cfg(not(unix))]
    {
        base
    }
}

pub(crate) fn is_missing_error(err: &io::Error) -> bool {
    err.kind() == ErrorKind::NotFound || is_estale_error(err)
}

pub(crate) fn is_owner_lost_errno(err: &io::Error) -> bool {
    let base = is_missing_error(err) || is_nofollow_or_nonreg_errno(err);
    #[cfg(unix)]
    {
        base || err.raw_os_error() == Some(libc::ENXIO)
    }
    #[cfg(windows)]
    {
        base || matches!(err.raw_os_error(), Some(2 | 3 | 267))
    }
    #[cfg(not(any(unix, windows)))]
    {
        base
    }
}

#[allow(
    unreachable_patterns,
    reason = "ENOTSUP and EOPNOTSUPP alias on Linux but are distinct on macOS/BSD"
)]
pub(crate) fn is_fsync_unsupported_errno(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EINVAL | libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS)
        )
    }
    #[cfg(windows)]
    {
        let win_match = matches!(
            err.raw_os_error(),
            Some(WIN_ERROR_INVALID_FUNCTION | WIN_ERROR_NOT_SUPPORTED)
        );
        #[cfg(test)]
        {
            win_match || has_synthetic_error::<SyntheticPosixEinval>(err)
        }
        #[cfg(not(test))]
        {
            win_match
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

#[cfg(unix)]
pub(crate) fn is_dir_open_unsupported_errno(err: &io::Error) -> bool {
    is_fsync_unsupported_errno(err) || err.raw_os_error() == Some(libc::EISDIR)
}

pub(crate) fn is_linux_smb_transient_error(fs: &dyn FsOps, err: &io::Error, path: &Path) -> bool {
    is_eio_error(err) && fs.is_linux_smb_filesystem(path)
}

// ---- Windows `\\?\` Verbatim Long-Path Normalization ----

/// Normalize an absolute Windows path to a `\\?\` (or `\\?\UNC\`) verbatim path so deep
/// `<lock>/stage-<token>/owner-<token>.json` paths never hit legacy `MAX_PATH` (260).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn normalize_win_verbatim_str(raw: &str) -> String {
    let normalized = raw.replace('/', "\\");
    if normalized.starts_with("\\\\?\\") || normalized.starts_with("\\\\.\\") {
        return normalized;
    }
    if let Some(unc_rest) = normalized.strip_prefix("\\\\") {
        return format!("\\\\?\\UNC\\{unc_rest}");
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return format!("\\\\?\\{normalized}");
    }
    normalized
}

#[cfg(windows)]
fn to_win_verbatim_path(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(s) => PathBuf::from(normalize_win_verbatim_str(s)),
        None => path.to_path_buf(),
    }
}

#[cfg(windows)]
fn to_win_verbatim_wide(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;

    let verbatim = to_win_verbatim_path(path);
    let mut wide: Vec<u16> = verbatim.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "path contains interior NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

#[cfg(windows)]
fn win_error_to_io(err: u32, _path: &Path) -> io::Error {
    #[expect(clippy::cast_possible_wrap, reason = "Win32 error codes fit in i32")]
    let raw = err as i32;
    // Preserve the exact Win32 error code so callers can distinguish ERROR_SHARING_VIOLATION (32),
    // ERROR_FILE_NOT_FOUND (2), ERROR_PATH_NOT_FOUND (3), ERROR_ALREADY_EXISTS (183), etc.,
    // while still getting std's accurate ErrorKind mapping.
    io::Error::from_raw_os_error(raw)
}

#[cfg(windows)]
fn win_rename_file_exclusive_for_retire(src: &Path, dst: &Path) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_RENAME_INFO, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileRenameInfo, OPEN_EXISTING, SetFileInformationByHandle,
    };

    let src_w = to_win_verbatim_wide(src)?;
    let dst_w = to_win_verbatim_wide(dst)?;
    let name_chars = dst_w.len().saturating_sub(1);
    let name_bytes = name_chars
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "destination path too long"))?;
    let name_bytes_u32 = u32::try_from(name_bytes)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "destination path too long"))?;

    // Open `src` with DELETE access while explicitly OMITTING FILE_SHARE_DELETE so two concurrent
    // retirers cannot both obtain handles to the same MFT record before the first rename commits.
    #[expect(
        unsafe_code,
        reason = "Direct Win32 CreateFileW without FILE_SHARE_DELETE for single-winner Rule 4 retire"
    )]
    // SAFETY: `src_w` is a NUL-terminated UTF-16 buffer valid for the duration of the call.
    let handle = unsafe {
        CreateFileW(
            src_w.as_ptr(),
            DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        #[expect(
            unsafe_code,
            reason = "Reading GetLastError() immediately after failed CreateFileW"
        )]
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        return Err(win_error_to_io(err, src));
    }
    let _guard = WinHandle { handle };

    // Allocate an 8-byte-aligned zeroed buffer large enough for FILE_RENAME_INFO + full UTF-16 dst
    // including its trailing NUL. `size_of::<FILE_RENAME_INFO>() + name_bytes` is strictly >=
    // `offset_of!(FILE_RENAME_INFO, FileName) + dst_w.len() * 2` on both 32-bit and 64-bit Windows.
    let total_bytes = std::mem::size_of::<FILE_RENAME_INFO>()
        .checked_add(name_bytes)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "rename info buffer overflow"))?;
    let total_bytes_u32 = u32::try_from(total_bytes)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "rename info buffer overflow"))?;
    let mut aligned_buf = vec![0u64; total_bytes.div_ceil(std::mem::size_of::<u64>())];

    let filename_offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let dst_byte_len = dst_w.len() * std::mem::size_of::<u16>();
    debug_assert!(filename_offset + dst_byte_len <= aligned_buf.len() * std::mem::size_of::<u64>());

    #[expect(
        unsafe_code,
        reason = "Populating aligned variable-length Win32 FILE_RENAME_INFO buffer"
    )]
    // SAFETY:
    // - `aligned_buf` is 8-byte aligned (`align_of::<u64>() >= align_of::<FILE_RENAME_INFO>()`),
    //   zero-initialized (`ReplaceIfExists = FALSE`, `RootDirectory = NULL`), and has byte length
    //   `>= total_bytes >= size_of::<FILE_RENAME_INFO>()`.
    // - `filename_offset + dst_byte_len <= total_bytes`, so copying `dst_w` into `FileName` stays
    //   strictly within the allocated buffer and does not overlap `dst_w`.
    unsafe {
        let info_ptr = aligned_buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info_ptr).Anonymous.Flags = 0;
        (*info_ptr).RootDirectory = std::ptr::null_mut();
        (*info_ptr).FileNameLength = name_bytes_u32;
        let dst_ptr = aligned_buf.as_mut_ptr().cast::<u8>().add(filename_offset);
        std::ptr::copy_nonoverlapping(dst_w.as_ptr().cast::<u8>(), dst_ptr, dst_byte_len);
    }

    #[expect(
        unsafe_code,
        reason = "Direct Win32 SetFileInformationByHandle(FileRenameInfo) exclusive retire rename"
    )]
    // SAFETY: `handle` is an open owned file handle, and `aligned_buf` is a valid initialized
    // `FILE_RENAME_INFO` structure of at least `total_bytes_u32` bytes.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileRenameInfo,
            aligned_buf.as_ptr().cast::<std::ffi::c_void>(),
            total_bytes_u32,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        #[expect(
            unsafe_code,
            reason = "Reading GetLastError() immediately after failed SetFileInformationByHandle"
        )]
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        Err(win_error_to_io(err, dst))
    }
}

// ---- Reusable Layer 1 Resilience Helpers (over `FsOps` + `ClockOps`) ----

pub(crate) fn sleep_positive_secs(clock: &dyn ClockOps, secs: f64) {
    if secs > 0.0 && secs.is_finite() {
        // Round up to the next nanosecond when `Duration::from_secs_f64` truncates downward so
        // sleeping for `remaining = deadline - now` reaches `deadline` in one sleep instead of
        // spinning or taking an extra 1 ns tail iteration.
        let mut dur = Duration::from_secs_f64(secs);
        if dur.as_secs_f64() < secs {
            dur = dur.saturating_add(Duration::from_nanos(1));
        }
        clock.sleep(dur.max(Duration::from_nanos(1)));
    }
}

pub(crate) fn retry_win_permission<T, F>(
    fs: &dyn FsOps,
    clock: &dyn ClockOps,
    deadline: Option<f64>,
    mut op: F,
) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let mut effective_deadline = deadline;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(err) if is_permission_error(&err) && fs.platform_os() == PlatformOs::Win32 => {
                let dl =
                    *effective_deadline.get_or_insert_with(|| clock.monotonic_s() + WIN_RETRY_S);
                let remaining = dl - clock.monotonic_s();
                if remaining <= 0.0 {
                    return Err(err);
                }
                sleep_positive_secs(clock, WIN_RETRY_POLL_S.min(remaining));
            }
            Err(err) => return Err(err),
        }
    }
}

pub(crate) fn revalidate_parent_dir(fs: &dyn FsOps, parent: &Path) {
    revalidate_parent_dir_with_utime(fs, parent, true);
}

pub(crate) fn revalidate_parent_dir_with_utime(
    fs: &(impl FsOps + ?Sized),
    parent: &Path,
    allow_utime: bool,
) {
    if fs.is_verified_local_filesystem(parent) {
        return;
    }
    if allow_utime && fs.platform_os() == PlatformOs::Linux {
        let _ = fs.utime_now(parent, true);
    }
    // Never list a directory on Linux SMB or when `statfs` cannot verify the mount (XF-INS-05).
    if !fs.may_look_into(parent) {
        return;
    }
    let _ = fs.listdir(parent);
}

pub(crate) fn drop_stale_dir_cache(fs: &dyn FsOps, parent: &Path, children: &[&Path]) {
    if fs.is_verified_local_filesystem(parent) {
        return;
    }
    if fs.platform_os() == PlatformOs::Linux {
        for &child in children {
            let _ = touch_dir_nofollow(fs, child);
        }
    }
    revalidate_parent_dir(fs, parent);
}

/// `lstat` of a directory or link. Fails with [`ErrorKind::NotADirectory`] for anything else.
///
/// If Samba gives a new directory the inode number of a deleted file, `cifs.ko` can show the
/// attributes of that file, or `ENOTDIR`, until they expire (`actimeo`, 1 s by default). So a Linux
/// SMB mount must say so for [`SMB_NOT_A_DIR_RECHECK_S`]. If `deadline` comes first, the answer may
/// still be wrong, and this fails with `EIO` instead.
pub(crate) fn lstat_dir_or_recheck_smb(
    fs: &(impl FsOps + ?Sized),
    clock: &dyn ClockOps,
    path: &Path,
    deadline: f64,
) -> io::Result<StatInfo> {
    lstat_dir_or_recheck_smb_mode(fs, clock, path, deadline, false)
}

pub(crate) fn lstat_dir_or_recheck_smb_mode(
    fs: &(impl FsOps + ?Sized),
    clock: &dyn ClockOps,
    path: &Path,
    deadline: f64,
    read_only: bool,
) -> io::Result<StatInfo> {
    let give_up = clock.monotonic_s() + SMB_NOT_A_DIR_RECHECK_S;
    loop {
        match fs.lstat(path) {
            Ok(st) if st.is_symlink_or_reparse || st.is_dir => return Ok(st),
            Err(err) if !is_enotdir_error(&err) => return Err(err),
            _ => {}
        }
        let remaining = give_up.min(deadline) - clock.monotonic_s();
        if !fs.is_linux_smb_filesystem(path) || (remaining <= 0.0 && give_up <= deadline) {
            return Err(io::Error::new(
                ErrorKind::NotADirectory,
                format!("not a directory: {}", path.display()),
            ));
        }
        if remaining <= 0.0 {
            return Err(io::Error::other(ExplainedEio(format!(
                "not a directory, but an SMB mount can say so wrongly for up to \
                 {SMB_NOT_A_DIR_RECHECK_S} s, and the timeout ended before that: {}",
                path.display()
            ))));
        }
        sleep_positive_secs(clock, (5.0 * WIN_RETRY_POLL_S).min(remaining));
        revalidate_parent_dir_with_utime(
            fs,
            path.parent().unwrap_or_else(|| Path::new("")),
            !read_only,
        );
    }
}

/// `lstat` of a regular file (or symlink/non-regular returned to caller for refusal), rechecking
/// transient Linux SMB `ENOTDIR` on the parent path up to [`SMB_NOT_A_DIR_RECHECK_S`].
pub(crate) fn lstat_regular_or_recheck_smb_mode(
    fs: &(impl FsOps + ?Sized),
    clock: &dyn ClockOps,
    path: &Path,
    deadline: f64,
    read_only: bool,
) -> io::Result<StatInfo> {
    let give_up = clock.monotonic_s() + SMB_NOT_A_DIR_RECHECK_S;
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    loop {
        match fs.lstat(path) {
            Ok(st) => return Ok(st),
            Err(err) if !is_enotdir_error(&err) => return Err(err),
            Err(err) => {
                let remaining = give_up.min(deadline) - clock.monotonic_s();
                if !fs.is_linux_smb_filesystem(parent) || (remaining <= 0.0 && give_up <= deadline)
                {
                    return Err(err);
                }
                if remaining <= 0.0 {
                    return Err(io::Error::other(ExplainedEio(format!(
                        "not a directory while checking {}, but an SMB mount can say so wrongly \
                         for up to {SMB_NOT_A_DIR_RECHECK_S} s, and the timeout ended first",
                        path.display()
                    ))));
                }
                sleep_positive_secs(clock, (5.0 * WIN_RETRY_POLL_S).min(remaining));
                revalidate_parent_dir_with_utime(fs, parent, !read_only);
            }
        }
    }
}

/// Zero-open `assert_owned` verification shared by Linux SMB (`XF-INS-05`), mock `FsOps` default
/// implementations, and non-Unix/non-Windows targets. Uses the SMB `ENOTDIR` recheck helpers so
/// transient `cifs.ko` `actimeo` inode-reuse windows do not cause false `LockError::Lost`.
pub(crate) fn verify_owner_file_live_no_open(
    fs: &(impl FsOps + ?Sized),
    clock: &dyn ClockOps,
    lock_path: &Path,
    owner_name: &str,
) -> io::Result<VerifyOwnerResult> {
    let held = lock_path.join(HELD_DIR_NAME);
    let owner_path = held.join(owner_name);
    for (dir_path, label) in [
        (lock_path, "lock container"),
        (held.as_path(), "lock held directory"),
    ] {
        match lstat_dir_or_recheck_smb(fs, clock, dir_path, f64::INFINITY) {
            Ok(st) if st.is_dir && !st.is_symlink_or_reparse => {}
            Ok(_) => {
                return Ok(VerifyOwnerResult::Lost(format!(
                    "{label} is not a real directory"
                )));
            }
            Err(err) if is_owner_lost_errno(&err) => {
                return Ok(VerifyOwnerResult::Lost(format!(
                    "{label} unreachable ({err})"
                )));
            }
            Err(err) => return Err(err),
        }
    }
    match lstat_regular_or_recheck_smb_mode(fs, clock, &owner_path, f64::INFINITY, false) {
        Ok(st) if st.is_file && !st.is_symlink_or_reparse => {}
        Ok(_) => {
            return Ok(VerifyOwnerResult::Lost(String::from(
                "owner record is not a regular file",
            )));
        }
        Err(err) if is_owner_lost_errno(&err) => {
            return Ok(VerifyOwnerResult::Lost(format!(
                "owner record unreachable ({err})"
            )));
        }
        Err(err) => return Err(err),
    }
    match fs.utime_now(&owner_path, false) {
        Ok(()) => Ok(VerifyOwnerResult::Owned),
        Err(err) if is_owner_lost_errno(&err) => Ok(VerifyOwnerResult::Lost(format!(
            "owner record vanished ({err})"
        ))),
        Err(err)
            if is_fsync_unsupported_errno(&err) && fs.is_verified_local_filesystem(lock_path) =>
        {
            Ok(VerifyOwnerResult::Owned)
        }
        Err(err) => Err(err),
    }
}

/// Sets the timestamp of the directory `path`, and returns whether that worked.
///
/// After an error, whatever it is, `lstat` could still show the directory from the cache of a
/// network client, so it is not asked.
pub(crate) fn touch_dir_nofollow(fs: &dyn FsOps, path: &Path) -> bool {
    fs.lstat(path)
        .is_ok_and(|st| st.is_dir && !st.is_symlink_or_reparse)
        && fs.utime_now(path, false).is_ok()
}

/// Sets the timestamp of `owner-<token>.json`. Returns `false` if the error says that no record can
/// be reached at its path, and `true` after any other error, such as a refusal.
pub(crate) fn touch_owner_file_best_effort(
    fs: &dyn FsOps,
    lock_path: &Path,
    owner_name: &str,
) -> bool {
    !fs.utime_now(&lock_path.join(owner_name), false)
        .is_err_and(|err| {
            is_missing_error(&err) || is_enotdir_error(&err) || is_nofollow_errno(&err)
        })
}

// ---- Production `RealFs` Implementation ----

/// Production [`FsOps`] implementation using direct OS syscalls (`libc` / `windows-sys`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RealFs;

#[cfg(unix)]
struct FdGuard {
    fd: libc::c_int,
}

#[cfg(unix)]
impl FdGuard {
    fn new(fd: libc::c_int) -> Self {
        Self { fd }
    }

    fn into_raw(self) -> libc::c_int {
        let fd = self.fd;
        std::mem::forget(self);
        fd
    }
}

#[cfg(unix)]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.fd >= 0 {
            #[expect(unsafe_code, reason = "Closing owned OS file descriptor on RAII drop")]
            // SAFETY: `self.fd` is a valid owned open file descriptor not closed elsewhere.
            let _ = unsafe { libc::close(self.fd) };
        }
    }
}

#[cfg(unix)]
fn path_to_cstring(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "path contains interior NUL byte"))
}

#[cfg(unix)]
fn fsync_fd_if_supported(fd: libc::c_int) -> io::Result<()> {
    #[cfg(test)]
    tests::FSYNC_CALLS.with(|calls| calls.set(calls.get() + 1));
    #[expect(
        unsafe_code,
        reason = "Direct POSIX fsync(2) avoids macOS F_FULLFSYNC latency"
    )]
    // SAFETY: `fd` is a valid open file descriptor borrowed from the caller.
    let result = raw_call(|| unsafe { libc::fsync(fd) });
    match result {
        Err(err) if !is_fsync_unsupported_errno(&err) => Err(err),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn metadata_to_stat_info(meta: &std::fs::Metadata) -> StatInfo {
    use std::os::unix::fs::MetadataExt;

    #[expect(
        clippy::cast_precision_loss,
        reason = "mtime/ctime Unix timestamps with nanoseconds represented as f64 seconds"
    )]
    let mtime_s = (meta.mtime() as f64) + (meta.mtime_nsec() as f64) / 1_000_000_000.0;
    #[expect(
        clippy::cast_precision_loss,
        reason = "mtime/ctime Unix timestamps with nanoseconds represented as f64 seconds"
    )]
    let ctime_s = (meta.ctime() as f64) + (meta.ctime_nsec() as f64) / 1_000_000_000.0;
    let ft = meta.file_type();
    StatInfo {
        is_dir: ft.is_dir(),
        is_file: ft.is_file(),
        is_symlink_or_reparse: ft.is_symlink(),
        size: meta.len(),
        mtime_s,
        ctime_s,
        mode: meta.mode(),
        uid: meta.uid(),
    }
}

#[cfg(windows)]
fn metadata_to_stat_info(meta: &std::fs::Metadata) -> StatInfo {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let ft = meta.file_type();
    let attrs = meta.file_attributes();
    let is_reparse = ft.is_symlink() || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    let mtime_s = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0.0, |d| d.as_secs_f64());
    let ctime_s = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(mtime_s, |d| d.as_secs_f64());
    StatInfo {
        is_dir: ft.is_dir(),
        is_file: ft.is_file(),
        is_symlink_or_reparse: is_reparse,
        size: meta.len(),
        mtime_s,
        ctime_s,
        mode: 0,
        uid: 0,
    }
}

#[cfg(windows)]
fn win_handle_info(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = {
        #[expect(
            unsafe_code,
            reason = "Zero-initializing POD BY_HANDLE_FILE_INFORMATION"
        )]
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a POD C struct.
        unsafe {
            std::mem::zeroed()
        }
    };
    #[expect(
        unsafe_code,
        reason = "Querying GetFileInformationByHandle on open handle"
    )]
    // SAFETY: `handle` is an open handle owned by the caller and `info` is valid mutable memory.
    if unsafe { GetFileInformationByHandle(handle, &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

#[cfg(windows)]
fn win_set_file_time_now(
    handle: windows_sys::Win32::Foundation::HANDLE,
    path: &Path,
) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{FILETIME, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::SetFileTime;

    let unix_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // Windows FILETIME epoch is 1601-01-01 (11_644_473_600 s before 1970-01-01), in 100ns ticks.
    let ticks: u64 = unix_dur
        .as_secs()
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(unix_dur.subsec_nanos() / 100));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Splitting u64 FILETIME into low/high u32"
    )]
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    #[expect(
        unsafe_code,
        reason = "Updating file/directory modification timestamp via Win32 SetFileTime"
    )]
    // SAFETY: `handle` is open with FILE_WRITE_ATTRIBUTES and `&ft` is a valid FILETIME.
    let ok = unsafe { SetFileTime(handle, std::ptr::null(), &raw const ft, &raw const ft) };
    if ok != 0 {
        Ok(())
    } else {
        #[expect(unsafe_code, reason = "Reading GetLastError() after SetFileTime")]
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        Err(win_error_to_io(err, path))
    }
}

#[cfg(unix)]
fn unix_fstat(fd: i32) -> io::Result<libc::stat> {
    #[expect(
        unsafe_code,
        reason = "Zero-initializing POD libc::stat before libc::fstat"
    )]
    // SAFETY: `libc::stat` is a POD C struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    #[expect(unsafe_code, reason = "Calling libc::fstat on owned open fd")]
    // SAFETY: `fd` is open and `st` is valid mutable memory.
    raw_call(|| unsafe { libc::fstat(fd, &raw mut st) })?;
    Ok(st)
}

#[cfg(unix)]
fn unix_fstatat_nofollow(dir_fd: i32, name: &std::ffi::CStr) -> io::Result<libc::stat> {
    #[expect(unsafe_code, reason = "Zero-initializing POD libc::stat")]
    // SAFETY: `libc::stat` is a POD C struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    #[expect(unsafe_code, reason = "Calling libc::fstatat with AT_SYMLINK_NOFOLLOW")]
    // SAFETY: `dir_fd` is open, `name` is NUL-terminated, `st` is valid mutable memory.
    raw_call(|| unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            &raw mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(st)
}

#[cfg(unix)]
fn unix_futimens_now(
    fd: i32,
    ignore_perm: bool,
    allow_unsupported: impl FnOnce() -> bool,
) -> io::Result<Option<String>> {
    #[expect(
        unsafe_code,
        reason = "POSIX futimens(fd, NULL) forces server SETATTR on open fd"
    )]
    // SAFETY: `fd` is open; NULL timespec sets atime/mtime to server now.
    match raw_call(|| unsafe { libc::futimens(fd, std::ptr::null()) }) {
        Ok(_) => Ok(None),
        Err(err) if is_owner_lost_errno(&err) => Ok(Some(format!("vanished on server ({err})"))),
        Err(err)
            if (ignore_perm && matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM)))
                || (is_fsync_unsupported_errno(&err) && allow_unsupported()) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

#[cfg(target_os = "macos")]
fn macos_statfs(path: &Path) -> Option<(u32, [u8; 16])> {
    let c_path = path_to_cstring(path).ok()?;
    let mut st: libc::statfs = {
        #[expect(
            unsafe_code,
            reason = "Zero-initializing C struct statfs before libc::statfs"
        )]
        // SAFETY: `libc::statfs` is a POD C struct.
        unsafe {
            std::mem::zeroed()
        }
    };
    #[expect(
        unsafe_code,
        reason = "Querying macOS statfs(2) MNT_LOCAL flag and fstype"
    )]
    // SAFETY: `c_path` is valid NUL-terminated path and `st` is valid mutable `libc::statfs`.
    raw_call(|| unsafe { libc::statfs(c_path.as_ptr(), &raw mut st) }).ok()?;
    #[expect(clippy::cast_sign_loss, reason = "C char array bytes converted to u8")]
    let fstype_bytes: [u8; 16] = std::array::from_fn(|i| st.f_fstypename[i] as u8);
    Some((st.f_flags, fstype_bytes))
}

#[cfg(target_os = "linux")]
fn linux_statfs_magic(path: &Path) -> Option<u64> {
    let c_path = path_to_cstring(path).ok()?;
    let mut st: libc::statfs = {
        #[expect(
            unsafe_code,
            reason = "Zero-initializing C struct statfs before libc::statfs call"
        )]
        // SAFETY: `libc::statfs` is a POD C struct where all-zero bytes are valid.
        unsafe {
            std::mem::zeroed()
        }
    };
    #[expect(
        unsafe_code,
        reason = "Querying Linux statfs(2) filesystem superblock magic"
    )]
    // SAFETY: `c_path` is a valid NUL-terminated path and `st` is a valid mutable `libc::statfs`.
    raw_call(|| unsafe { libc::statfs(c_path.as_ptr(), &raw mut st) }).ok()?;
    #[allow(
        clippy::cast_sign_loss,
        clippy::unnecessary_cast,
        reason = "statfs.f_type varies between signed/unsigned and 32/64-bit across Linux ABIs"
    )]
    Some((st.f_type as u64) & 0xFFFF_FFFF)
}

#[cfg(target_os = "linux")]
fn linux_mount_id(path: &Path) -> Option<String> {
    let c_path = path_to_cstring(path).ok()?;
    #[expect(
        unsafe_code,
        reason = "Opening Linux O_PATH reference fd to read /proc/self/fdinfo"
    )]
    // SAFETY: `c_path` is a valid NUL-terminated C string; O_PATH | O_CLOEXEC takes no mode arg.
    let fd =
        raw_call(|| unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) }).ok()?;
    let _guard = FdGuard::new(fd);
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    protocol::parse_linux_fdinfo_mnt_id(&info)
}

#[cfg(target_os = "linux")]
fn linux_mount_fstype(path: &Path) -> Option<String> {
    linux_mount_fstype_at(Path::new("/proc/self/mountinfo"), path)
}

#[cfg(target_os = "linux")]
fn linux_mount_fstype_at(mountinfo: &Path, path: &Path) -> Option<String> {
    let mount_id = linux_mount_id(path)?;
    let raw = std::fs::read(mountinfo).ok()?;
    let text = String::from_utf8_lossy(&raw);
    protocol::parse_linux_mountinfo_fstype(&text, &mount_id)
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinuxMountKind {
    Other,
    LinuxSmb,
    Unknown,
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn linux_mount_kind_with(
    path: &Path,
    lstat_fn: impl Fn(&Path) -> io::Result<StatInfo>,
    statfs_fn: impl Fn(&Path) -> Option<u64>,
) -> LinuxMountKind {
    let parent_magic = || path.parent().and_then(&statfs_fn);
    let magic = match lstat_fn(path) {
        Ok(st) if st.is_symlink_or_reparse => parent_magic(),
        Err(err) if err.kind() == ErrorKind::NotFound || is_enotdir_error(&err) => parent_magic(),
        Ok(_) => match statfs_fn(path) {
            Some(m) => Some(m),
            None => match parent_magic() {
                Some(m) if LINUX_SMB_FS_MAGICS.contains(&m) => return LinuxMountKind::LinuxSmb,
                other => match lstat_fn(path) {
                    // Fall back to a non-SMB parent ONLY if `path` vanished after the first lstat.
                    Err(err) if err.kind() == ErrorKind::NotFound || is_enotdir_error(&err) => {
                        other
                    }
                    _ => return LinuxMountKind::Unknown,
                },
            },
        },
        Err(_) => match statfs_fn(path) {
            Some(m) => Some(m),
            None => match parent_magic() {
                Some(m) if LINUX_SMB_FS_MAGICS.contains(&m) => return LinuxMountKind::LinuxSmb,
                _ => return LinuxMountKind::Unknown,
            },
        },
    };
    match magic {
        None => LinuxMountKind::Unknown,
        Some(m) if LINUX_SMB_FS_MAGICS.contains(&m) => LinuxMountKind::LinuxSmb,
        Some(_) => LinuxMountKind::Other,
    }
}

/// Whether both `statfs` and `mountinfo` name a local file system.
#[cfg(target_os = "linux")]
fn is_verified_local_linux_with(
    path: &Path,
    magic: impl Fn(&Path) -> Option<u64>,
    fstype: impl Fn(&Path) -> Option<String>,
) -> bool {
    magic(path)
        .filter(|magic| protocol::LINUX_LOCAL_FS_MAGICS.contains(magic))
        .is_some_and(|magic| protocol::is_linux_local_fs(Some(magic), fstype(path).as_deref()))
}

#[cfg(windows)]
struct WinHandle {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for WinHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            #[expect(unsafe_code, reason = "Closing owned Win32 HANDLE on RAII drop")]
            // SAFETY: `self.handle` is a valid owned Win32 handle not closed elsewhere.
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }
}

#[cfg(windows)]
fn win_flush_handle(handle: windows_sys::Win32::Foundation::HANDLE) -> io::Result<()> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;

    #[expect(
        unsafe_code,
        reason = "Calling Win32 FlushFileBuffers on owned open file handle"
    )]
    // SAFETY: `handle` is an open file handle owned by the caller.
    let ok = unsafe { FlushFileBuffers(handle) };
    if ok != 0 {
        return Ok(());
    }
    #[expect(
        unsafe_code,
        reason = "Reading thread-local Win32 GetLastError() after failed call"
    )]
    // SAFETY: `GetLastError` has no preconditions.
    let err = unsafe { GetLastError() };
    #[expect(clippy::cast_possible_wrap, reason = "Win32 error codes fit in i32")]
    let io_err = io::Error::from_raw_os_error(err as i32);
    if is_fsync_unsupported_errno(&io_err) {
        Ok(())
    } else {
        Err(io_err)
    }
}

/// The names of the first `max_scan` entries. Later entries are not even read.
pub(crate) fn first_entry_names(
    entries: impl Iterator<Item = io::Result<std::fs::DirEntry>>,
    max_scan: usize,
) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in entries.take(max_scan) {
        match entry {
            Ok(e) => names.push(e.file_name().to_string_lossy().into_owned()),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(names)
}

impl FsOps for RealFs {
    fn platform_os(&self) -> PlatformOs {
        PlatformOs::current()
    }

    fn lstat(&self, path: &Path) -> io::Result<StatInfo> {
        #[cfg(windows)]
        let meta = std::fs::symlink_metadata(to_win_verbatim_path(path))?;
        #[cfg(not(windows))]
        let meta = std::fs::symlink_metadata(path)?;
        Ok(metadata_to_stat_info(&meta))
    }

    fn stat(&self, path: &Path) -> io::Result<StatInfo> {
        #[cfg(windows)]
        let meta = std::fs::metadata(to_win_verbatim_path(path))?;
        #[cfg(not(windows))]
        let meta = std::fs::metadata(path)?;
        Ok(metadata_to_stat_info(&meta))
    }

    fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(mode).create(path)
        }
        #[cfg(windows)]
        {
            let _ = mode;
            std::fs::create_dir(to_win_verbatim_path(path))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = mode;
            std::fs::create_dir(path)
        }
    }

    fn mkdir_all(&self, path: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            std::fs::create_dir_all(to_win_verbatim_path(path))
        }
        #[cfg(not(windows))]
        {
            std::fs::create_dir_all(path)
        }
    }

    fn mkdir_all_mode(&self, path: &Path, mode: u32) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(mode)
                .create(path)
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            self.mkdir_all(path)
        }
    }

    fn rmdir(&self, path: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            std::fs::remove_dir(to_win_verbatim_path(path))
        }
        #[cfg(not(windows))]
        {
            std::fs::remove_dir(path)
        }
    }

    fn unlink(&self, path: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            std::fs::remove_file(to_win_verbatim_path(path))
        }
        #[cfg(not(windows))]
        {
            std::fs::remove_file(path)
        }
    }

    fn rename(&self, src: &Path, dst: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            // NEVER use `std::fs::rename` on Windows: it passes MOVEFILE_REPLACE_EXISTING and
            // falls back to POSIX-replace SetFileInformationByHandle, which can overwrite a
            // symlink or NTFS junction. Always invoke MoveFileExW(src, dst, 0) directly.
            use windows_sys::Win32::Foundation::GetLastError;
            use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

            let src_w = to_win_verbatim_wide(src)?;
            let dst_w = to_win_verbatim_wide(dst)?;
            #[expect(
                unsafe_code,
                reason = "Direct Win32 MoveFileExW(..., 0) non-replacing rename"
            )]
            // SAFETY: Both `src_w` and `dst_w` are NUL-terminated UTF-16 buffers valid for the call.
            let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
            if ok != 0 {
                Ok(())
            } else {
                #[expect(
                    unsafe_code,
                    reason = "Reading GetLastError() immediately after failed MoveFileExW"
                )]
                // SAFETY: `GetLastError` has no preconditions.
                let err = unsafe { GetLastError() };
                Err(win_error_to_io(err, dst))
            }
        }
        #[cfg(not(windows))]
        {
            std::fs::rename(src, dst)
        }
    }

    fn rename_file_for_retire(&self, src: &Path, dst: &Path) -> io::Result<()> {
        #[cfg(windows)]
        {
            win_rename_file_exclusive_for_retire(src, dst)
        }
        #[cfg(not(windows))]
        {
            self.rename(src, dst)
        }
    }

    fn listdir(&self, path: &Path) -> io::Result<Vec<String>> {
        #[cfg(windows)]
        let iter = std::fs::read_dir(to_win_verbatim_path(path))?;
        #[cfg(not(windows))]
        let iter = std::fs::read_dir(path)?;
        let mut names = Vec::new();
        for entry in iter {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    fn scan_dir_names(&self, path: &Path, max_scan: usize) -> io::Result<Vec<String>> {
        #[cfg(windows)]
        let iter = std::fs::read_dir(to_win_verbatim_path(path))?;
        #[cfg(not(windows))]
        let iter = std::fs::read_dir(path)?;
        first_entry_names(iter, max_scan)
    }

    fn write_exclusive_file(
        &self,
        path: &Path,
        data: &[u8],
        mode: u32,
        fsync: bool,
    ) -> io::Result<()> {
        #[cfg(unix)]
        {
            let c_path = path_to_cstring(path)?;
            let flags =
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            #[expect(
                unsafe_code,
                reason = "Exclusive O_CREAT|O_EXCL|O_NOFOLLOW open with mode 0o664 and checked close(2)"
            )]
            // SAFETY: `c_path` is a valid NUL-terminated C string and `mode` is passed as `c_uint` for O_CREAT.
            let fd =
                raw_call(|| unsafe { libc::open(c_path.as_ptr(), flags, mode as libc::c_uint) })?;
            let guard = FdGuard::new(fd);

            let mut written = 0usize;
            while written < data.len() {
                let remaining = &data[written..];
                #[expect(unsafe_code, reason = "Writing staged owner record bytes to owned fd")]
                // SAFETY: `fd` is open for writing and `remaining` is a valid readable slice.
                let n = raw_call(|| unsafe {
                    libc::write(guard.fd, remaining.as_ptr().cast(), remaining.len())
                })?;
                if n == 0 {
                    return Err(io::Error::other(
                        "short write while staging lock owner record",
                    ));
                }
                #[expect(clippy::cast_sign_loss, reason = "n > 0 verified immediately above")]
                {
                    written += n as usize;
                }
            }

            if fsync {
                fsync_fd_if_supported(guard.fd)?;
            }

            checked_close_guard(guard)?;
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::io::Write;
            use std::os::windows::io::AsRawHandle;

            let _ = mode;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(to_win_verbatim_path(path))?;
            file.write_all(data)?;
            if fsync {
                win_flush_handle(file.as_raw_handle())?;
            }
            drop(file);
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            use std::io::Write;
            let _ = mode;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            file.write_all(data)?;
            if fsync {
                #[expect(clippy::disallowed_methods, reason = "no `fsync` binding here")]
                file.sync_all()?;
            }
            Ok(())
        }
    }

    fn fsync_dir_if_supported(&self, path: &Path) -> io::Result<bool> {
        #[cfg(unix)]
        {
            let c_path = path_to_cstring(path)?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            #[expect(
                unsafe_code,
                reason = "Opening directory with O_DIRECTORY|O_NOFOLLOW for fsync(2)"
            )]
            // SAFETY: `c_path` is a valid NUL-terminated C string; O_RDONLY takes no mode arg.
            let fd = match raw_call(|| unsafe { libc::open(c_path.as_ptr(), flags) }) {
                Ok(fd) => fd,
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
                Err(err) if is_dir_open_unsupported_errno(&err) => return Ok(true),
                Err(err) => return Err(err),
            };
            let guard = FdGuard::new(fd);
            fsync_fd_if_supported(guard.fd)?;
            checked_close_guard(guard)?;
            Ok(true)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Ok(true)
        }
    }

    fn read_regular_file(&self, path: &Path, max_bytes: usize) -> io::Result<ReadRegularResult> {
        #[cfg(unix)]
        {
            let c_path = path_to_cstring(path)?;
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
            #[expect(
                unsafe_code,
                reason = "Non-blocking O_NOFOLLOW open prevents hanging on planted FIFOs or following symlinks"
            )]
            // SAFETY: `c_path` is a valid NUL-terminated C string.
            let fd = match raw_call(|| unsafe { libc::open(c_path.as_ptr(), flags) }) {
                Ok(fd) => fd,
                Err(err) if is_nofollow_or_nonreg_errno(&err) => {
                    return Ok(ReadRegularResult::Invalid);
                }
                Err(err) => return Err(err),
            };
            let guard = FdGuard::new(fd);

            let mut st: libc::stat = {
                #[expect(
                    unsafe_code,
                    reason = "Zero-initializing C struct stat before libc::fstat"
                )]
                // SAFETY: `libc::stat` is a POD C struct.
                unsafe {
                    std::mem::zeroed()
                }
            };
            #[expect(unsafe_code, reason = "Calling libc::fstat on owned open fd")]
            // SAFETY: `guard.fd` is an open fd and `st` is valid mutable memory.
            raw_call(|| unsafe { libc::fstat(guard.fd, &raw mut st) })?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Ok(ReadRegularResult::Invalid);
            }
            #[expect(clippy::cast_sign_loss, reason = "checked st_size >= 0 before casting")]
            if st.st_size >= 0 && (st.st_size as u64) > (max_bytes as u64) {
                return Ok(ReadRegularResult::Oversized);
            }

            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            while raw.len() <= max_bytes {
                let want = (max_bytes + 1 - raw.len()).min(buf.len());
                #[expect(unsafe_code, reason = "Bounded libc::read on verified regular file fd")]
                // SAFETY: `guard.fd` is a valid open fd and `buf[..want]` is writable.
                let n =
                    raw_call(|| unsafe { libc::read(guard.fd, buf.as_mut_ptr().cast(), want) })?;
                if n == 0 {
                    break;
                }
                #[expect(clippy::cast_sign_loss, reason = "n > 0 verified immediately above")]
                raw.extend_from_slice(&buf[..(n as usize)]);
            }
            if raw.len() > max_bytes {
                return Ok(ReadRegularResult::Oversized);
            }
            Ok(ReadRegularResult::Ok(raw))
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{
                GENERIC_READ, GetLastError, INVALID_HANDLE_VALUE,
            };
            use windows_sys::Win32::Storage::FileSystem::{
                CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
                FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile,
            };

            let path_w = to_win_verbatim_wide(path)?;
            #[expect(
                unsafe_code,
                reason = "Opening file with FILE_FLAG_OPEN_REPARSE_POINT for atomic reparse verification"
            )]
            // SAFETY: `path_w` is a valid NUL-terminated UTF-16 string.
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                    std::ptr::null_mut(),
                )
            };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                #[expect(
                    unsafe_code,
                    reason = "Reading GetLastError() after CreateFileW failure"
                )]
                // SAFETY: `GetLastError` has no preconditions.
                let err = unsafe { GetLastError() };
                return Err(win_error_to_io(err, path));
            }
            let guard = WinHandle { handle };

            let info = win_handle_info(guard.handle)?;
            if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                != 0
            {
                return Ok(ReadRegularResult::Invalid);
            }
            let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
            if size > max_bytes as u64 {
                return Ok(ReadRegularResult::Oversized);
            }

            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            while raw.len() <= max_bytes {
                let want = (max_bytes + 1 - raw.len()).min(buf.len());
                #[expect(clippy::cast_possible_truncation, reason = "want <= 8192 fits in u32")]
                let want_u32 = want as u32;
                let mut nread: u32 = 0;
                #[expect(
                    unsafe_code,
                    reason = "Bounded Win32 ReadFile on verified regular file handle"
                )]
                // SAFETY: `guard.handle` is open and `buf[..want]` is writable.
                let ok = unsafe {
                    ReadFile(
                        guard.handle,
                        buf.as_mut_ptr(),
                        want_u32,
                        &raw mut nread,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    #[expect(unsafe_code, reason = "Reading GetLastError() after ReadFile failure")]
                    // SAFETY: `GetLastError` has no preconditions.
                    let err = unsafe { GetLastError() };
                    return Err(win_error_to_io(err, path));
                }
                if nread == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..(nread as usize)]);
            }
            if raw.len() > max_bytes {
                return Ok(ReadRegularResult::Oversized);
            }
            Ok(ReadRegularResult::Ok(raw))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let st = self.lstat(path)?;
            if st.is_symlink_or_reparse || !st.is_file {
                return Ok(ReadRegularResult::Invalid);
            }
            if st.size > max_bytes as u64 {
                return Ok(ReadRegularResult::Oversized);
            }
            let raw = std::fs::read(path)?;
            if raw.len() > max_bytes {
                return Ok(ReadRegularResult::Oversized);
            }
            Ok(ReadRegularResult::Ok(raw))
        }
    }

    fn utime_now(&self, path: &Path, follow_symlinks: bool) -> io::Result<()> {
        #[cfg(unix)]
        {
            let c_path = path_to_cstring(path)?;
            let flags = if follow_symlinks {
                0
            } else {
                libc::AT_SYMLINK_NOFOLLOW
            };
            #[expect(
                unsafe_code,
                reason = "POSIX utimensat with NULL timespec uses server clock without following symlinks"
            )]
            // SAFETY: `c_path` is a valid NUL-terminated C string; NULL timespec sets mtime/atime to now.
            raw_call(|| unsafe {
                libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), std::ptr::null(), flags)
            })?;
            Ok(())
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
            use windows_sys::Win32::Storage::FileSystem::{
                CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
                FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
                OPEN_EXISTING,
            };

            let path_w = to_win_verbatim_wide(path)?;
            let flags = if follow_symlinks {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
            };
            #[expect(
                unsafe_code,
                reason = "Opening handle with FILE_WRITE_ATTRIBUTES for SetFileTime"
            )]
            // SAFETY: `path_w` is a valid NUL-terminated UTF-16 string.
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    FILE_WRITE_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    flags,
                    std::ptr::null_mut(),
                )
            };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                #[expect(unsafe_code, reason = "Reading GetLastError() after CreateFileW")]
                // SAFETY: `GetLastError` has no preconditions.
                let err = unsafe { GetLastError() };
                return Err(win_error_to_io(err, path));
            }
            let guard = WinHandle { handle };
            win_set_file_time_now(guard.handle, path)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, follow_symlinks);
            Ok(())
        }
    }

    fn verify_owner_file_live(
        &self,
        clock: &dyn ClockOps,
        lock_path: &Path,
        owner_name: &str,
    ) -> io::Result<VerifyOwnerResult> {
        #[cfg(unix)]
        {
            // Obey XF-INS-05 on Linux SMB: never open `owner-<token>.json` inside `<lock>/held/`.
            if !self.may_look_into(lock_path) {
                return verify_owner_file_live_no_open(self, clock, lock_path, owner_name);
            }

            let lock_cstr = path_to_cstring(lock_path)?;
            let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            #[expect(
                unsafe_code,
                reason = "Opening lock container directory with O_DIRECTORY|O_NOFOLLOW"
            )]
            // SAFETY: `lock_cstr` is a valid NUL-terminated C string.
            let container_fd =
                match raw_call(|| unsafe { libc::open(lock_cstr.as_ptr(), dir_flags) }) {
                    Ok(fd) => FdGuard::new(fd),
                    Err(err) if is_owner_lost_errno(&err) => {
                        return Ok(VerifyOwnerResult::Lost(format!(
                            "lock container unreachable ({err})"
                        )));
                    }
                    Err(err) => return Err(err),
                };

            let c_held =
                std::ffi::CString::new(HELD_DIR_NAME).expect("HELD_DIR_NAME contains no NUL bytes");
            #[expect(
                unsafe_code,
                reason = "Opening <lock>/held relative to container_fd with O_DIRECTORY|O_NOFOLLOW"
            )]
            // SAFETY: `container_fd.fd` is an open directory fd and `c_held` is NUL-terminated.
            let held_fd = match raw_call(|| unsafe {
                libc::openat(container_fd.fd, c_held.as_ptr(), dir_flags)
            }) {
                Ok(fd) => FdGuard::new(fd),
                Err(err) if is_owner_lost_errno(&err) => {
                    return Ok(VerifyOwnerResult::Lost(format!(
                        "lock held directory unreachable ({err})"
                    )));
                }
                Err(err) if err.raw_os_error() == Some(libc::EACCES) => {
                    match unix_fstatat_nofollow(container_fd.fd, &c_held) {
                        Ok(hst) => {
                            #[expect(
                                unsafe_code,
                                reason = "Reading effective UID via libc::geteuid"
                            )]
                            // SAFETY: `geteuid` has no preconditions.
                            let euid = unsafe { libc::geteuid() };
                            if (hst.st_mode & libc::S_IFMT) == libc::S_IFDIR
                                && hst.st_uid != euid
                                && (hst.st_mode & 0o700) != 0
                            {
                                return Ok(VerifyOwnerResult::Lost(String::from(
                                    "lock held directory is owned by another user",
                                )));
                            }
                        }
                        Err(stat_err) if is_owner_lost_errno(&stat_err) => {
                            return Ok(VerifyOwnerResult::Lost(format!(
                                "lock held directory unreachable ({stat_err})"
                            )));
                        }
                        Err(_) => {}
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };

            // Server-authoritative SETATTR on `<lock>/held`; ignore EACCES/EPERM so
            // `openat(held_fd, owner_name)` still classifies multi-user takeovers as Lost.
            // Suppress unsupported-utime errors only on verified local filesystems (evaluated
            // lazily on error so the happy path avoids reading `/proc/self/mountinfo`).
            let mut verified_local: Option<bool> = None;
            let mut is_local = || {
                *verified_local.get_or_insert_with(|| self.is_verified_local_filesystem(lock_path))
            };
            if let Some(reason) = unix_futimens_now(held_fd.fd, true, &mut is_local)? {
                return Ok(VerifyOwnerResult::Lost(format!(
                    "lock held directory {reason}"
                )));
            }

            let c_owner = std::ffi::CString::new(owner_name)
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "owner_name contains NUL"))?;
            let owner_flags =
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
            #[expect(
                unsafe_code,
                reason = "Non-blocking O_NOFOLLOW openat prevents FIFO hangs and symlink following"
            )]
            // SAFETY: `held_fd.fd` is an open directory fd and `c_owner` is NUL-terminated.
            let owner_fd = match raw_call(|| unsafe {
                libc::openat(held_fd.fd, c_owner.as_ptr(), owner_flags)
            }) {
                Ok(fd) => FdGuard::new(fd),
                Err(err) if is_owner_lost_errno(&err) => {
                    return Ok(VerifyOwnerResult::Lost(format!(
                        "owner record unreachable ({err})"
                    )));
                }
                Err(err) if err.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                    // macOS/BSD `open(2)` returns EOPNOTSUPP on a Unix domain socket (Linux returns ENXIO).
                    match unix_fstatat_nofollow(held_fd.fd, &c_owner) {
                        Ok(ost) if (ost.st_mode & libc::S_IFMT) != libc::S_IFREG => {
                            return Ok(VerifyOwnerResult::Lost(String::from(
                                "owner record is not a regular file",
                            )));
                        }
                        Err(stat_err) if is_owner_lost_errno(&stat_err) => {
                            return Ok(VerifyOwnerResult::Lost(format!(
                                "owner record unreachable ({stat_err})"
                            )));
                        }
                        _ => return Err(err),
                    }
                }
                Err(err) => return Err(err),
            };

            let fst = match unix_fstat(owner_fd.fd) {
                Ok(st) => st,
                Err(err) if is_owner_lost_errno(&err) => {
                    return Ok(VerifyOwnerResult::Lost(format!(
                        "owner record vanished ({err})"
                    )));
                }
                Err(err) => return Err(err),
            };
            if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Ok(VerifyOwnerResult::Lost(String::from(
                    "owner record is not a regular file",
                )));
            }
            if let Some(reason) = unix_futimens_now(owner_fd.fd, false, &mut is_local)? {
                return Ok(VerifyOwnerResult::Lost(format!("owner record {reason}")));
            }
            let lst = match unix_fstatat_nofollow(held_fd.fd, &c_owner) {
                Ok(st) => st,
                Err(err) if is_owner_lost_errno(&err) => {
                    return Ok(VerifyOwnerResult::Lost(format!(
                        "owner record was retired or removed ({err})"
                    )));
                }
                Err(err) => return Err(err),
            };
            if (lst.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino)
            {
                return Ok(VerifyOwnerResult::Lost(String::from(
                    "owner record was replaced or retired",
                )));
            }
            Ok(VerifyOwnerResult::Owned)
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
            use windows_sys::Win32::Storage::FileSystem::{
                CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
                FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
            };

            let deadline = clock.monotonic_s() + 0.05;
            let held = lock_path.join(HELD_DIR_NAME);
            for (dir_path, label) in [
                (lock_path, "lock container"),
                (held.as_path(), "lock held directory"),
            ] {
                match retry_win_permission(self, clock, Some(deadline), || self.lstat(dir_path)) {
                    Ok(st) if st.is_dir && !st.is_symlink_or_reparse => {}
                    Ok(_) => {
                        return Ok(VerifyOwnerResult::Lost(format!(
                            "{label} is not a real directory"
                        )));
                    }
                    Err(err) if is_owner_lost_errno(&err) => {
                        return Ok(VerifyOwnerResult::Lost(format!(
                            "{label} unreachable ({err})"
                        )));
                    }
                    Err(err) => return Err(err),
                }
            }

            let owner_path = held.join(owner_name);
            let owner_w = to_win_verbatim_wide(&owner_path)?;
            retry_win_permission(self, clock, Some(deadline), || {
                #[expect(
                    unsafe_code,
                    reason = "Opening owner file with FILE_WRITE_ATTRIBUTES | FILE_FLAG_OPEN_REPARSE_POINT"
                )]
                // SAFETY: `owner_w` is a valid NUL-terminated UTF-16 string.
                let handle = unsafe {
                    CreateFileW(
                        owner_w.as_ptr(),
                        FILE_WRITE_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                        std::ptr::null_mut(),
                    )
                };
                if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                    #[expect(unsafe_code, reason = "Reading GetLastError() after CreateFileW")]
                    // SAFETY: `GetLastError` has no preconditions.
                    let err = win_error_to_io(unsafe { GetLastError() }, &owner_path);
                    if is_owner_lost_errno(&err) {
                        return Ok(VerifyOwnerResult::Lost(String::from(
                            "owner record is absent",
                        )));
                    }
                    return Err(err);
                }
                let guard = WinHandle { handle };
                let info = match win_handle_info(guard.handle) {
                    Ok(info) => info,
                    Err(err) if is_owner_lost_errno(&err) => {
                        return Ok(VerifyOwnerResult::Lost(String::from(
                            "owner record vanished",
                        )));
                    }
                    Err(err) => return Err(err),
                };
                if (info.dwFileAttributes
                    & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                    != 0
                {
                    return Ok(VerifyOwnerResult::Lost(String::from(
                        "owner record is not a regular file",
                    )));
                }
                match win_set_file_time_now(guard.handle, &owner_path) {
                    Ok(()) => Ok(VerifyOwnerResult::Owned),
                    Err(err) if is_owner_lost_errno(&err) => Ok(VerifyOwnerResult::Lost(
                        String::from("owner record vanished"),
                    )),
                    // Windows does not classify local vs SMB paths via
                    // `is_verified_local_filesystem`, so fail closed on SetFileTime errors
                    // rather than confirming ownership without server validation.
                    Err(err) => Err(err),
                }
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            verify_owner_file_live_no_open(self, clock, lock_path, owner_name)
        }
    }

    fn is_verified_local_filesystem(&self, path: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            is_verified_local_linux_with(path, linux_statfs_magic, linux_mount_fstype)
        }
        #[cfg(target_os = "macos")]
        {
            macos_statfs(path)
                .is_some_and(|(flags, fstype)| protocol::is_macos_local_fs(flags, &fstype))
        }
        // Windows has no boot ID and so no earlier-boot reclaim, and `revalidate_parent_dir` may
        // list a local directory there.
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = path;
            false
        }
    }

    fn is_linux_smb_filesystem(&self, path: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            linux_mount_kind_with(path, |p| self.lstat(p), linux_statfs_magic)
                == LinuxMountKind::LinuxSmb
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (path, LINUX_SMB_FS_MAGICS);
            false
        }
    }

    fn may_look_into(&self, path: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            linux_mount_kind_with(path, |p| self.lstat(p), linux_statfs_magic)
                == LinuxMountKind::Other
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            true
        }
    }

    fn is_linux_fuse_mount(&self, dir: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            linux_statfs_magic(dir) == Some(LINUX_FUSE_FS_MAGIC)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (dir, LINUX_FUSE_FS_MAGIC);
            false
        }
    }

    fn may_write_dir(&self, path: &Path) -> bool {
        #[cfg(unix)]
        {
            path_to_cstring(path).is_ok_and(|cstr| {
                raw_call(|| {
                    #[expect(unsafe_code, reason = "std has no equivalent of faccessat(2)")]
                    // SAFETY: `cstr` is a valid NUL-terminated string.
                    unsafe {
                        libc::faccessat(
                            libc::AT_FDCWD,
                            cstr.as_ptr(),
                            libc::W_OK | libc::X_OK,
                            libc::AT_EACCESS,
                        )
                    }
                })
                .is_ok()
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            true
        }
    }

    fn current_euid(&self) -> Option<u32> {
        #[cfg(unix)]
        {
            #[expect(
                unsafe_code,
                reason = "Reading effective UID for POSIX sticky-parent ownership check (XF-PUB-08)"
            )]
            // SAFETY: `libc::geteuid` has no preconditions.
            Some(unsafe { libc::geteuid() })
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    fn realpath(&self, path: &Path) -> PathBuf {
        #[cfg(windows)]
        {
            std::fs::canonicalize(to_win_verbatim_path(path)).unwrap_or_else(|_| path.to_path_buf())
        }
        #[cfg(not(windows))]
        {
            retry_eintr(|| std::fs::canonicalize(path)).unwrap_or_else(|_| path.to_path_buf())
        }
    }

    fn fill_random_bytes(&self, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            #[expect(
                unsafe_code,
                reason = "Filling CSPRNG entropy via macOS arc4random_buf"
            )]
            // SAFETY: `buf` is a valid mutable byte slice of length `buf.len()`.
            unsafe {
                libc::arc4random_buf(buf.as_mut_ptr().cast(), buf.len());
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let mut offset = 0usize;
            while offset < buf.len() {
                let rem = &mut buf[offset..];
                #[expect(unsafe_code, reason = "Filling CSPRNG entropy via Linux getrandom(2)")]
                // SAFETY: `rem` is a valid mutable byte slice of length `rem.len()`.
                let n = match raw_call(|| unsafe {
                    libc::getrandom(rem.as_mut_ptr().cast(), rem.len(), 0)
                }) {
                    Ok(n) => n,
                    Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {
                        use std::io::Read;
                        let mut f = std::fs::File::open("/dev/urandom")?;
                        f.read_exact(rem)?;
                        return Ok(());
                    }
                    Err(err) => return Err(err),
                };
                if n == 0 {
                    return Err(io::Error::other("getrandom(2) returned 0 bytes"));
                }
                #[expect(clippy::cast_sign_loss, reason = "n > 0 verified above")]
                {
                    offset += n as usize;
                }
            }
            Ok(())
        }
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
        {
            use std::io::Read;
            let mut f = std::fs::File::open("/dev/urandom")?;
            f.read_exact(buf)?;
            Ok(())
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Security::Cryptography::{
                BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
            };

            let len_u32 = u32::try_from(buf.len())
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "random buffer too large"))?;
            #[expect(
                unsafe_code,
                reason = "Filling CSPRNG entropy via Win32 BCryptGenRandom"
            )]
            // SAFETY: NULL algorithm handle with BCRYPT_USE_SYSTEM_PREFERRED_RNG fills `buf`.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    buf.as_mut_ptr(),
                    len_u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status == 0 {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
                )))
            }
        }
    }
}

#[cfg(unix)]
fn checked_close_guard_with<F>(guard: FdGuard, close_fn: F) -> io::Result<()>
where
    F: FnOnce(libc::c_int) -> io::Result<()>,
{
    // Detach fd BEFORE close(2) so NFS writeback errors propagate and `FdGuard::drop`
    // never double-closes the descriptor.
    let raw_fd = guard.into_raw();
    match close_fn(raw_fd) {
        // The descriptor is closed, and its number may be in use again.
        Err(err) if err.kind() == ErrorKind::Interrupted => Ok(()),
        result => result,
    }
}

#[cfg(unix)]
fn checked_close_guard(guard: FdGuard) -> io::Result<()> {
    checked_close_guard_with(guard, |raw_fd| {
        #[expect(
            unsafe_code,
            reason = "Explicit checked single close(2) to propagate NFS writeback errors"
        )]
        // SAFETY: `raw_fd` was detached from `FdGuard` and is closed exactly once here.
        let rc = unsafe { libc::close(raw_fd) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(test)]
        if let Some(count) = INTERRUPTED_CLOSES.get() {
            INTERRUPTED_CLOSES.set(Some(count + 1));
            return Err(ErrorKind::Interrupted.into());
        }
        Ok(())
    })
}

#[cfg(all(test, unix))]
thread_local! {
    /// If set, every checked close on this thread closes its descriptor and then reports
    /// `EINTR`. The value is their number.
    pub(crate) static INTERRUPTED_CLOSES: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    thread_local! {
        /// Number of `fsync` calls that `RealFs` made on this thread.
        pub(super) static FSYNC_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(unix)]
    #[test]
    fn unix_checked_close_propagates_enospc_once_without_double_close() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("checked_close.tmp");
        let c_path = path_to_cstring(&target).unwrap();
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        #[expect(
            unsafe_code,
            reason = "Opening test fd for checked single-close verification"
        )]
        let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0o600 as libc::c_uint) };
        assert!(fd >= 0);

        let guard = FdGuard::new(fd);
        let mut close_calls = 0usize;
        let err = checked_close_guard_with(guard, |raw_fd| {
            close_calls += 1;
            #[expect(unsafe_code, reason = "Closing test fd once and simulating NFS ENOSPC")]
            let rc = unsafe { libc::close(raw_fd) };
            assert_eq!(rc, 0);
            Err(io::Error::from_raw_os_error(libc::ENOSPC))
        })
        .unwrap_err();

        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(close_calls, 1);
        // The descriptor must not be leaked. Another test can have opened a file since and got the
        // same number, so ask whether the number still stands for this file.
        #[expect(unsafe_code, reason = "Asking which file a closed test fd stands for")]
        let (is_open, now, ours) = unsafe {
            let (mut now, mut ours): (libc::stat, libc::stat) = std::mem::zeroed();
            let is_open = libc::fstat(fd, &raw mut now) == 0;
            assert_eq!(libc::stat(c_path.as_ptr(), &raw mut ours), 0);
            (is_open, now, ours)
        };
        assert!(!is_open || (now.st_dev, now.st_ino) != (ours.st_dev, ours.st_ino));
    }

    /// The kernel does not escape `\r` in mount paths, so it must not start a new line.
    #[cfg(target_os = "linux")]
    #[test]
    fn mountinfo_carriage_return_cannot_forge_a_mount() {
        let dir = tempfile::tempdir().unwrap();
        let id = linux_mount_id(dir.path()).unwrap();
        let mountinfo = dir.path().join("mountinfo");
        let mut lines =
            format!("7 1 0:7 / /evil\r{id} 1 0:9 / /x rw - ext4 forged rw\n").into_bytes();
        lines.extend(format!("{id} 1 0:9 / /mnt/").bytes());
        lines.extend(b"\xff rw,relatime shared:1 - 9p host rw\n");
        std::fs::write(&mountinfo, lines).unwrap();
        let fstype = linux_mount_fstype_at(&mountinfo, dir.path());
        assert_eq!(fstype.as_deref(), Some("9p"));
    }

    /// A soft SMB mount can fail `statfs` while it reconnects. Then a lock is not looked into.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_lock_is_not_looked_into_where_statfs_fails() {
        let dir = tempfile::tempdir().unwrap();
        assert!(RealFs.may_look_into(&dir.path().join("x.lock")));
        // `statfs` fails for the parent and for the lock.
        let unknown = dir.path().join("gone").join("x.lock");
        assert!(!RealFs.may_look_into(&unknown));
        assert!(!RealFs.is_linux_smb_filesystem(&unknown));
    }

    /// A2: an existing path whose `statfs` fails (e.g., an SMB mount point while reconnecting)
    /// must classify as `Unknown` rather than falling back to its local parent's `statfs`.
    #[test]
    fn linux_mount_kind_never_falls_back_to_parent_on_existing_path() {
        let parent = Path::new("/mnt");
        let mount_point = Path::new("/mnt/smb_share");
        let absent = Path::new("/mnt/absent.lock");
        let symlink = Path::new("/mnt/link.lock");
        let dir_stat = StatInfo {
            is_dir: true,
            is_file: false,
            is_symlink_or_reparse: false,
            size: 0,
            mtime_s: 0.0,
            ctime_s: 0.0,
            mode: 0o40755,
            uid: 0,
        };
        let link_stat = StatInfo {
            is_dir: false,
            is_symlink_or_reparse: true,
            ..dir_stat
        };
        let statfs = |p: &Path| -> Option<u64> {
            if p == parent {
                Some(0xEF53) // ext4
            } else {
                None
            }
        };
        // Existing mount point whose statfs fails -> Unknown (never parent ext4).
        assert_eq!(
            linux_mount_kind_with(mount_point, |_| Ok(dir_stat), statfs),
            LinuxMountKind::Unknown
        );
        // Non-ENOENT lstat error (EIO) -> Unknown.
        assert_eq!(
            linux_mount_kind_with(mount_point, |_| Err(io::Error::other("EIO")), statfs),
            LinuxMountKind::Unknown
        );
        // Absent child -> falls back to parent ext4 -> Other.
        assert_eq!(
            linux_mount_kind_with(
                absent,
                |_| Err(io::Error::from(ErrorKind::NotFound)),
                statfs
            ),
            LinuxMountKind::Other
        );
        // Symlink -> queries parent, never follows symlink target.
        assert_eq!(
            linux_mount_kind_with(symlink, |_| Ok(link_stat), statfs),
            LinuxMountKind::Other
        );
        // Live Linux SMB cifs.ko stale-dcache race: `lstat(held)` hits stale cached attributes
        // while `statfs(held)` fails (ENOENT/ESTALE/EIO), and parent `<lock>` is confirmed SMB2 ->
        // must still classify as LinuxSmb so SMB ENOTDIR recheck continues.
        let smb_lock = Path::new("/mnt/smb_share/job.lock");
        let smb_held = Path::new("/mnt/smb_share/job.lock/held");
        let stale_file = StatInfo {
            is_dir: false,
            is_file: true,
            ..dir_stat
        };
        let smb_statfs = |p: &Path| -> Option<u64> {
            if p == smb_lock {
                Some(0xFE53_4D42) // SMB2_SUPER_MAGIC
            } else {
                None
            }
        };
        assert_eq!(
            linux_mount_kind_with(smb_held, |_| Ok(stale_file), smb_statfs),
            LinuxMountKind::LinuxSmb
        );
        // Initial lstat EIO with confirmed SMB parent -> LinuxSmb; with direct statfs -> Other.
        assert_eq!(
            linux_mount_kind_with(smb_held, |_| Err(io::Error::other("EIO")), smb_statfs),
            LinuxMountKind::LinuxSmb
        );
        assert_eq!(
            linux_mount_kind_with(
                mount_point,
                |_| Err(io::Error::other("EIO")),
                |_| Some(0xEF53)
            ),
            LinuxMountKind::Other
        );
        // Vanished child between lstat and statfs on non-SMB parent -> falls back to parent Other.
        let calls = std::cell::Cell::new(0usize);
        assert_eq!(
            linux_mount_kind_with(
                mount_point,
                |_| {
                    let n = calls.get();
                    calls.set(n + 1);
                    if n == 0 {
                        Ok(dir_stat)
                    } else {
                        Err(io::Error::from(ErrorKind::NotFound))
                    }
                },
                statfs
            ),
            LinuxMountKind::Other
        );
        // Confirmed SMB magic -> LinuxSmb.
        assert_eq!(
            linux_mount_kind_with(mount_point, |_| Ok(dir_stat), |_| Some(0xFE53_4D42)),
            LinuxMountKind::LinuxSmb
        );
    }

    #[test]
    fn only_some_errors_mean_that_a_path_is_absent() {
        let absent = |code| is_path_absent_error(&io::Error::from_raw_os_error(code));
        #[cfg(unix)]
        {
            for code in [libc::ENOENT, libc::ENOTDIR, libc::EBADF, libc::ELOOP] {
                assert!(absent(code), "{code}");
            }
            for code in [
                libc::EACCES,
                libc::EPERM,
                libc::EIO,
                libc::ENAMETOOLONG,
                libc::ESTALE,
                libc::ETIMEDOUT,
            ] {
                assert!(!absent(code), "{code}");
            }
        }
        #[cfg(windows)]
        {
            for code in [2, 3, 21, 53, 67, 123, 161, 206, 267, 1921] {
                assert!(absent(code), "{code}");
            }
            for code in [5, 32, 59, 64, 1231] {
                assert!(!absent(code), "{code}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_fsync_and_close_report_errors() {
        // No descriptor can have this number, so the calls touch no other test's descriptor.
        let fsync_err = fsync_fd_if_supported(i32::MAX).unwrap_err();
        assert_eq!(fsync_err.raw_os_error(), Some(libc::EBADF));
        let close_err = checked_close_guard(FdGuard::new(i32::MAX)).unwrap_err();
        assert_eq!(close_err.raw_os_error(), Some(libc::EBADF));
    }

    #[cfg(unix)]
    #[test]
    fn unix_staged_write_is_flushed_only_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let flushes = |write: &dyn Fn()| {
            let before = FSYNC_CALLS.get();
            write();
            FSYNC_CALLS.get() - before
        };
        for (name, fsync) in [("a", true), ("b", false)] {
            let path = dir.path().join(name);
            let write = || {
                RealFs
                    .write_exclusive_file(&path, b"x", 0o664, fsync)
                    .unwrap();
            };
            assert_eq!(flushes(&write), usize::from(fsync), "fsync={fsync}");
        }
        let flush_dir = || assert!(RealFs.fsync_dir_if_supported(dir.path()).unwrap());
        assert_eq!(flushes(&flush_dir), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_local_magic_needs_a_local_mount_type() {
        const EXT4: u64 = 0xEF53;
        const NFS: u64 = 0x6969;
        let verified = |magic, fstype: Option<&str>| {
            is_verified_local_linux_with(
                Path::new("/x"),
                |_| Some(magic),
                |_| fstype.map(str::to_owned),
            )
        };
        assert!(verified(EXT4, Some("ext4")));
        assert!(!verified(EXT4, Some("nfs4")));
        assert!(!verified(EXT4, None));
        assert!(!verified(NFS, Some("ext4")));
        let no_mount_lookup = |_: &Path| unreachable!("the magic number decides");
        for magic in [Some(NFS), None] {
            assert!(!is_verified_local_linux_with(
                Path::new("/x"),
                |_| magic,
                no_mount_lookup
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_close_eintr_is_success_and_close_is_issued_once() {
        let file = tempfile::tempfile().unwrap();
        let guard = FdGuard::new(std::os::fd::IntoRawFd::into_raw_fd(file));
        let fd = guard.fd;
        let mut closed = Vec::new();
        let result = checked_close_guard_with(guard, |raw_fd| {
            closed.push(raw_fd);
            #[expect(unsafe_code, reason = "Closing test fd once and simulating EINTR")]
            // SAFETY: `raw_fd` was detached from its guard and is closed only here.
            let rc = unsafe { libc::close(raw_fd) };
            assert_eq!(rc, 0);
            Err(io::Error::from_raw_os_error(libc::EINTR))
        });
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(closed, [fd]);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn raw_call_repeats_only_an_interrupted_call() {
        #[cfg(target_os = "linux")]
        use libc::__errno_location as errno_location;
        #[cfg(target_os = "macos")]
        use libc::__error as errno_location;

        for (errno, expected, expected_calls) in [
            (libc::EINTR, Ok(7), 2),
            (libc::EBADF, Err(Some(libc::EBADF)), 1),
        ] {
            let mut calls = 0;
            let result: io::Result<libc::c_int> = raw_call(|| {
                calls += 1;
                if calls > 1 {
                    return 7;
                }
                #[expect(unsafe_code, reason = "Failing like a system call")]
                // SAFETY: `errno` of the calling thread is always writable.
                unsafe {
                    *errno_location() = errno;
                }
                -1
            });
            assert_eq!(result.map_err(|err| err.raw_os_error()), expected);
            assert_eq!(calls, expected_calls);
        }
    }

    #[test]
    fn retry_eintr_repeats_until_any_other_result() {
        for last in [Ok(7), Err(ErrorKind::NotFound)] {
            let mut calls = 0;
            let result = retry_eintr(|| {
                calls += 1;
                if calls <= 3 {
                    return Err(ErrorKind::Interrupted.into());
                }
                last.map_err(io::Error::from)
            });
            assert_eq!(result.map_err(|err| err.kind()), last);
            assert_eq!(calls, 4);
        }
    }

    #[test]
    fn win_verbatim_long_path_normalization() {
        assert_eq!(
            normalize_win_verbatim_str(r"C:\Users\alice\work\app.lock"),
            r"\\?\C:\Users\alice\work\app.lock"
        );
        assert_eq!(
            normalize_win_verbatim_str("C:/Users/alice/work/app.lock"),
            r"\\?\C:\Users\alice\work\app.lock"
        );
        assert_eq!(
            normalize_win_verbatim_str(r"\\server\share\dir\app.lock"),
            r"\\?\UNC\server\share\dir\app.lock"
        );
        assert_eq!(
            normalize_win_verbatim_str(r"\\?\C:\already\verbatim.lock"),
            r"\\?\C:\already\verbatim.lock"
        );
        assert_eq!(
            normalize_win_verbatim_str(r"\\?\C:/already/forward.lock"),
            r"\\?\C:\already\forward.lock"
        );
        assert_eq!(
            normalize_win_verbatim_str("relative/app.lock"),
            r"relative\app.lock"
        );
    }

    #[test]
    fn real_fs_random_bytes_and_exclusive_write_read() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let mut r1 = [0u8; 12];
        let mut r2 = [0u8; 12];
        fs.fill_random_bytes(&mut r1).unwrap();
        fs.fill_random_bytes(&mut r2).unwrap();
        assert_ne!(r1, r2);

        let f = dir.path().join("owner.json");
        fs.write_exclusive_file(&f, b"hello", 0o664, true).unwrap();
        assert!(fs.write_exclusive_file(&f, b"dup", 0o664, false).is_err());
        assert_eq!(
            fs.read_regular_file(&f, 64).unwrap(),
            ReadRegularResult::Ok(b"hello".to_vec())
        );
        assert_eq!(
            fs.read_regular_file(&f, 4).unwrap(),
            ReadRegularResult::Oversized
        );
        assert!(fs.fsync_dir_if_supported(dir.path()).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn windows_live_flush_and_read_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let f = dir.path().join("flush_test.json");
        fs.write_exclusive_file(&f, b"{\"ok\":true}", 0o664, true)
            .unwrap();
        assert_eq!(
            fs.read_regular_file(&f, protocol::MAX_OWNER_BYTES).unwrap(),
            ReadRegularResult::Ok(b"{\"ok\":true}".to_vec())
        );
        // Verify exclusive Rule 4 retire rename (`CreateFileW` without FILE_SHARE_DELETE +
        // `SetFileInformationByHandle(FileRenameInfo)`) moves the file and refuses replacement.
        let existing = dir.path().join("existing.json");
        fs.write_exclusive_file(&existing, b"keep", 0o664, false)
            .unwrap();
        assert!(fs.rename_file_for_retire(&f, &existing).is_err());
        assert!(f.is_file());
        let retired = dir.path().join("retired.json");
        fs.rename_file_for_retire(&f, &retired).unwrap();
        assert!(!f.exists());
        assert!(retired.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn unix_verify_owner_file_live_and_no_open_edges() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let fs = RealFs;
        let clock = RealClock::new();
        let owner_name = "owner-20261229T000000Z-000000-testtoken123456.json";

        // Missing container, regular file container, and symlink container -> Lost.
        let missing = dir.path().join("missing.lock");
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &missing, owner_name)
                .unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &missing, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));

        let reg = dir.path().join("reg.lock");
        std::fs::write(&reg, b"x").unwrap();
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &reg, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &reg, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));

        let target = dir.path().join("target_dir");
        std::fs::create_dir(&target).unwrap();
        let sym = dir.path().join("sym.lock");
        symlink(&target, &sym).unwrap();
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &sym, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &sym, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));

        // Real container with missing held, file held, symlink held, and 0o000 held (same UID -> EACCES).
        let lock = dir.path().join("c.lock");
        std::fs::create_dir(&lock).unwrap();
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &lock, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));

        let held = lock.join(HELD_DIR_NAME);
        std::fs::write(&held, b"not a dir").unwrap();
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &lock, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        std::fs::remove_file(&held).unwrap();

        symlink(&target, &held).unwrap();
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &lock, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        std::fs::remove_file(&held).unwrap();

        std::fs::create_dir(&held).unwrap();
        // Owner directory instead of regular file -> Lost.
        let owner_path = held.join(owner_name);
        std::fs::create_dir(&owner_path).unwrap();
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &lock, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        std::fs::remove_dir(&owner_path).unwrap();

        // Real regular owner file -> Owned.
        std::fs::write(&owner_path, b"{}").unwrap();
        assert_eq!(
            fs.verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap(),
            VerifyOwnerResult::Owned
        );
        assert_eq!(
            verify_owner_file_live_no_open(&fs, &clock, &lock, owner_name).unwrap(),
            VerifyOwnerResult::Owned
        );

        // Unreadable/unsearchable `held` owned by our own UID -> propagates PermissionDenied (not Lost).
        #[expect(
            unsafe_code,
            reason = "Skip root-only 0o000 EACCES assertion when running as root"
        )]
        // SAFETY: `geteuid` has no preconditions.
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = fs
                .verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o755)).unwrap();

            // Unreadable container itself -> propagates PermissionDenied.
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err_c = fs
                .verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap_err();
            assert_eq!(err_c.kind(), ErrorKind::PermissionDenied);
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Direct Unix syscall error branches (EBADF on closed/invalid fd).
        assert!(unix_fstat(-1).is_err());
        let c_owner = std::ffi::CString::new(owner_name).unwrap();
        assert!(unix_fstatat_nofollow(-1, &c_owner).is_err());
        assert!(unix_futimens_now(-1, false, || false).is_err());

        // Missing owner record inside existing `held` -> Lost for both open and no-open paths.
        std::fs::remove_file(&owner_path).unwrap();
        assert!(matches!(
            fs.verify_owner_file_live(&clock, &lock, owner_name)
                .unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
        assert!(matches!(
            verify_owner_file_live_no_open(&fs, &clock, &lock, owner_name).unwrap(),
            VerifyOwnerResult::Lost(_)
        ));
    }
}
