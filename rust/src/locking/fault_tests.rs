// Tier 3 fault-injection test suite covering every fault in `conformance/faults/catalog.json`
// plus native-mapped unit tests for `xflock` Layer 3.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::significant_drop_tightening,
    clippy::type_complexity
)]

use std::collections::{BTreeSet, HashSet};
use std::io::{self, ErrorKind};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use super::*;
use crate::fs::{ClockOps, FsOps, ReadRegularResult, RealFs, StatInfo};
use crate::liveness::LivenessOps;
use crate::protocol::{
    self, EarlierBootVerdict, InspectionKind, LivenessAction, LocalLivenessScope, LockError,
    LockHolderState, LockOptions, OwnerIdentity, PidIdentityVerdict, PidProbeState, PlatformOs,
    WithLockError,
};

// ---- Deterministic Fake Clock, Fake Liveness, and FaultFs ----

struct FakeClock {
    inner: Mutex<(f64, f64, Vec<f64>)>,
}

impl FakeClock {
    fn new() -> Self {
        let now_wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_797_690_612.0, |d| d.as_secs_f64());
        Self {
            inner: Mutex::new((1_000.0, now_wall, Vec::new())),
        }
    }

    fn advance(&self, secs: f64) {
        let mut g = self.inner.lock().unwrap();
        g.0 += secs;
        g.1 += secs;
    }

    fn sleeps(&self) -> Vec<f64> {
        self.inner.lock().unwrap().2.clone()
    }

    fn total_slept(&self) -> f64 {
        self.inner.lock().unwrap().2.iter().sum()
    }
}

impl ClockOps for FakeClock {
    fn monotonic_s(&self) -> f64 {
        self.inner.lock().unwrap().0
    }

    fn wall_time_s(&self) -> f64 {
        self.inner.lock().unwrap().1
    }

    fn sleep(&self, dur: Duration) {
        let s = dur.as_secs_f64();
        let mut g = self.inner.lock().unwrap();
        g.0 += s;
        g.1 += s;
        g.2.push(s);
    }
}

struct FakeLiveness {
    pid: AtomicUsize,
    fork_gen: AtomicUsize,
    host: Mutex<String>,
    machine_id: Mutex<Option<String>>,
    boot_id: Mutex<Option<String>>,
    pidns: Mutex<Option<String>>,
    timens: Mutex<Option<String>>,
    probe_fn: Mutex<
        Option<
            Box<dyn Fn(&OwnerIdentity, Option<&Path>, Option<&str>) -> Option<bool> + Send + Sync>,
        >,
    >,
    pid_id_fn: Mutex<Option<Box<dyn Fn(&OwnerIdentity) -> PidIdentityVerdict + Send + Sync>>>,
}

impl FakeLiveness {
    fn new() -> Self {
        Self {
            pid: AtomicUsize::new(12345),
            fork_gen: AtomicUsize::new(1),
            host: Mutex::new(String::from("worker-01.test")),
            machine_id: Mutex::new(Some(String::from("d37febb2c74b26b885fd490fa98c892c"))),
            boot_id: Mutex::new(Some(String::from("550e8400-e29b-41d4-a716-446655440000"))),
            pidns: Mutex::new(Some(String::from(protocol::INITIAL_PIDNS))),
            timens: Mutex::new(None),
            probe_fn: Mutex::new(None),
            pid_id_fn: Mutex::new(None),
        }
    }

    fn set_probe<F>(&self, f: F)
    where
        F: Fn(&OwnerIdentity, Option<&Path>, Option<&str>) -> Option<bool> + Send + Sync + 'static,
    {
        *self.probe_fn.lock().unwrap() = Some(Box::new(f));
    }

    fn set_pid_identity<F>(&self, f: F)
    where
        F: Fn(&OwnerIdentity) -> PidIdentityVerdict + Send + Sync + 'static,
    {
        *self.pid_id_fn.lock().unwrap() = Some(Box::new(f));
    }

    fn make_dead_owner(&self) -> OwnerIdentity {
        let mut o = self.build_owner_identity();
        o.pid = 99999;
        o.start = Some(1);
        o
    }
}

impl LivenessOps for FakeLiveness {
    fn current_pid(&self) -> u32 {
        self.pid.load(Ordering::Acquire) as u32
    }

    fn current_fork_generation(&self) -> u64 {
        self.fork_gen.load(Ordering::Acquire) as u64
    }

    fn build_owner_identity(&self) -> OwnerIdentity {
        OwnerIdentity {
            host: Some(self.host.lock().unwrap().clone()),
            pid: self.current_pid(),
            machine_id: self.machine_id.lock().unwrap().clone(),
            boot_id: self.boot_id.lock().unwrap().clone(),
            pidns: self.pidns.lock().unwrap().clone(),
            timens: self.timens.lock().unwrap().clone(),
            start: Some(500),
        }
    }

    fn probe_owner_liveness(
        &self,
        owner: &OwnerIdentity,
        lock_path: Option<&Path>,
        token: Option<&str>,
    ) -> Option<bool> {
        if let Some(ref f) = *self.probe_fn.lock().unwrap() {
            return f(owner, lock_path, token);
        }
        if owner.pid == 99999 {
            Some(false)
        } else if owner.host.as_ref() == Some(&*self.host.lock().unwrap()) {
            Some(true)
        } else {
            None
        }
    }

    fn pid_identity(&self, owner: &OwnerIdentity) -> PidIdentityVerdict {
        if let Some(ref f) = *self.pid_id_fn.lock().unwrap() {
            return f(owner);
        }
        if owner.pid == 99999 {
            PidIdentityVerdict::Dead
        } else if owner.pid == self.current_pid()
            || owner.host.as_ref() == Some(&*self.host.lock().unwrap())
        {
            PidIdentityVerdict::Verified
        } else {
            PidIdentityVerdict::Unknown
        }
    }
}

#[derive(Default)]
struct FaultHooks {
    lstat: Option<Box<dyn FnMut(&Path, &RealFs) -> Option<io::Result<StatInfo>> + Send>>,
    mkdir: Option<Box<dyn FnMut(&Path, u32, &RealFs) -> Option<io::Result<()>> + Send>>,
    rmdir: Option<Box<dyn FnMut(&Path, &RealFs) -> Option<io::Result<()>> + Send>>,
    unlink: Option<Box<dyn FnMut(&Path, &RealFs) -> Option<io::Result<()>> + Send>>,
    rename: Option<Box<dyn FnMut(&Path, &Path, &RealFs) -> Option<io::Result<()>> + Send>>,
    listdir: Option<Box<dyn FnMut(&Path, &RealFs) -> Option<io::Result<Vec<String>>> + Send>>,
    write_exclusive:
        Option<Box<dyn FnMut(&Path, &[u8], u32, bool, &RealFs) -> Option<io::Result<()>> + Send>>,
    fsync_dir: Option<Box<dyn FnMut(&Path, &RealFs) -> Option<io::Result<bool>> + Send>>,
    read_regular: Option<
        Box<dyn FnMut(&Path, usize, &RealFs) -> Option<io::Result<ReadRegularResult>> + Send>,
    >,
    utime: Option<Box<dyn FnMut(&Path, bool, &RealFs) -> Option<io::Result<()>> + Send>>,
    stat: Option<Box<dyn FnMut(&Path) -> Option<io::Result<StatInfo>> + Send>>,
    scan_dir:
        Option<Box<dyn FnMut(&Path, usize, &RealFs) -> Option<io::Result<Vec<String>>> + Send>>,
}

struct FaultFs {
    platform: PlatformOs,
    verified_local: AtomicBool,
    linux_smb: AtomicBool,
    /// The check of the file system with this number, counted from 1, meets a `statfs` that fails,
    /// as on a soft SMB mount while it reconnects. 0 for none.
    statfs_fails_at: AtomicUsize,
    /// How many checks of the file system were made.
    fs_checks: AtomicUsize,
    /// A FUSE mount: this directory and everything below it.
    linux_fuse: Mutex<Option<PathBuf>>,
    may_write_dir: AtomicBool,
    /// The owner that `fstat` shows of each record this process writes, if not the real one.
    record_owner: Mutex<Option<u32>>,
    events: Mutex<Vec<String>>,
    /// Selects the event of one call, which then fails with `EINTR` and has no effect.
    interrupt_once: Mutex<Option<fn(&str) -> bool>>,
    hooks: Mutex<FaultHooks>,
}

impl FaultFs {
    fn new(platform: PlatformOs) -> Self {
        Self {
            platform,
            verified_local: AtomicBool::new(true),
            linux_smb: AtomicBool::new(false),
            statfs_fails_at: AtomicUsize::new(0),
            fs_checks: AtomicUsize::new(0),
            linux_fuse: Mutex::new(None),
            may_write_dir: AtomicBool::new(true),
            record_owner: Mutex::new(None),
            events: Mutex::new(Vec::new()),
            interrupt_once: Mutex::new(None),
            hooks: Mutex::new(FaultHooks::default()),
        }
    }

    fn linux_smb() -> Self {
        let f = Self::new(PlatformOs::Linux);
        f.verified_local.store(false, Ordering::Release);
        f.linux_smb.store(true, Ordering::Release);
        f
    }

    fn nfs() -> Self {
        let f = Self::new(PlatformOs::Linux);
        f.verified_local.store(false, Ordering::Release);
        f
    }

    fn windows() -> Self {
        Self::new(PlatformOs::Win32)
    }

    fn record(&self, event: String) -> io::Result<()> {
        let interrupted = self
            .interrupt_once
            .lock()
            .unwrap()
            .take_if(|selects| selects(&event))
            .is_some();
        self.events.lock().unwrap().push(event);
        if interrupted {
            return Err(ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    /// On Linux SMB, no call may list `<lock>/held`, or open it or a file in it (XF-INS-05).
    /// Listing `<lock>` itself is allowed.
    fn record_open(&self, call: &str, path: &Path) -> io::Result<()> {
        let parts: Vec<&std::ffi::OsStr> = path.iter().collect();
        let in_lock = parts.windows(2).any(|pair| {
            Path::new(pair[0])
                .extension()
                .is_some_and(|ext| ext == "lock")
                && pair[1] == protocol::HELD_DIR_NAME
        });
        assert!(
            !in_lock || !self.linux_smb.load(Ordering::Acquire) || std::thread::panicking(),
            "{call} of {} looks into the lock",
            path.display()
        );
        self.record(format!("{call}:{}", path.display()))
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    /// Whether `statfs` answers this check of the file system.
    fn statfs_answers(&self) -> bool {
        let check = self.fs_checks.fetch_add(1, Ordering::AcqRel) + 1;
        check != self.statfs_fails_at.load(Ordering::Acquire)
    }
}

impl FsOps for FaultFs {
    fn platform_os(&self) -> PlatformOs {
        self.platform
    }

    fn lstat(&self, path: &Path) -> io::Result<StatInfo> {
        self.record(format!("lstat:{}", path.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lstat
            .as_mut()
            .and_then(|h| h(path, &RealFs))
        {
            return res;
        }
        RealFs.lstat(path)
    }

    fn stat(&self, path: &Path) -> io::Result<StatInfo> {
        self.record(format!("stat:{}", path.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stat
            .as_mut()
            .and_then(|h| h(path))
        {
            return res;
        }
        RealFs.stat(path)
    }

    fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()> {
        self.record(format!("mkdir:{}:{mode:o}", path.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mkdir
            .as_mut()
            .and_then(|h| h(path, mode, &RealFs))
        {
            return res;
        }
        RealFs.mkdir(path, mode)
    }

    fn mkdir_all(&self, path: &Path) -> io::Result<()> {
        self.record(format!("mkdir_all:{}", path.display()))?;
        RealFs.mkdir_all(path)
    }

    fn rmdir(&self, path: &Path) -> io::Result<()> {
        self.record(format!("rmdir:{}", path.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rmdir
            .as_mut()
            .and_then(|h| h(path, &RealFs))
        {
            return res;
        }
        RealFs.rmdir(path)
    }

    fn unlink(&self, path: &Path) -> io::Result<()> {
        self.record(format!("unlink:{}", path.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unlink
            .as_mut()
            .and_then(|h| h(path, &RealFs))
        {
            return res;
        }
        RealFs.unlink(path)
    }

    fn rename(&self, src: &Path, dst: &Path) -> io::Result<()> {
        self.record(format!("rename:{}->{}", src.display(), dst.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rename
            .as_mut()
            .and_then(|h| h(src, dst, &RealFs))
        {
            return res;
        }
        RealFs.rename(src, dst)
    }

    fn rename_file_for_retire(&self, src: &Path, dst: &Path) -> io::Result<()> {
        self.record(format!(
            "retire_rename:{}->{}",
            src.display(),
            dst.display()
        ))?;
        self.rename(src, dst)
    }

    fn listdir(&self, path: &Path) -> io::Result<Vec<String>> {
        self.record_open("listdir", path)?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .listdir
            .as_mut()
            .and_then(|h| h(path, &RealFs))
        {
            return res;
        }
        RealFs.listdir(path)
    }

    fn scan_dir_names(&self, path: &Path, max_scan: usize) -> io::Result<Vec<String>> {
        self.record_open("scan", path)?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .scan_dir
            .as_mut()
            .and_then(|h| h(path, max_scan, &RealFs))
        {
            return res;
        }
        RealFs.scan_dir_names(path, max_scan)
    }

    fn write_exclusive_file(
        &self,
        path: &Path,
        data: &[u8],
        mode: u32,
        fsync: bool,
    ) -> io::Result<Option<u32>> {
        self.record(format!("write:{}:{mode:o}:fsync={fsync}", path.display()))?;
        let hooked = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_exclusive
            .as_mut()
            .and_then(|h| h(path, data, mode, fsync, &RealFs));
        // A hook that writes the file says nothing of its owner.
        let owner = match hooked {
            Some(res) => res.map(|()| None)?,
            None => RealFs.write_exclusive_file(path, data, mode, fsync)?,
        };
        Ok(self.record_owner.lock().unwrap().or(owner))
    }

    fn fsync_dir_if_supported(&self, path: &Path) -> io::Result<bool> {
        self.record_open("fsync_dir", path)?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fsync_dir
            .as_mut()
            .and_then(|h| h(path, &RealFs))
        {
            return res;
        }
        RealFs.fsync_dir_if_supported(path)
    }

    fn read_regular_file(&self, path: &Path, max_bytes: usize) -> io::Result<ReadRegularResult> {
        self.record_open("read_regular", path)?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read_regular
            .as_mut()
            .and_then(|h| h(path, max_bytes, &RealFs))
        {
            return res;
        }
        RealFs.read_regular_file(path, max_bytes)
    }

    fn utime_now(&self, path: &Path, follow_symlinks: bool) -> io::Result<()> {
        self.record(format!("utime:{}:follow={follow_symlinks}", path.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .utime
            .as_mut()
            .and_then(|h| h(path, follow_symlinks, &RealFs))
        {
            return res;
        }
        RealFs.utime_now(path, follow_symlinks)
    }

    fn is_verified_local_filesystem(&self, _path: &Path) -> bool {
        self.verified_local.load(Ordering::Acquire)
    }

    fn is_linux_smb_filesystem(&self, _path: &Path) -> bool {
        self.statfs_answers() && self.linux_smb.load(Ordering::Acquire)
    }

    fn may_look_into(&self, _path: &Path) -> bool {
        self.statfs_answers() && !self.linux_smb.load(Ordering::Acquire)
    }

    fn is_linux_fuse_mount(&self, dir: &Path) -> bool {
        let mount = self.linux_fuse.lock().unwrap();
        mount.as_ref().is_some_and(|mount| dir.starts_with(mount))
    }

    fn may_write_dir(&self, _path: &Path) -> bool {
        self.may_write_dir.load(Ordering::Acquire)
    }

    fn realpath(&self, path: &Path) -> PathBuf {
        RealFs.realpath(path)
    }

    fn fill_random_bytes(&self, buf: &mut [u8]) -> io::Result<()> {
        self.record(format!("random:{}", buf.len()))?;
        RealFs.fill_random_bytes(buf)
    }
}

// ---- Test Fixtures & Error Constructors ----

fn err_enoent() -> io::Error {
    io::Error::new(ErrorKind::NotFound, "ENOENT")
}
fn err_eexist() -> io::Error {
    io::Error::new(ErrorKind::AlreadyExists, "EEXIST")
}
fn err_eacces() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EACCES)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::PermissionDenied, "EACCES")
    }
}
fn err_eperm() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::PermissionDenied, "EPERM")
    }
}
fn err_eio() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EIO)
    }
    #[cfg(not(unix))]
    {
        io::Error::other(crate::fs::ExplainedEio(String::from("EIO")))
    }
}
fn err_estale() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ESTALE)
    }
    #[cfg(not(unix))]
    {
        io::Error::other(crate::fs::SyntheticEstale)
    }
}
fn err_ebusy() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EBUSY)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::ResourceBusy, "EBUSY")
    }
}
fn err_enospc() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOSPC)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::StorageFull, "ENOSPC")
    }
}
fn err_edquot() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EDQUOT)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::StorageFull, "EDQUOT")
    }
}
fn err_enotdir() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOTDIR)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::NotADirectory, "ENOTDIR")
    }
}
fn err_enotempty() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOTEMPTY)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::DirectoryNotEmpty, "ENOTEMPTY")
    }
}
fn err_einval() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EINVAL)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::InvalidInput, crate::fs::SyntheticPosixEinval)
    }
}
fn err_emfile() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EMFILE)
    }
    #[cfg(not(unix))]
    {
        io::Error::other("EMFILE")
    }
}
fn err_erofs() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EROFS)
    }
    #[cfg(not(unix))]
    {
        io::Error::other("EROFS")
    }
}

fn err_etimedout() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ETIMEDOUT)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(ErrorKind::TimedOut, "ETIMEDOUT")
    }
}

fn count_events(fs: &FaultFs, prefix: &str) -> usize {
    fs.events().iter().filter(|e| e.starts_with(prefix)).count()
}

/// Nothing is left in `dir`, but for lock directories, which must be empty: no `held`, stage,
/// receipt, or cleanup is left in them. The marker of a Linux SMB mount stays (XF-LAY-07).
fn assert_dir_empty(dir: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let (path, mut left) = (entry.unwrap().path(), Vec::new());
        let is_dir = path.symlink_metadata().unwrap().is_dir();
        if is_dir {
            left.extend(std::fs::read_dir(&path).unwrap().filter(|entry| {
                entry
                    .as_ref()
                    .map_or(true, |entry| entry.file_name() != protocol::SMB_MARKER_NAME)
            }));
        }
        assert!(
            is_dir && left.is_empty(),
            "left behind: {} {left:?}",
            path.display()
        );
    }
}

/// `<lock>/held`, which holds the record of the holder.
fn held_of(lock: &Path) -> PathBuf {
    protocol::held_dir(lock)
}

/// Puts the record of a holder in `<lock>/held`, without staging it. `lock_path` is the directory
/// that holds the record, `<lock>/held`.
fn plant_lock(lock_path: &Path, owner: &OwnerIdentity) -> String {
    let tok = format!(
        "20261219T143012Z-000001-{}",
        protocol::encode_base36_96({
            let mut b = [0u8; 12];
            RealFs.fill_random_bytes(&mut b).unwrap();
            b
        })
    );
    std::fs::create_dir_all(lock_path).unwrap();
    let raw = protocol::serialize_owner_record(&tok, owner);
    std::fs::write(lock_path.join(protocol::owner_filename(&tok)), raw).unwrap();
    tok
}

fn opts_fast(timeout_ms: u64) -> LockOptions {
    LockOptions::new()
        .timeout(Duration::from_millis(timeout_ms))
        .poll_interval(Duration::from_millis(10))
        .fsync(false)
}

/// Runs like [`FakeClock`], but its first sleep panics, as an interruption does.
struct InterruptingClock {
    inner: FakeClock,
    interrupted: AtomicBool,
}

impl ClockOps for InterruptingClock {
    fn monotonic_s(&self) -> f64 {
        self.inner.monotonic_s()
    }

    fn wall_time_s(&self) -> f64 {
        self.inner.wall_time_s()
    }

    fn sleep(&self, dur: Duration) {
        assert!(self.interrupted.swap(true, Ordering::AcqRel), "interrupted");
        self.inner.sleep(dur);
    }
}

const MAY_HOLD_NOTE: &str = "may still hold this process's record";

/// The call that [`fail_calls`] makes fail.
#[derive(Clone, Copy, Debug)]
enum Call {
    Lstat,
    Listdir,
    Read,
    Rmdir,
    Unlink,
    Rename,
}

/// `call` on `path` fails with `err`, without an effect, each time that `nth` selects its number,
/// which starts at 0. A read or an unlink is of a file in `path`, and a rename is one onto `path`
/// or into it. Returns how often `call` ran.
fn fail_calls(
    fs: &FaultFs,
    call: Call,
    path: &Path,
    nth: impl Fn(usize) -> bool + Send + 'static,
    err: fn() -> io::Error,
) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let onto = path.to_path_buf();
    let (path, seen) = (path.to_path_buf(), Arc::clone(&calls));
    let fails = move |at: &Path| (at == path && nth(seen.fetch_add(1, Ordering::AcqRel))).then(err);
    let mut hooks = fs.hooks.lock().unwrap();
    match call {
        Call::Lstat => hooks.lstat = Some(Box::new(move |at, _| fails(at).map(Err))),
        Call::Listdir => hooks.listdir = Some(Box::new(move |at, _| fails(at).map(Err))),
        Call::Read => {
            hooks.read_regular = Some(Box::new(move |at, _, _| fails(at.parent()?).map(Err)));
        }
        Call::Rmdir => hooks.rmdir = Some(Box::new(move |at, _| fails(at).map(Err))),
        Call::Unlink => hooks.unlink = Some(Box::new(move |at, _| fails(at.parent()?).map(Err))),
        Call::Rename => {
            hooks.rename = Some(Box::new(move |_, to, _| {
                fails(if to == onto { to } else { to.parent()? }).map(Err)
            }));
        }
    }
    calls
}

/// `before` runs ahead of each call and gets its name and its path, or what a rename moves. The call
/// fails if `before` returns an error. A hook for `mkdir` that is there already stays.
fn before_each_call(
    fs: &FaultFs,
    before: impl Fn(&'static str, &Path) -> Option<io::Error> + Send + Sync + 'static,
) {
    let before = Arc::new(before);
    let mut hooks = fs.hooks.lock().unwrap();
    let fails = Arc::clone(&before);
    hooks.lstat = Some(Box::new(move |at, _| fails("lstat", at).map(Err)));
    let fails = Arc::clone(&before);
    hooks.listdir = Some(Box::new(move |at, _| fails("listdir", at).map(Err)));
    let fails = Arc::clone(&before);
    hooks.read_regular = Some(Box::new(move |at, _, _| fails("read_regular", at).map(Err)));
    let fails = Arc::clone(&before);
    hooks.rename = Some(Box::new(move |at, _, _| fails("rename", at).map(Err)));
    let fails = Arc::clone(&before);
    hooks.unlink = Some(Box::new(move |at, _| fails("unlink", at).map(Err)));
    let fails = Arc::clone(&before);
    hooks.rmdir = Some(Box::new(move |at, _| fails("rmdir", at).map(Err)));
    let fails = Arc::clone(&before);
    hooks.write_exclusive = Some(Box::new(move |at, _, _, _, _| {
        fails("write_exclusive", at).map(Err)
    }));
    let fails = Arc::clone(&before);
    hooks.fsync_dir = Some(Box::new(move |at, _| fails("fsync_dir", at).map(Err)));
    if hooks.mkdir.is_none() {
        hooks.mkdir = Some(Box::new(move |at, _, _| before("mkdir", at).map(Err)));
    }
}

/// The first rename onto `<lock>/held` runs and then reports `err`. After it, `failures` listings of
/// `held` fail. Returns how many of them are left.
fn publish_applies_then_reports(
    fs: &FaultFs,
    lock: &Path,
    err: fn() -> io::Error,
    failures: usize,
) -> Arc<AtomicUsize> {
    let left = Arc::new(AtomicUsize::new(0));
    let (path, armed, mut published) = (held_of(lock), Arc::clone(&left), false);
    let mut hooks = fs.hooks.lock().unwrap();
    hooks.rename = Some(Box::new(move |src, dst, real| {
        if published || dst != path {
            return None;
        }
        real.rename(src, dst).unwrap();
        published = true;
        armed.store(failures, Ordering::Release);
        Some(Err(err()))
    }));
    let (path, armed) = (held_of(lock), Arc::clone(&left));
    hooks.listdir = Some(Box::new(move |listed, _| {
        if listed != path || armed.load(Ordering::Acquire) == 0 {
            return None;
        }
        armed.fetch_sub(1, Ordering::AcqRel);
        Some(Err(err_eio()))
    }));
    left
}

/// After an applied publish, the client still shows the stage from its cache. NFS serves it by its
/// file handle until `<lock>` changes. SMB serves its attributes, but sends a change by path.
fn show_stage_from_client_cache(fs: &FaultFs, lock: &Path, smb: bool) {
    fn is_stage(path: &Path) -> bool {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("stage-"))
    }
    let cached = Arc::new(Mutex::new(None));
    let stage = Arc::clone(&cached);
    let mut hooks = fs.hooks.lock().unwrap();
    hooks.lstat = Some(Box::new(move |path, real| {
        if !is_stage(path) {
            return None;
        }
        let mut stage = stage.lock().unwrap();
        if let Ok(st) = real.lstat(path) {
            *stage = Some(st);
        }
        stage.map(Ok)
    }));
    if smb {
        return;
    }
    let lock_dir = lock.to_path_buf();
    hooks.utime = Some(Box::new(move |path, _, _| {
        let mut stage = cached.lock().unwrap();
        if path == lock_dir {
            *stage = None;
        }
        (is_stage(path) && stage.is_some()).then_some(Ok(()))
    }));
}

/// Windows denies `call` on a lock while its deletion is pending.
fn windows_delete_pending_is_retried_boundedly(lock: &Path, call: Call) {
    let live = FakeLiveness::new();
    let token = plant_lock(&held_of(lock), &live.build_owner_identity());
    let inspect = |fs: &FaultFs, clock: &FakeClock, raise| {
        inspect_lock_path(&held_of(lock), raise, &[], f64::INFINITY, fs, clock)
    };

    // A short denial hides neither the holder nor, after the deletion, that the lock is gone.
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    fail_calls(&fs, call, &held_of(lock), |nth| nth < 2, err_eacces);
    assert_eq!(
        inspect(&fs, &clock, true).unwrap().token(),
        Some(token.as_str())
    );
    assert_eq!(clock.sleeps().len(), 2, "{call:?}");

    // A lasting one ends after 50 ms, and does not say that the lock is free.
    let calls = fail_calls(&fs, call, &held_of(lock), |_| true, err_eacces);
    let clock = FakeClock::new();
    let seen = inspect(&fs, &clock, false).unwrap();
    assert_eq!(seen.kind, InspectionKind::IoError, "{call:?}");
    let calls = calls.load(Ordering::Acquire);
    assert!((3..20).contains(&calls), "{call:?}: {calls}");
    assert_eq!(clock.sleeps().len(), calls - 1);
    let err = inspect(&fs, &clock, true).unwrap_err();
    assert!(is_permission_error(&err), "{call:?}: {err}");

    // Elsewhere a denial does not end by itself.
    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
    let calls = fail_calls(&fs, call, &held_of(lock), |_| true, err_eacces);
    let seen = inspect(&fs, &clock, false).unwrap();
    assert_eq!(seen.kind, InspectionKind::IoError, "{call:?}");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(clock.sleeps().is_empty(), "{call:?}");

    // The deletion ends between two of the calls.
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    let gone = held_of(lock);
    let deletes = move |nth| {
        if nth == 1 {
            std::fs::remove_dir_all(&gone).unwrap();
        }
        nth < 2
    };
    fail_calls(&fs, call, &held_of(lock), deletes, err_eacces);
    let seen = inspect(&fs, &clock, true).unwrap();
    assert_eq!(seen.kind, InspectionKind::Absent, "{call:?}");
}

/// Windows refuses to publish over a lock whose deletion is pending, although it shows no lock.
fn windows_publish_waits_until_a_pending_delete_ends(lock: &Path) {
    let live = FakeLiveness::new();
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    fail_calls(&fs, Call::Rename, &held_of(lock), |nth| nth < 3, err_eacces);
    let held = acquire_xflock_with_ops(lock, &opts_fast(5_000), &fs, &live, &clock).unwrap();
    assert!(clock.total_slept() < 1.0, "{:?}", clock.sleeps());
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());

    let clock = FakeClock::new();
    let calls = fail_calls(&fs, Call::Rename, &held_of(lock), |_| true, err_eacces);
    let failure = acquire_xflock_with_ops(lock, &opts_fast(200), &fs, &live, &clock).unwrap_err();
    assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
    assert!(clock.total_slept() < 0.3, "{:?}", clock.sleeps());
    assert!(calls.load(Ordering::Acquire) < 50, "{calls:?}");
    assert_dir_empty(lock.parent().unwrap());
}

/// The record of the holder looks absent for a moment, so release inspects the lock, and a successor
/// replaces the lock directory during a call that `inject` makes answer wrongly. The release does
/// not touch the lock of the successor. It fails or says that the lock is lost, and so does the
/// next one, which gets no wrong answer.
fn release_leaves_a_successor_that_came_meanwhile(
    lock: &Path,
    inject: impl FnOnce(&FaultFs, &Path, Box<dyn Fn() + Send>),
) {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let held = held_of(lock);
    let ready = held.with_file_name("ready");
    let successor = plant_lock(&held, &live.build_owner_identity());
    std::fs::rename(&held, &ready).unwrap();
    let old = plant_lock(&held, &live.build_owner_identity());
    let fs = FaultFs::new(PlatformOs::Linux);
    let path = held.clone();
    let successor_comes = move || {
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::rename(&ready, &path).unwrap();
    };
    let record = held.join(protocol::owner_filename(&old));
    inject(&fs, &record, Box::new(successor_comes));
    let mut prev_lstat = fs.hooks.lock().unwrap().lstat.take();
    let mut looks = 0;
    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |at, inner| {
        if at == record {
            looks += 1;
            if looks == 1 {
                return Some(Err(err_enoent()));
            }
        }
        prev_lstat.as_mut().and_then(|hook| hook(at, inner))
    }));
    if let Ok(released) = retire_lock(&held, &old, None, &fs, &clock) {
        assert!(!released);
    }
    assert!(!retire_lock(&held, &old, None, &fs, &clock).unwrap());
    let seen = inspect_lock_path(&held, true, &[], f64::INFINITY, &fs, &clock).unwrap();
    assert_eq!(seen.token(), Some(successor.as_str()));
    std::fs::remove_dir_all(lock).unwrap();
    assert_dir_empty(lock.parent().unwrap());
}

/// A client goes on listing a record that is gone, and opening it fails with `err`. An empty lock
/// is removed. One that has another record by now stays, and is not reported as free.
fn lasting_stale_listing_removes_only_an_empty_lock(
    lock: &Path,
    err: fn() -> io::Error,
    raise: bool,
) {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let fs = FaultFs::nfs();
    let held = held_of(lock);
    let old = plant_lock(&held, &live.build_owner_identity());
    std::fs::remove_dir_all(&held).unwrap();
    let path = held.clone();
    let listed = vec![protocol::owner_filename(&old)];
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |at, _| {
        (at == path).then(|| Ok(listed.clone()))
    }));
    let reads = fail_calls(&fs, Call::Read, &held, |_| true, err);

    std::fs::create_dir(&held).unwrap();
    let seen = inspect_lock_path(&held, raise, &[], f64::INFINITY, &fs, &clock).unwrap();
    assert_eq!(seen.kind, InspectionKind::Absent);
    assert!(!held.exists());

    let successor = plant_lock(&held, &live.build_owner_identity());
    reads.store(0, Ordering::Release);
    match inspect_lock_path(&held, raise, &[], f64::INFINITY, &fs, &clock) {
        Ok(seen) => assert_eq!(seen.kind, InspectionKind::IoError, "{}", seen.detail),
        Err(error) => assert!(raise && is_missing_error(&error), "{error}"),
    }
    assert!(reads.load(Ordering::Acquire) <= INSPECT_TRANSITION_RETRIES);
    assert!(retire_lock(&held, &old, None, &fs, &clock).is_err());
    assert_eq!(
        RealFs.listdir(&held).unwrap(),
        [protocol::owner_filename(&successor)]
    );
    std::fs::remove_dir_all(lock).unwrap();
}

/// How a release gets rid of the record: into `<lock>`, or in place because the disk is full.
const RELEASE_ROUTES: [fn(&FaultFs, &Path); 2] = [
    |_, _| {},
    |fs, lock| {
        let lock_dir = lock.to_path_buf();
        fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |at, _, _| {
            (at == lock_dir).then(|| Err(err_enospc()))
        }));
    },
];

/// Releases the lock on each route once for every call that `fail_nth` can make fail, and returns
/// how many of the releases failed. One that ends well has freed the lock. One that fails still
/// has it, and can be repeated. None says that the lock was lost.
fn release_meets_one_failure_at_each_call(
    lock: &Path,
    make_fs: fn() -> FaultFs,
    fail_nth: impl Fn(&FaultFs, usize) -> Arc<AtomicUsize>,
) -> usize {
    let mut failed = 0;
    for route in RELEASE_ROUTES {
        for nth in 0.. {
            assert!(nth < 100, "the release never ends");
            let (fs, live, clock) = (make_fs(), FakeLiveness::new(), FakeClock::new());
            let token = plant_lock(&held_of(lock), &live.build_owner_identity());
            let record = held_of(lock).join(protocol::owner_filename(&token));
            route(&fs, lock);
            let calls = fail_nth(&fs, nth);
            match retire_lock(&held_of(lock), &token, None, &fs, &clock) {
                Ok(released) => assert!(released, "call {nth}: said to be lost"),
                Err(error) => {
                    failed += 1;
                    assert!(record.is_file(), "call {nth}: {error}");
                    assert!(retire_lock(&held_of(lock), &token, None, &fs, &clock).unwrap());
                }
            }
            assert!(!record.exists(), "call {nth}: still held");
            assert!(clock.total_slept() < 2.0, "{:?}", clock.sleeps());
            let next = acquire_xflock_with_ops(
                lock,
                &opts_fast(0),
                &FaultFs::new(PlatformOs::Linux),
                &live,
                &clock,
            );
            assert!(
                next.unwrap()
                    .release_with_ops(&RealFs, &live, &clock)
                    .unwrap()
            );
            assert_dir_empty(lock.parent().unwrap());
            if calls.load(Ordering::Acquire) <= nth {
                break;
            }
        }
    }
    failed
}

/// Just before the `nth` call of a release, another process moves `held` away and puts its own
/// one, or a file, in its place. The release leaves that alone, and tells truly whether it has
/// released its own record. Returns whether the release made that many calls.
fn release_leaves_what_replaces_its_lock(
    lock: &Path,
    route: fn(&FaultFs, &Path),
    by_file: bool,
    nth: usize,
) -> bool {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let held = held_of(lock);
    let (theirs, moved) = (held.with_file_name("theirs"), held.with_file_name("moved"));
    let their_token = plant_lock(&held, &live.build_owner_identity());
    let their_record = protocol::owner_filename(&their_token);
    std::fs::rename(&held, &theirs).unwrap();
    if by_file {
        std::fs::rename(theirs.join(&their_record), held.with_file_name("file")).unwrap();
        std::fs::remove_dir(&theirs).unwrap();
        std::fs::rename(held.with_file_name("file"), &theirs).unwrap();
    }
    let content = |at: &Path| {
        std::fs::read(if by_file {
            at.to_path_buf()
        } else {
            at.join(&their_record)
        })
    };
    let expected = content(&theirs).unwrap();
    let token = plant_lock(&held, &live.build_owner_identity());

    let fs = FaultFs::new(PlatformOs::Linux);
    route(&fs, lock);
    let calls = Arc::new(AtomicUsize::new(0));
    let replaced_before = Arc::new(Mutex::new(""));
    let replace = {
        let (calls, held, lock_dir) = (Arc::clone(&calls), held.clone(), lock.to_path_buf());
        let (theirs, moved) = (theirs.clone(), moved.clone());
        let replaced_before = Arc::clone(&replaced_before);
        move |call, at: &Path| {
            if calls.fetch_add(1, Ordering::AcqRel) == nth {
                let _ = std::fs::rename(&held, &moved);
                std::fs::rename(&theirs, &held).unwrap();
                *replaced_before.lock().unwrap() = if at == lock_dir { "lock_dir" } else { call };
            }
            None
        }
    };
    before_each_call(&fs, replace);

    let result = retire_lock(&held, &token, None, &fs, &clock);
    let replaced = calls.load(Ordering::Acquire) > nth;
    if replaced {
        assert_eq!(content(&held).unwrap(), expected, "call {nth}: {result:?}");
        let still_there = moved.join(protocol::owner_filename(&token)).exists();
        match result {
            Ok(released) => assert_eq!(released, !still_there, "call {nth}"),
            Err(error) => {
                assert!(by_file && still_there, "call {nth}: {error}");
                // After the last look at the lock, moving or removing the record fails by itself.
                let call = *replaced_before.lock().unwrap();
                assert!(
                    matches!(error, LockError::NotADirectory { .. })
                        || ["lock_dir", "rename", "unlink"].contains(&call),
                    "{call}: {error:?}"
                );
            }
        }
    }
    for path in [&held, &theirs, &moved] {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(path);
    }
    assert_dir_empty(lock.parent().unwrap());
    replaced
}

/// Runs one acquisition for each call that builds or publishes a stage. `on_nth` runs ahead of
/// that call, with the stage, and can make it fail. If the lock is `held`, the acquisition times
/// out and leaves the record of the holder. Otherwise `check` judges the result, and nothing is
/// left behind.
fn acquire_with_a_fault_at_each_staging_call(
    lock: &Path,
    held: bool,
    on_nth: fn(&Path) -> Option<io::Error>,
    check: impl Fn(usize, &FaultFs, &FakeClock, Result<XfLock, LockError>),
) {
    let options = opts_fast(50).fsync(true);
    for nth in 0.. {
        let (fs, live, clock) = (
            FaultFs::new(PlatformOs::Linux),
            FakeLiveness::new(),
            FakeClock::new(),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let (seen, lock_dir) = (Arc::clone(&calls), lock.to_path_buf());
        before_each_call(&fs, move |_, at| {
            let entry = at.strip_prefix(&lock_dir).ok()?.components().next()?;
            if entry.as_os_str() == protocol::HELD_DIR_NAME {
                return None; // Not a call that builds or publishes a stage.
            }
            let stage = lock_dir.join(entry);
            (seen.fetch_add(1, Ordering::AcqRel) == nth)
                .then(|| on_nth(&stage))
                .flatten()
        });
        let holder = held.then(|| plant_lock(&held_of(lock), &live.build_owner_identity()));
        let result = acquire_xflock_with_ops(lock, &options, &fs, &live, &clock);
        *fs.hooks.lock().unwrap() = FaultHooks::default();
        if let Some(holder) = holder {
            let Err(LockError::Timeout { holder_token, .. }) = &result else {
                panic!("call {nth}: {result:?}");
            };
            assert_eq!(*holder_token, Some(holder.clone()), "call {nth}");
            assert!(retire_lock(&held_of(lock), &holder, None, &fs, &clock).unwrap());
        } else {
            check(nth, &fs, &clock, result);
        }
        assert_dir_empty(lock.parent().unwrap());
        if calls.load(Ordering::Acquire) <= nth {
            assert!(nth > 3, "{nth}");
            return;
        }
    }
}

/// The publish rename runs and reports `reported`. From each later call on in turn, `wrong` gives
/// the errors of the calls that follow. The acquisition then holds the lock, or has removed its
/// record. If the calls go on failing, it can also say that the record may still be there.
fn applied_publish_is_never_stranded_silently(
    lock: &Path,
    make_fs: fn() -> FaultFs,
    reported: fn() -> io::Error,
    wrong: impl Fn(usize) -> Option<io::Error> + Copy + Send + Sync + 'static,
) {
    for nth in 0.. {
        assert!(nth < 500, "the acquisition never ends");
        let (fs, live, clock) = (make_fs(), FakeLiveness::new(), FakeClock::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let published = Arc::new(AtomicBool::new(false));
        let (seen, after) = (Arc::clone(&calls), Arc::clone(&published));
        let fails = Arc::new(move |_: &'static str, _: &Path| {
            if !after.load(Ordering::Acquire) {
                return None;
            }
            wrong(seen.fetch_add(1, Ordering::AcqRel).checked_sub(nth)?)
        });
        let of_rename = Arc::clone(&fails);
        before_each_call(&fs, move |call, at| fails(call, at));
        let path = held_of(lock);
        fs.hooks.lock().unwrap().rename = Some(Box::new(move |from, to, real| {
            if to == path && !published.load(Ordering::Acquire) {
                real.rename(from, to).unwrap();
                published.store(true, Ordering::Release);
                return Some(Err(reported()));
            }
            of_rename("rename", from).map(Err)
        }));
        let result = acquire_xflock_with_ops(lock, &opts_fast(0), &fs, &live, &clock);
        *fs.hooks.lock().unwrap() = FaultHooks::default();
        let case = format!("{}, then {:?} from call {nth} on", reported(), wrong(0));
        let seen =
            inspect_lock_path(&held_of(lock), true, &[], f64::INFINITY, &RealFs, &clock).unwrap();
        match result {
            Ok(held) => {
                assert_eq!(seen.token(), Some(held.token()), "{case}");
                assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
            }
            Err(error) => assert!(
                seen.token().is_none()
                    || (wrong(9).is_some() && error.to_string().contains(MAY_HOLD_NOTE)),
                "{case}: {error}"
            ),
        }
        let _ = std::fs::remove_dir_all(lock);
        if calls.load(Ordering::Acquire) <= nth {
            break;
        }
    }
}

/// The call ends at its timeout and leaves neither a lock nor a note.
fn assert_applied_publish_is_rolled_back_at_timeout(
    fs: &FaultFs,
    lock: &Path,
    err: fn() -> io::Error,
) {
    let left = publish_applies_then_reports(fs, lock, err, 1);
    let clock = FakeClock::new();
    let result = acquire_xflock_with_ops(lock, &opts_fast(0), fs, &FakeLiveness::new(), &clock);
    let failure = result.unwrap_err();
    assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
    assert!(!failure.to_string().contains(MAY_HOLD_NOTE), "{failure}");
    let unlisted = usize::from(fs.linux_smb.load(Ordering::Acquire));
    assert_eq!(left.load(Ordering::Acquire), unlisted);
    assert_dir_empty(lock.parent().unwrap());
}

/// The call is interrupted in its first poll sleep and leaves no lock.
fn assert_applied_publish_is_rolled_back_on_interrupt(
    fs: &FaultFs,
    lock: &Path,
    err: fn() -> io::Error,
) {
    let left = publish_applies_then_reports(fs, lock, err, 1);
    let clock = InterruptingClock {
        inner: FakeClock::new(),
        interrupted: AtomicBool::new(false),
    };
    let payload = catch_unwind(AssertUnwindSafe(|| {
        acquire_xflock_with_ops(lock, &opts_fast(5_000), fs, &FakeLiveness::new(), &clock)
    }))
    .unwrap_err();
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"interrupted"));
    let unlisted = usize::from(fs.linux_smb.load(Ordering::Acquire));
    assert_eq!(left.load(Ordering::Acquire), unlisted);
    assert_dir_empty(lock.parent().unwrap());
}

// ---- Every Fault of `conformance/faults/catalog.json` ----

/// Gets the path of a lock in an empty directory.
type FaultHandler = fn(PathBuf);

/// The handler of every catalog fault. This is the port's only list of them, because the tests
/// of the packaged crate run without the catalog.
fn catalog_faults() -> &'static [(&'static str, FaultHandler)] {
    &[
        // ==================== INSPECTION ====================
        ("timeout-holder-state-contended-or-invalid", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            // Contended transitioning (rename EEXIST, lock absent at timeout)
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eexist()))));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            assert!(matches!(
                err,
                LockError::Timeout {
                    holder_state: LockHolderState::Contended,
                    holder_token: None,
                    ..
                }
            ));
            // A stale path says that the lock is gone. A listing that stays stale says nothing.
            for (call, expected) in [
                (Call::Lstat, LockHolderState::Contended),
                (Call::Listdir, LockHolderState::Unknown),
            ] {
                plant_lock(&held_of(&lock), &live.build_owner_identity());
                let fs = FaultFs::nfs();
                fail_calls(&fs, call, &held_of(&lock), |_| true, err_estale);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{call:?}: {failure:?}");
                };
                assert_eq!(*holder_state, expected, "{call:?}: {failure}");
                std::fs::remove_dir_all(&lock).unwrap();
            }
            // Unexpected foreign dir -> invalid
            fs.hooks.lock().unwrap().rename = None;
            std::fs::create_dir_all(held_of(&lock)).unwrap();
            std::fs::write(held_of(&lock).join("stranger.txt"), "hi").unwrap();
            let err2 =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            assert!(matches!(
                err2,
                LockError::Timeout {
                    holder_state: LockHolderState::Invalid,
                    holder_token: None,
                    ..
                }
            ));
        }),
        ("local-stale-inspection-race-absent", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let lock_c = held_of(&lock);
            let removed = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if !removed.swap(true, Ordering::AcqRel) && p.starts_with(&lock_c) {
                    let _ = std::fs::remove_dir_all(&lock_c);
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let insp =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Absent);
            let _ = tok;

            for (call, err) in [
                (Call::Listdir, err_eio as fn() -> io::Error),
                (Call::Listdir, err_eacces),
            ] {
                release_leaves_a_successor_that_came_meanwhile(&lock, |fs, _, successor_comes| {
                    let comes = move |nth| {
                        if nth == 0 {
                            successor_comes();
                        }
                        nth == 0
                    };
                    fail_calls(fs, call, &held_of(&lock), comes, err);
                });
            }
            for err in [err_eio as fn() -> io::Error, err_estale, err_enoent] {
                release_leaves_a_successor_that_came_meanwhile(
                    &lock,
                    |fs, record, successor_comes| {
                        let rec = record.to_path_buf();
                        let fired = AtomicBool::new(false);
                        fs.hooks.lock().unwrap().lstat = Some(Box::new(move |at, _| {
                            if at == rec && !fired.swap(true, Ordering::AcqRel) {
                                successor_comes();
                                return Some(Err(err()));
                            }
                            None
                        }));
                    },
                );
            }
            for is_symlink in [true, false] {
                release_leaves_a_successor_that_came_meanwhile(
                    &lock,
                    |fs, record, successor_comes| {
                        let rec = record.to_path_buf();
                        let fired = AtomicBool::new(false);
                        fs.hooks.lock().unwrap().lstat = Some(Box::new(move |at, inner| {
                            if at == rec && !fired.swap(true, Ordering::AcqRel) {
                                let mut st = inner.lstat(at).unwrap();
                                successor_comes();
                                st.is_symlink_or_reparse = is_symlink;
                                st.is_file = false;
                                st.is_dir = !is_symlink;
                                return Some(Ok(st));
                            }
                            None
                        }));
                    },
                );
            }
        }),
        ("in-flight-inspection-transition-and-mismatches", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            // Owner vanishes between listdir and read -> re-lists as empty, never unexpected.
            let lock_c = lock.clone();
            let tok_file = held_of(&lock).join(protocol::owner_filename(&tok));
            let vanished = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if p == tok_file && !vanished.swap(true, Ordering::AcqRel) {
                    let _ = std::fs::remove_file(&tok_file);
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let insp =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Empty);
            // Token mismatch -> unexpected.
            let other_tok = "20261219T143012Z-000001-mismatch0001";
            let raw = protocol::serialize_owner_record(other_tok, &live.build_owner_identity());
            std::fs::write(held_of(&lock_c).join(protocol::owner_filename(&tok)), raw).unwrap();
            fs.hooks.lock().unwrap().read_regular = None;
            let insp2 =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp2.kind, InspectionKind::Unexpected);
            // Two entries -> unexpected, and nothing is removed.
            let second = held_of(&lock).join("owner-20261219T143012Z-000001-second000001.json");
            std::fs::write(&second, "{}").unwrap();
            let failure =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            let LockError::Timeout { holder_state, .. } = &failure else {
                panic!("{failure:?}");
            };
            assert_eq!(*holder_state, LockHolderState::Invalid, "{failure}");
            assert_eq!(RealFs.listdir(&held_of(&lock)).unwrap().len(), 2);
            std::fs::remove_dir_all(&lock).unwrap();

            // A holder releases its own record beside another entry, and only its own.
            for (theirs, released) in [(true, Some(false)), (false, None)] {
                let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let record = held_of(&lock).join(protocol::owner_filename(&token));
                if !theirs {
                    std::fs::rename(&record, held_of(&lock).join("foreign")).unwrap();
                }
                std::fs::write(held_of(&lock).join("stranger.txt"), "hi").unwrap();
                let old = new_lock_token(&fs, &clock).unwrap();
                let result = retire_lock(&held_of(&lock), &old, None, &fs, &clock);
                assert_eq!(result.as_ref().ok().copied(), released, "{result:?}");
                assert_eq!(RealFs.listdir(&held_of(&lock)).unwrap().len(), 2);
                std::fs::remove_dir_all(&lock).unwrap();
            }

            for err in [err_enoent, err_estale] {
                for raise in [false, true] {
                    lasting_stale_listing_removes_only_an_empty_lock(&lock, err, raise);
                }
            }
        }),
        ("inspection-io-error-reports-unknown", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Err(err_emfile()))));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            match err {
                LockError::Timeout {
                    holder_state,
                    holder_token,
                    message,
                    ..
                } => {
                    assert_eq!(holder_state, LockHolderState::Unknown);
                    assert_eq!(holder_token, None);
                    assert!(message.contains("do not delete"));
                }
                other => panic!("expected Timeout(Unknown), got {other:?}"),
            }

            for (call, err) in [
                (Call::Read, err_eio as fn() -> io::Error),
                (Call::Listdir, err_eio),
                (Call::Listdir, err_eacces),
                (Call::Lstat, err_eio),
                (Call::Lstat, err_eacces),
            ] {
                let fs = FaultFs::new(PlatformOs::Linux);
                fail_calls(&fs, call, &held_of(&lock), |_| true, err);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{call:?}: {failure:?}");
                };
                assert_eq!(
                    *holder_state,
                    LockHolderState::Unknown,
                    "{call:?}: {failure}"
                );
                assert!(failure.to_string().contains("do not delete"), "{failure}");
            }
        }),
        ("fuse-mount-refused", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            let root = lock.parent().unwrap();
            let refused = |other: &Path, mount: &Path| {
                *fs.linux_fuse.lock().unwrap() = Some(mount.to_path_buf());
                let opts = opts_fast(0).make_parents(true);
                let err = acquire_xflock_with_ops(other, &opts, &fs, &live, &clock).unwrap_err();
                assert!(
                    matches!(&err, LockError::Io { source, .. }
                        if source.kind() == io::ErrorKind::Unsupported),
                    "{err:?}"
                );
                assert!(err.to_string().contains("FUSE mount"), "{err}");
                assert!(!other.exists());
            };
            // Nothing is made on a refused mount, also with make_parents.
            refused(&root.join("other.lock"), root);
            refused(&root.join("a/b/other.lock"), root);
            assert!(!root.join("a").exists());
            // A parent directory that turns out to be on a FUSE mount once it is made is refused.
            refused(&root.join("c/other.lock"), &root.join("c"));
            assert!(retire_lock(&held_of(&lock), held.token(), None, &fs, &clock).unwrap());
            std::mem::forget(held);
        }),
        // ==================== LINUX SMB ====================
        ("smb-transient-eio-retried-only-on-smb", |lock| {
            // On SMB: transient EIO on retire rename is retried and succeeds.
            let fs_smb = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let count = AtomicUsize::new(0);
            fs_smb.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if count.fetch_add(1, Ordering::AcqRel) < 2 {
                    return Some(Err(err_eio()));
                }
                None
            }));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs_smb, &clock).unwrap());

            // On local FS: EIO propagates immediately without retry.
            let fs_local = FaultFs::new(PlatformOs::Linux);
            let tok2 = plant_lock(&held_of(&lock), &live.build_owner_identity());
            fs_local.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eio()))));
            assert!(retire_lock(&held_of(&lock), &tok2, None, &fs_local, &clock).is_err());
            std::fs::remove_dir_all(&lock).unwrap();

            for call in [Call::Lstat, Call::Listdir, Call::Read, Call::Unlink] {
                let failed =
                    release_meets_one_failure_at_each_call(&lock, FaultFs::linux_smb, |fs, nth| {
                        fail_calls(fs, call, &held_of(&lock), move |n| n == nth, err_eio)
                    });
                assert_eq!(failed, 0, "{call:?}");
            }
        }),
        ("smb-synthetic-inode-and-enotdir", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            // `StatInfo` has no inode number, so a changing one has no effect.
            let insp = inspect_lock_path(
                &held_of(&lock),
                true,
                std::slice::from_ref(&tok),
                f64::INFINITY,
                &fs,
                &clock,
            )
            .unwrap();
            assert_eq!(insp.kind, InspectionKind::Valid);
            assert_eq!(insp.token(), Some(tok.as_str()));
            // Transient ENOTDIR on SMB commit rename retries cleanly once lock clears.
            std::fs::remove_dir_all(&lock).unwrap();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if !once.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_enotdir()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(200), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // The same for a release.
            let (fs, clock) = (FaultFs::linux_smb(), FakeClock::new());
            let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
            fail_calls(&fs, Call::Rename, &lock, |nth| nth == 0, err_enotdir);
            assert!(retire_lock(&held_of(&lock), &token, None, &fs, &clock).unwrap());
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-transient-non-dir-lstat-rechecked", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let bad_lstats = AtomicUsize::new(0);
            let lock_c = lock.clone();
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == lock_c && bad_lstats.fetch_add(1, Ordering::AcqRel) < 2 {
                    let mut st = real.lstat(p).ok()?;
                    st.is_dir = false;
                    st.is_file = true;
                    return Some(Ok(st));
                }
                None
            }));
            let st =
                crate::fs::lstat_dir_or_recheck_smb(&fs, &clock, &lock, f64::INFINITY).unwrap();
            assert!(st.is_dir);
        }),
        ("smb-cached-non-dir-acquire", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let lock_c = held_of(&lock);
            // Persistent false non-dir on SMB with short timeout -> Timeout(Unknown), NOT NotADirectory.
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == lock_c {
                    let mut st = real.lstat(p).ok()?;
                    st.is_dir = false;
                    st.is_file = true;
                    return Some(Ok(st));
                }
                None
            }));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap_err();
            assert!(matches!(
                err,
                LockError::Timeout {
                    holder_state: LockHolderState::Unknown,
                    ..
                }
            ));
        }),
        ("smb-cached-non-dir-locktmp", |lock| {
            let fs = FaultFs::linux_smb();
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            std::fs::create_dir(&lock).unwrap();
            let no_dir_for = |times: usize| {
                fail_calls(&fs, Call::Lstat, &lock, move |nth| nth < times, err_enotdir);
            };
            let acquire = |timeout_ms| {
                acquire_xflock_with_ops(&lock, &opts_fast(timeout_ms), &fs, &live, &clock)
            };
            no_dir_for(20);
            let held = acquire(5_000).unwrap();
            assert!(clock.total_slept() > 0.4, "{:?}", clock.sleeps());
            no_dir_for(20);
            assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
            assert!(clock.total_slept() > 0.8, "{:?}", clock.sleeps());

            no_dir_for(usize::MAX);
            for timeout_ms in [0, 500] {
                let err = acquire(timeout_ms).unwrap_err();
                assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
                assert!(err.to_string().contains("SMB mount can say so wrongly"));
            }
            let err = acquire(5_000).unwrap_err();
            assert!(matches!(err, LockError::NotADirectory { .. }), "{err:?}");
        }),
        ("smb-acquire-waits-out-refused-publish", |lock| {
            let fs = FaultFs::linux_smb();
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            let opts = opts_fast(200_000).poll_interval(Duration::from_secs(1));
            fail_calls(
                &fs,
                Call::Rename,
                &held_of(&lock),
                |nth| nth < 60,
                err_eacces,
            );
            let held = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap();
            assert!(clock.total_slept() > 30.0);
            assert!(held.release_with_ops(&fs, &live, &clock).unwrap());

            fail_calls(&fs, Call::Rename, &held_of(&lock), |_| true, err_eacces);
            let failure = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap_err();
            assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
            assert!(failure.to_string().contains("was refused with"));
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-leaked-handle-eio-release", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let unlink_owner_called = Arc::new(AtomicBool::new(false));
            let unlink_owner_flag = Arc::clone(&unlink_owner_called);
            let owner_name = protocol::owner_filename(&tok);
            let owner_path = held_of(&lock).join(&owner_name);
            fs.hooks.lock().unwrap().unlink = Some(Box::new(move |p, _| {
                if p == owner_path {
                    unlink_owner_flag.store(true, Ordering::Release);
                }
                None
            }));
            let calls = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                // Fail for >2s (past normal 1s window, well inside 60s SMB window).
                if calls.fetch_add(1, Ordering::AcqRel) < 20 {
                    return Some(Err(err_eio()));
                }
                None
            }));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
            assert!(clock.total_slept() > 1.0);
            assert!(!unlink_owner_called.load(Ordering::Acquire));
            assert!(
                !fs.events()
                    .iter()
                    .any(|e| e == &format!("unlink:{}", held_of(&lock).join(&owner_name).display()))
            );
        }),
        ("smb-held-lock-is-never-listed-or-opened", |lock| {
            let live = FakeLiveness::new();
            for owner in [live.make_dead_owner(), live.build_owner_identity()] {
                let token = plant_lock(&held_of(&lock), &owner);
                // `FaultFs` fails the test when anything looks into the lock.
                let (fs, clock) = (FaultFs::linux_smb(), FakeClock::new());
                for timeout_ms in [0, 30_000] {
                    let failure =
                        acquire_xflock_with_ops(&lock, &opts_fast(timeout_ms), &fs, &live, &clock)
                            .unwrap_err();
                    let LockError::Timeout {
                        holder_token: None,
                        holder_state: LockHolderState::Contended,
                        message,
                        ..
                    } = &failure
                    else {
                        panic!("{failure:?}");
                    };
                    assert!(
                        message.contains("does not look for the holder"),
                        "{message}"
                    );
                }
                let other = "20261219T143012Z-000001-0000000000000000000";
                assert!(!retire_lock(&held_of(&lock), other, None, &fs, &clock).unwrap());
                assert!(retire_lock(&held_of(&lock), &token, None, &fs, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("smb-mount-that-fails-statfs-is-not-looked-into", |lock| {
            let live = FakeLiveness::new();
            let token = plant_lock(&held_of(&lock), &live.make_dead_owner());
            // `FaultFs` fails the test when anything looks into the lock.
            let (fs, clock) = (FaultFs::linux_smb(), FakeClock::new());
            for fails_at in 1.. {
                fs.fs_checks.store(0, Ordering::Release);
                fs.statfs_fails_at.store(fails_at, Ordering::Release);
                let failure = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock)
                    .unwrap_err();
                let LockError::Timeout {
                    holder_token: None,
                    holder_state: LockHolderState::Contended,
                    ..
                } = &failure
                else {
                    panic!("statfs fails at check {fails_at}: {failure:?}");
                };
                if fails_at > fs.fs_checks.load(Ordering::Acquire) {
                    break;
                }
            }
            fs.statfs_fails_at.store(0, Ordering::Release);
            assert!(release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
            // A release does not list a lock that a foreign entry keeps.
            for fails_at in 1.. {
                let token = plant_lock(&held_of(&lock), &live.make_dead_owner());
                std::fs::create_dir(held_of(&lock).join("junk")).unwrap();
                fs.fs_checks.store(0, Ordering::Release);
                fs.statfs_fails_at.store(fails_at, Ordering::Release);
                assert!(release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
                fs.statfs_fails_at.store(0, Ordering::Release);
                std::fs::remove_dir(held_of(&lock).join("junk")).unwrap();
                std::fs::remove_dir(held_of(&lock)).unwrap();
                if fails_at > fs.fs_checks.load(Ordering::Acquire) {
                    break;
                }
            }
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-release-raises-an-lstat-error-of-its-record", |lock| {
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            // `FaultFs` fails the test when anything looks into the lock.
            let fs = FaultFs::linux_smb();
            let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let record = held_of(&lock).join(protocol::owner_filename(&token));
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |asked, _| {
                (asked == record).then(|| Err(err_eio()))
            }));
            let err = release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap_err();
            assert!(
                matches!(&err, LockError::Io { source, .. } if crate::fs::is_eio_error(source)),
                "{err:?}"
            );
            fs.hooks.lock().unwrap().lstat = None;
            assert!(release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-release-counts-only-a-regular-record", |lock| {
            // `FaultFs` fails the test when anything looks into the lock.
            let (fs, clock) = (FaultFs::linux_smb(), FakeClock::new());
            let token = new_lock_token(&fs, &clock).unwrap();
            let planted = held_of(&lock).join(protocol::owner_filename(&token));
            std::fs::create_dir_all(&planted).unwrap();
            assert!(!release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
            assert!(planted.is_dir());
            std::fs::remove_dir_all(&lock).unwrap();
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-lost-release-settled-by-names", |lock| {
            for there in ["nothing", "successor", "cached record"] {
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let fs = FaultFs::linux_smb();
                let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let record = held_of(&lock).join(protocol::owner_filename(&token));
                let shown = RealFs.lstat(&held_of(&lock)).unwrap();
                let shown_record = RealFs.lstat(&record).unwrap();
                std::fs::remove_dir_all(held_of(&lock)).unwrap();
                if there == "successor" {
                    plant_lock(&held_of(&lock), &live.build_owner_identity());
                }
                if there == "cached record" {
                    // For a second, another mount still shows it. Each change to it fails.
                    let path = held_of(&lock);
                    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |asked, _| {
                        let cached = [(&path, shown), (&record, shown_record)];
                        let hit = cached.iter().find(|(at, _)| asked == at.as_path());
                        hit.map(|(_, st)| Ok(*st))
                    }));
                }
                assert!(!retire_lock(&held_of(&lock), &token, None, &fs, &clock).unwrap());
                assert!(clock.total_slept() < 0.5, "{}", clock.total_slept());
                if there == "successor" {
                    std::fs::remove_dir_all(&lock).unwrap();
                }
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        (
            "smb-release-survives-missing-errors-between-refusals",
            |lock| {
                let fs = FaultFs::linux_smb();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let n = AtomicUsize::new(0);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                    match n.fetch_add(1, Ordering::AcqRel) {
                        0 | 2 => Some(Err(err_eio())),
                        1 => Some(Err(err_enoent())),
                        _ => None,
                    }
                }));
                assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
            },
        ),
        ("smb-failed-acquire-cleanup-shares-single-limit", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = held_of(&lock);
            // Interrupt right after commit (during post-commit prune); rollback retire rename
            // persistently fails with EIO. All 3 rollback attempts must share ONE 60s budget!
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, _, _| {
                if src.parent() == Some(lock_c.as_path()) {
                    return Some(Err(err_eio()));
                }
                None
            }));
            fs.hooks.lock().unwrap().scan_dir =
                Some(Box::new(|_, _, _| panic!("interrupt after commit")));
            let res = catch_unwind(AssertUnwindSafe(|| {
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock)
            }));
            assert!(res.is_err());
            // Single shared 60s budget across all 3 rollback attempts, not 3 * 60s!
            assert!(
                clock.total_slept() >= 59.0 && clock.total_slept() <= 62.0,
                "slept {}",
                clock.total_slept()
            );
        }),
        ("smb-release-rechecks-transient-non-dir-lstat", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let once = AtomicBool::new(false);
            let lock_c = held_of(&lock);
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == lock_c && !once.swap(true, Ordering::AcqRel) {
                    let mut st = real.lstat(p).ok()?;
                    st.is_dir = false;
                    st.is_file = true;
                    return Some(Ok(st));
                }
                None
            }));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
        }),
        ("smb-applied-publish-settled-by-names", |lock| {
            for err in [err_eio, err_enotdir] {
                let fs = FaultFs::linux_smb();
                assert_applied_publish_is_rolled_back_at_timeout(&fs, &lock, err);
                let fs = FaultFs::linux_smb();
                assert_applied_publish_is_rolled_back_on_interrupt(&fs, &lock, err);
            }
            let hide_lock = |fs: &FaultFs| {
                let path = held_of(&lock);
                let mut hidden = 0;
                fs.hooks.lock().unwrap().lstat = Some(Box::new(move |asked, _| {
                    (asked == path && path.exists() && hidden < 2).then(|| {
                        hidden += 1;
                        Err(err_enoent())
                    })
                }));
            };
            let cases: [(fn() -> io::Error, u64, usize); 4] = [
                (err_eio, 5_000, 1),
                (err_enotdir, 5_000, 1),
                (err_enoent, 5_000, 2),
                (err_enoent, 0, 1),
            ];
            for (err, timeout_ms, stages) in cases {
                let (fs, clock) = (FaultFs::linux_smb(), FakeClock::new());
                if err().kind() == ErrorKind::NotFound {
                    hide_lock(&fs);
                }
                let live = FakeLiveness::new();
                publish_applies_then_reports(&fs, &lock, err, 0);
                let opts = opts_fast(timeout_ms);
                let held = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock);
                assert_eq!(count_events(&fs, "write:"), stages);
                assert!(held.unwrap().release_with_ops(&fs, &live, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        // ==================== NFS CACHE ====================
        ("nfs4-cached-negative-lookup-sleeps", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eexist()))));
            let _ =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap_err();
            assert_ne!(clock.sleeps().len(), 0);
        }),
        (
            "lost-nfs3-commit-empty-same-inode-and-retire-errnos",
            |lock| {
                // Test ENOENT, ESTALE, and EINVAL lost retire rename receipts.
                for mk_err in [err_enoent, err_estale, err_einval] {
                    let fs = FaultFs::nfs();
                    let live = FakeLiveness::new();
                    let clock = FakeClock::new();
                    let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                    let once = AtomicBool::new(false);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                        if !once.swap(true, Ordering::AcqRel) {
                            real.rename(src, dst).unwrap();
                            return Some(Err(mk_err()));
                        }
                        None
                    }));
                    assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
                    assert!(!held_of(&lock).exists());

                    // The same error after another process released the lock returns `false`.
                    let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                    let raced = held_of(&lock);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, _, _| {
                        if src.parent() == Some(raced.as_path()) && raced.exists() {
                            std::fs::remove_file(src).unwrap();
                            std::fs::remove_dir(&raced).unwrap();
                            return Some(Err(mk_err()));
                        }
                        None
                    }));
                    assert!(!retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
                }
            },
        ),
        (
            "inspect-stale-readdir-estale-recovery-and-live-raise",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                // Empty dir whose stale READDIR returns a vanished owner that raises ESTALE -> recovers as Absent!
                std::fs::create_dir_all(held_of(&lock)).unwrap();
                let lock_c = held_of(&lock);
                fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                    if p == lock_c {
                        return Some(Ok(vec![String::from(
                            "owner-20261219T143012Z-000001-stale0001.json",
                        )]));
                    }
                    None
                }));
                fs.hooks.lock().unwrap().read_regular =
                    Some(Box::new(|_, _, _| Some(Err(err_estale()))));
                let insp =
                    inspect_lock_path(&held_of(&lock), true, &[], f64::INFINITY, &fs, &clock)
                        .unwrap();
                assert_eq!(insp.kind, InspectionKind::Absent);
                // Live non-empty dir with ESTALE on owner -> raises ESTALE when raise_on_error=true!
                let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                fs.hooks.lock().unwrap().listdir = None;
                let err = inspect_lock_path(&held_of(&lock), true, &[], f64::INFINITY, &fs, &clock)
                    .unwrap_err();
                assert!(is_estale_error(&err));
            },
        ),
        ("release-recovers-from-stale-cached-locktmp", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let refreshed = Arc::new(AtomicBool::new(false));
            let ref2 = Arc::clone(&refreshed);
            let lock_dir = lock.clone();
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                if p == lock_dir {
                    refreshed.store(true, Ordering::Release);
                }
                Some(Ok(()))
            }));
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if !ref2.load(Ordering::Acquire) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
        }),
        ("acquire-recovers-from-stale-cached-lock-path", |lock| {
            // What the client shows until a timestamp changes: no lock, an error, or an empty one.
            type Shown = fn(&mut FaultHooks, Arc<AtomicBool>, PathBuf);
            fn stale(fresh: &AtomicBool, at: &Path, lock: &Path) -> bool {
                at == lock && !fresh.load(Ordering::Acquire)
            }
            let shown: [Shown; 4] = [
                |hooks, fresh, lock| {
                    hooks.lstat = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &lock).then(|| Err(err_enoent()))
                    }));
                },
                |hooks, fresh, lock| {
                    hooks.lstat = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &lock).then(|| Err(err_estale()))
                    }));
                },
                |hooks, fresh, lock| {
                    hooks.listdir = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &lock).then(|| Err(err_estale()))
                    }));
                },
                |hooks, fresh, lock| {
                    hooks.listdir = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &lock).then(|| Ok(Vec::new()))
                    }));
                },
            ];
            for show in shown {
                let fs = FaultFs::nfs();
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                plant_lock(&held_of(&lock), &live.make_dead_owner());
                let fresh = Arc::new(AtomicBool::new(false));
                let (parent, path) = (lock.clone(), held_of(&lock));
                let mut hooks = fs.hooks.lock().unwrap();
                show(&mut hooks, Arc::clone(&fresh), held_of(&lock));
                hooks.utime = Some(Box::new(move |at, _, _| {
                    if at == path || at == parent {
                        fresh.store(true, Ordering::Release);
                    }
                    Some(Ok(()))
                }));
                drop(hooks);
                let held =
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
                assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        (
            "existing-locktmp-looks-absent-until-parent-touched",
            |lock| {
                let fs = FaultFs::nfs();
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let lock_dir = lock.clone();
                std::fs::create_dir(&lock_dir).unwrap();
                let parent = lock.parent().unwrap().to_path_buf();
                let stale = Arc::new(AtomicBool::new(true));
                let (shown, refreshed) = (Arc::clone(&stale), Arc::clone(&stale));
                let mut hooks = fs.hooks.lock().unwrap();
                hooks.utime = Some(Box::new(move |p, _, _| {
                    if p == parent {
                        refreshed.store(false, Ordering::Release);
                    }
                    Some(Ok(()))
                }));
                hooks.lstat = Some(Box::new(move |p, _| {
                    (p == lock_dir && shown.load(Ordering::Acquire)).then(|| Err(err_enoent()))
                }));
                drop(hooks);
                let held =
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
                assert!(!stale.swap(true, Ordering::AcqRel));
                // A release does not need to see the lock directory, only `held` in it.
                assert!(retire_lock(&held_of(&lock), held.token(), None, &fs, &clock).unwrap());
                assert!(!held_of(&lock).exists());
                std::mem::forget(held);
            },
        ),
        // ==================== POSIX COMPAT ====================
        ("posix-eacces-eperm-cross-user-hint", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            let acquire =
                || acquire_xflock_with_ops(&lock, &opts_fast(200), &fs, &live, &clock).unwrap_err();
            let lock_dir = lock.clone();
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |at, _, _| {
                (at.parent() == Some(lock_dir.as_path())).then(|| Err(err_eacces()))
            }));
            let err = acquire();
            assert!(matches!(err, LockError::Io { .. }), "{err:?}");
            assert!(err.to_string().contains("same user"), "got: {err}");
            fs.hooks.lock().unwrap().mkdir = None;
            assert_eq!(clock.total_slept(), 0.0);

            fail_calls(&fs, Call::Rename, &held_of(&lock), |_| true, err_eperm);
            let err = acquire();
            assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
            let message = err.to_string();
            assert!(
                message.contains("was refused with") && message.contains("same user"),
                "got: {message}"
            );

            fs.may_write_dir.store(false, Ordering::Release);
            let before = clock.total_slept();
            let err = acquire();
            assert!(matches!(err, LockError::Io { .. }), "{err:?}");
            assert!(err.to_string().contains("same user"), "got: {err}");
            assert_eq!(clock.total_slept(), before);
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("publish-on-a-full-disk-fails-at-once", |lock| {
            for err in [err_enospc, err_edquot] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                fail_calls(&fs, Call::Rename, &held_of(&lock), |_| true, err);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(30_000), &fs, &live, &clock)
                        .unwrap_err();
                let LockError::Io { source, .. } = &failure else {
                    panic!("{failure:?}");
                };
                assert!(is_space_exhausted_errno(source), "{source}");
                assert_eq!(clock.total_slept(), 0.0);
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("refused-publish-waits-whatever-its-errno", |lock| {
            for err in [
                err_enoent, err_eio, err_eacces, err_eperm, err_ebusy, err_einval,
            ] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let calls = fail_calls(&fs, Call::Rename, &held_of(&lock), |nth| nth < 6, err);
                let held = acquire_xflock_with_ops(&lock, &opts_fast(30_000), &fs, &live, &clock);
                assert!(held.unwrap().release_with_ops(&fs, &live, &clock).unwrap());
                assert_eq!(calls.load(Ordering::Acquire), 7);

                fail_calls(&fs, Call::Rename, &held_of(&lock), |_| true, err);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(50), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{failure:?}");
                };
                assert_eq!(*holder_state, LockHolderState::Contended);
                let refusal = format!("was refused with {}", err());
                assert!(failure.to_string().contains(&refusal), "{failure}");
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("contender-waits-for-another-users-lock", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            plant_lock(&held_of(&lock), &live.build_owner_identity());
            let path = held_of(&lock);
            let denials = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&denials);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, to, _| {
                if to != path || !path.exists() {
                    return None;
                }
                if seen.fetch_add(1, Ordering::AcqRel) == 2 {
                    std::fs::remove_dir_all(&path).unwrap();
                }
                Some(Err(err_eperm()))
            }));
            let held = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert_eq!(denials.load(Ordering::Acquire), 3);
            assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("flush-ignores-only-unsupported-errnos", |_| {
            assert!(crate::fs::is_fsync_unsupported_errno(&err_einval()));
            assert!(!crate::fs::is_fsync_unsupported_errno(&err_eio()));
            assert!(!crate::fs::is_fsync_unsupported_errno(&err_enospc()));
            assert!(!crate::fs::is_fsync_unsupported_errno(&err_edquot()));
            #[cfg(unix)]
            {
                assert!(crate::fs::is_fsync_unsupported_errno(
                    &io::Error::from_raw_os_error(libc::ENOTSUP)
                ));
                assert!(crate::fs::is_fsync_unsupported_errno(
                    &io::Error::from_raw_os_error(libc::ENOSYS)
                ));
                assert!(!crate::fs::is_fsync_unsupported_errno(
                    &io::Error::from_raw_os_error(libc::EBADF)
                ));
            }
        }),
        ("bsd-nofollow-emlink-eftype-symlink-refusal", |lock| {
            let _ = &lock; // Used on some platforms only.
            #[cfg(unix)]
            {
                let emlink = io::Error::from_raw_os_error(libc::EMLINK);
                assert!(is_nofollow_errno(&emlink));
                assert!(is_nofollow_or_nonreg_errno(&emlink));
                #[cfg(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "netbsd",
                    target_os = "openbsd",
                    target_os = "dragonfly"
                ))]
                {
                    let eftype = io::Error::from_raw_os_error(libc::EFTYPE);
                    assert!(is_nofollow_errno(&eftype));
                    assert!(is_nofollow_or_nonreg_errno(&eftype));
                }
                let fs = FaultFs::new(PlatformOs::Darwin);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(|_, _, _| {
                    Some(Err(io::Error::from_raw_os_error(libc::EMLINK)))
                }));
                let insp =
                    inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock)
                        .unwrap();
                assert_eq!(insp.kind, InspectionKind::Unexpected);
            }
        }),
        // ==================== PRUNING ====================
        ("pruned-stage-dir-refresh-and-recovery", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
            let mut state = AcquireState::new(held_of(&lock), &opts_fast(5000), &clock);
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            let sd = state.stage_dir.clone().unwrap();
            // Past the refresh interval -> touches stage_dir.
            clock.advance(REFRESH_INTERVAL_S + 1.0);
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            assert!(
                fs.events()
                    .iter()
                    .any(|e| e.starts_with(&format!("utime:{}", sd.display())))
            );
            // Remove stage_dir mid-wait -> next refresh abandons and restages!
            std::fs::remove_dir_all(&sd).unwrap();
            clock.advance(REFRESH_INTERVAL_S + 1.0);
            assert!(!ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            let _ = std::fs::remove_dir_all(&lock_c);
        }),
        ("interrupted-stage-prune-detaches-first", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_dir = lock.clone();
            let tok = "20200101T000000Z-000000-expired0001";
            let stage = lock_dir.join(format!("stage-{tok}"));
            std::fs::create_dir_all(&stage).unwrap();
            std::fs::write(
                stage.join(protocol::owner_filename(tok)),
                protocol::serialize_owner_record(tok, &live.build_owner_identity()),
            )
            .unwrap();
            // Interrupt pruner right after unlinking owner inside clean-<id>/.
            let stage_c = stage.clone();
            fs.hooks.lock().unwrap().unlink = Some(Box::new(move |p, real| {
                // Must have renamed stage -> clean BEFORE unlink!
                assert!(
                    !stage_c.exists(),
                    "stage must be detached to clean- before unlink"
                );
                real.unlink(p).unwrap();
                panic!("simulated pruner crash after unlink");
            }));
            let res = catch_unwind(AssertUnwindSafe(|| {
                let empty = HashSet::new();
                prune_expired_entries(
                    &held_of(&lock),
                    Some(clock.wall_time_s() + 10_000.0),
                    &empty,
                    None,
                    &fs,
                    &clock,
                )
            }));
            assert!(res.is_err());
            // Paused acquirer trying to publish original stage-<tok> fails ENOENT, never publishes empty dir!
            assert!(RealFs.rename(&stage, &held_of(&lock)).is_err());
            assert!(!held_of(&lock).exists());
        }),
        ("detach-first-clean-dir-stage-pruning", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_dir = lock.clone();
            let tok = "20200101T000000Z-000000-detach0001";
            let stage = lock_dir.join(format!("stage-{tok}"));
            std::fs::create_dir_all(&stage).unwrap();
            std::fs::write(
                stage.join(protocol::owner_filename(tok)),
                protocol::serialize_owner_record(tok, &live.build_owner_identity()),
            )
            .unwrap();
            let empty = HashSet::new();
            assert!(prune_expired_entries(
                &held_of(&lock),
                Some(clock.wall_time_s() + 10_000.0),
                &empty,
                None,
                &fs,
                &clock,
            ));
            let ev = fs.events();
            let idx_rename = ev
                .iter()
                .position(|e| e.starts_with("rename:") && e.contains("clean-"))
                .unwrap();
            let idx_unlink = ev
                .iter()
                .position(|e| e.starts_with("unlink:") && e.contains("clean-"))
                .unwrap();
            let idx_rmdir = ev
                .iter()
                .position(|e| e.starts_with("rmdir:") && e.contains("clean-"))
                .unwrap();
            assert!(idx_rename < idx_unlink && idx_unlink < idx_rmdir);
        }),
        ("owner-mode-0664-retire-max-mtime-ctime", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(fs.events().iter().any(|e| e.contains(":664:")));
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // Backdated mtime but fresh ctime on POSIX is NOT prematurely pruned!
            let st_fresh_ctime = StatInfo {
                is_dir: false,
                is_file: true,
                is_symlink_or_reparse: false,
                size: 100,
                mtime_s: 100.0,
                ctime_s: 990.0,
                mode: 0o664,
                uid: 0,
            };
            assert!(retire_receipt_age_s(&st_fresh_ctime, 1000.0, PlatformOs::Linux) < 60.0);
            assert!(retire_receipt_age_s(&st_fresh_ctime, 1000.0, PlatformOs::Win32) > 60.0);
        }),
        // ==================== PUBLISH / COMMIT ====================
        ("nfs-close-enospc", |lock| {
            // Layer 3 propagation and stage cleanup on space-exhausted write/close failure;
            // direct single checked close(2) without double-close is proven in
            // `fs::tests::unix_checked_close_propagates_enospc_once_without_double_close`.
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            fs.hooks.lock().unwrap().write_exclusive =
                Some(Box::new(|_, _, _, _, _| Some(Err(err_enospc()))));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            assert!(
                matches!(err, LockError::Io { ref source, .. } if is_space_exhausted_errno(source))
            );
            assert_dir_empty(lock.parent().unwrap());

            // The same for any one call that builds or publishes the stage.
            for fail in [
                (|_| Some(err_enospc())) as fn(&Path) -> Option<io::Error>,
                |_| Some(err_eio()),
            ] {
                acquire_with_a_fault_at_each_staging_call(
                    &lock,
                    false,
                    fail,
                    |nth, fs, clock, held| match held {
                        Ok(held) => {
                            assert!(
                                held.release_with_ops(fs, &FakeLiveness::new(), clock)
                                    .unwrap()
                            );
                        }
                        Err(error) => {
                            assert!(
                                matches!(error, LockError::Io { .. }),
                                "call {nth}: {error:?}"
                            );
                        }
                    },
                );
            }
        }),
        ("lost-nfs3-commit-rename", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = held_of(&lock);
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let lease = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(lease.token()))
                    .is_file()
            );
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("publish-ok-but-lock-empty", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lost = Arc::new(AtomicUsize::new(0));
            for timeout_ms in [0, 500] {
                let (lock_c, lost_c) = (held_of(&lock), Arc::clone(&lost));
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst != lock_c || once.swap(true, Ordering::AcqRel) {
                        return None;
                    }
                    real.rename(src, dst).unwrap();
                    for record in std::fs::read_dir(dst).unwrap() {
                        std::fs::remove_file(record.unwrap().path()).unwrap();
                        lost_c.fetch_add(1, Ordering::AcqRel);
                    }
                    Some(Ok(()))
                }));
                let got =
                    acquire_xflock_with_ops(&lock, &opts_fast(timeout_ms), &fs, &live, &clock);
                if timeout_ms == 0 {
                    assert!(matches!(got, Err(LockError::Timeout { .. })), "{got:?}");
                    assert!(!held_of(&lock).exists());
                    continue;
                }
                let lease = got.unwrap();
                assert!(
                    held_of(&lock)
                        .join(protocol::owner_filename(lease.token()))
                        .is_file()
                );
                assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            }
            assert_eq!(lost.load(Ordering::Acquire), 2);
        }),
        ("publish-ok-but-record-unreachable", |lock| {
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let fs = FaultFs::nfs();
            let lock_c = held_of(&lock);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst != lock_c {
                    return None;
                }
                let renamed = real.rename(src, dst);
                if renamed.is_ok() {
                    std::fs::remove_dir_all(dst).unwrap();
                    std::fs::write(dst, "not a lock").unwrap();
                }
                Some(renamed)
            }));
            let got = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock);
            let err = got.expect_err("the record cannot be reached");
            assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
            assert!(err.to_string().contains("lock path is not a directory"));
            assert_eq!(
                std::fs::read_to_string(held_of(&lock)).unwrap(),
                "not a lock"
            );
            std::fs::remove_file(held_of(&lock)).unwrap();

            #[cfg(unix)]
            let eloop = || io::Error::from_raw_os_error(libc::ELOOP);
            #[cfg(not(unix))]
            let eloop = err_enotdir;
            let errors: [fn() -> io::Error; 3] = [err_enotdir, eloop, err_estale];
            for (err, timeout_ms) in errors.iter().flat_map(|&err| [(err, 0), (err, 500)]) {
                let fs = FaultFs::nfs();
                let lock_c = held_of(&lock);
                let first = Arc::new(Mutex::new(None));
                let first_c = Arc::clone(&first);
                fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                    let mut first = first_c.lock().unwrap();
                    if p.parent() != Some(&lock_c) || first.is_some() {
                        return None;
                    }
                    *first = Some(p.to_path_buf());
                    Some(Err(err()))
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(timeout_ms), &fs, &live, &clock)
                        .unwrap();
                let record = held_of(&lock).join(protocol::owner_filename(lease.token()));
                assert!(record.is_file());
                assert_eq!(first.lock().unwrap().as_ref(), Some(&record));
                assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            }
        }),
        ("post-commit-base-exception-and-lazy-fs-probe", |lock| {
            // Uncontended acquire with timeout=0 performs zero probe_fs_now writes and refreshes commit mtime.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lease = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            assert!(!fs.events().iter().any(|e| e.contains("retire-")));
            assert!(
                fs.events()
                    .iter()
                    .any(|e| e.starts_with(&format!("utime:{}:", held_of(&lock).display())))
            );
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // Panic immediately after commit rolls back the committed lock!
            let fs2 = FaultFs::new(PlatformOs::Linux);
            let lock_c = held_of(&lock);
            let once = AtomicBool::new(false);
            fs2.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                assert!(
                    p != lock_c || once.swap(true, Ordering::AcqRel),
                    "post-commit panic"
                );
                None
            }));
            let res = catch_unwind(AssertUnwindSafe(|| {
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
            }));
            assert!(res.is_err());
            assert!(!held_of(&lock).exists());
        }),
        ("post-commit-interrupt", |lock| {
            // Post-commit interrupt releases our token; pre-commit interrupt preserves existing holder.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = held_of(&lock);
            let panic_once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                assert!(
                    p != lock_c || panic_once.swap(true, Ordering::AcqRel),
                    "KeyboardInterrupt after rename"
                );
                None
            }));
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock)
                }))
                .is_err()
            );
            assert!(!held_of(&lock).exists());

            // Pre-commit interrupt preserves existing holder!
            let holder_tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let fs2 = FaultFs::new(PlatformOs::Linux);
            fs2.hooks.lock().unwrap().rename =
                Some(Box::new(|_, _, _| panic!("pre-commit interrupt")));
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
                }))
                .is_err()
            );
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(&holder_tok))
                    .is_file()
            );
        }),
        ("publish-that-ran-and-reported-eio-is-adopted", |lock| {
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            for err in [err_eio, err_etimedout] {
                for stage_stays_visible in [false, true] {
                    let fs = FaultFs::nfs();
                    if stage_stays_visible {
                        // Even the timestamps of the stage change by its old name.
                        show_stage_from_client_cache(&fs, &lock, true);
                        fs.hooks.lock().unwrap().utime = Some(Box::new(|_, _, _| Some(Ok(()))));
                    }
                    publish_applies_then_reports(&fs, &lock, err, 0);
                    let held = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock)
                        .unwrap();
                    *fs.hooks.lock().unwrap() = FaultHooks::default();
                    let record = held_of(&lock).join(protocol::owner_filename(held.token()));
                    assert!(record.is_file());

                    // It did not run, because another process holds the lock.
                    fail_calls(&fs, Call::Rename, &held_of(&lock), |_| true, err);
                    let failure =
                        acquire_xflock_with_ops(&lock, &opts_fast(50), &fs, &live, &clock)
                            .unwrap_err();
                    let LockError::Timeout { holder_token, .. } = &failure else {
                        panic!("{failure:?}");
                    };
                    assert_eq!(holder_token.as_deref(), Some(held.token()));
                    assert!(failure.to_string().contains(&err().to_string()));
                    assert!(record.is_file());
                    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
                    assert_dir_empty(lock.parent().unwrap());
                }
            }
        }),
        ("locktmp-deleted-by-hand", |lock| {
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            // Someone deletes the lock directory just before the first `times` uses of it. It
            // can be deleted only while it is empty: never while the lock is held or staged.
            let deleted = |times: usize| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let left = Arc::new(AtomicUsize::new(times));
                let (dir, still) = (lock.clone(), Arc::clone(&left));
                let delete = Arc::new(move |used: &Path| {
                    if used.parent() == Some(dir.as_path())
                        && still.load(Ordering::Acquire) > 0
                        && std::fs::remove_dir(&dir).is_ok()
                    {
                        still.fetch_sub(1, Ordering::AcqRel);
                    }
                });
                let at_rename = Arc::clone(&delete);
                let mut hooks = fs.hooks.lock().unwrap();
                hooks.mkdir = Some(Box::new(move |at, _, _| {
                    delete(at);
                    None
                }));
                hooks.rename = Some(Box::new(move |_, to, _| {
                    at_rename(to);
                    None
                }));
                drop(hooks);
                (fs, left)
            };
            let (fs, left) = deleted(1);
            let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            assert_eq!(left.load(Ordering::Acquire), 0);
            // A release cannot meet a deleted lock directory: `held` is in it.
            let (fs, left) = deleted(1);
            assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
            assert_eq!(left.load(Ordering::Acquire), 1);
            assert_dir_empty(lock.parent().unwrap());

            // Every time: the acquisition times out, and leaves no lock.
            let (fs, left) = deleted(usize::MAX);
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
            assert!(left.load(Ordering::Acquire) < usize::MAX - 1);
            assert!(!held_of(&lock).exists());
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("ambiguous-commit-recovery-matrix", |lock| {
            for (commit_on_disk, mk_err) in [
                (true, err_enoent as fn() -> io::Error),
                (true, err_eexist),
                (true, err_enotempty),
                (true, err_eio),
                (false, err_eio),
                (false, err_estale),
            ] {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let lock_c = held_of(&lock);
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                        if commit_on_disk {
                            real.rename(src, dst).unwrap();
                        }
                        return Some(Err(mk_err()));
                    }
                    None
                }));
                let result = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock);
                assert_eq!(result.is_ok(), commit_on_disk, "{}", mk_err());
                if let Ok(lease) = result {
                    assert!(lease.release_with_ops(&fs, &live, &clock).unwrap());
                }
                assert!(!held_of(&lock).exists(), "orphan lock left behind");
            }

            let local: fn() -> FaultFs = || FaultFs::new(PlatformOs::Linux);
            // Three wrong ENOENT in a row are taken for the truth, here as in a release.
            let wrong: [fn(usize) -> Option<io::Error>; 5] = [
                |n| (n < 2).then(err_enoent),
                |n| (n < 1).then(err_eio),
                |_| Some(err_eio()),
                |_| Some(err_eacces()),
                |n| Some(if n < 2 { err_enoent() } else { err_eio() }),
            ];
            for wrong in wrong {
                for make_fs in [local, FaultFs::nfs, FaultFs::linux_smb, FaultFs::windows] {
                    for reported in [err_enoent, err_enotempty, err_eacces, err_eio, err_enotdir] {
                        applied_publish_is_never_stranded_silently(&lock, make_fs, reported, wrong);
                    }
                }
            }
            // The first look and the one at the rollback are both wrong.
            for gap in 2..12 {
                let wrong = move |n| (n < 2 || (gap..gap + 2).contains(&n)).then(err_enoent);
                applied_publish_is_never_stranded_silently(&lock, FaultFs::nfs, err_enoent, wrong);
            }
        }),
        ("stage-lost-while-building-restages", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_dir_c = lock.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(lock_dir_c.as_path()) && !once.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_eexist()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // A pruner takes the stage away before any one of the calls that build and publish it,
            // from a free lock or from a waiter.
            let prune = |stage: &Path| {
                let _ = std::fs::remove_dir_all(stage);
                None
            };
            for held in [false, true] {
                acquire_with_a_fault_at_each_staging_call(
                    &lock,
                    held,
                    prune,
                    |nth, fs, clock, held| {
                        let held = held.unwrap_or_else(|error| panic!("call {nth}: {error:?}"));
                        let seen =
                            inspect_lock_path(&held_of(&lock), true, &[], f64::INFINITY, fs, clock)
                                .unwrap();
                        assert_eq!(seen.token(), Some(held.token()), "call {nth}");
                        assert!(clock.total_slept() < 0.1, "{:?}", clock.sleeps());
                        assert!(
                            held.release_with_ops(fs, &FakeLiveness::new(), clock)
                                .unwrap()
                        );
                    },
                );
            }
        }),
        ("flush-error-never-confused-for-vanished-stage", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            // Even if write_exclusive returns NotFound (e.g., Win32 53/67 flush error) while
            // stage_dir still exists on disk under fsync=true, fail immediately without spinning!
            fs.hooks.lock().unwrap().write_exclusive =
                Some(Box::new(|_, _, _, _, _| Some(Err(err_enoent()))));
            let opts = LockOptions::new()
                .timeout(Duration::from_secs(5))
                .poll_interval(Duration::from_millis(10))
                .fsync(true);
            let err = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::Io { .. }));
            assert!(clock.total_slept().abs() < f64::EPSILON);

            // A stage directory that cannot be flushed is not published either.
            for err in [err_eio, err_enoent] {
                let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                fs.hooks.lock().unwrap().fsync_dir = Some(Box::new(move |_, _| Some(Err(err()))));
                let failure =
                    acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap_err();
                assert!(matches!(failure, LockError::Io { .. }), "{failure:?}");
                assert!(clock.sleeps().is_empty(), "{:?}", clock.sleeps());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("record-durable-fsync-before-commit", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let opts_dur = LockOptions::new()
                .timeout(Duration::from_secs(1))
                .fsync(true);
            let lease = acquire_xflock_with_ops(&lock, &opts_dur, &fs, &live, &clock).unwrap();
            let ev = fs.events();
            let idx_write = ev
                .iter()
                .position(|e| e.contains("write:") && e.contains("fsync=true"))
                .unwrap();
            let idx_fsync_dir = ev.iter().position(|e| e.starts_with("fsync_dir:")).unwrap();
            let idx_rename = ev.iter().position(|e| e.starts_with("rename:")).unwrap();
            assert!(idx_write < idx_fsync_dir && idx_fsync_dir < idx_rename);
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            let fs2 = FaultFs::new(PlatformOs::Linux);
            let lease2 =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock).unwrap();
            assert!(!fs2.events().iter().any(|e| e.starts_with("fsync_dir:")));
            assert!(retire_lock(&held_of(&lock), lease2.token(), None, &fs2, &clock).unwrap());
            std::mem::forget(lease2);
        }),
        ("failed-acquire-unreconciled-names-token", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = held_of(&lock);
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                }
                Some(Err(err_eio()))
            }));
            // The acquirer cannot see that it has the lock, and cannot release it.
            fail_calls(&fs, Call::Listdir, &held_of(&lock), |_| true, err_eio);
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("token=") && msg.contains("release_xflock("),
                "got: {msg}"
            );
        }),
        ("regular-file-at-lock-skips-cleanup-release", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            std::fs::write(&lock, b"regular file").unwrap();
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::NotADirectory { .. }));
            assert!(!fs.events().iter().any(|e| e.contains("retire-")));
        }),
        (
            "handoff-flush-dir-open-and-post-commit-interrupt-matrix",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                // Case 1: fsync_dir EIO propagates immediately.
                fs.hooks.lock().unwrap().fsync_dir = Some(Box::new(|_, _| Some(Err(err_eio()))));
                let opts = LockOptions::new()
                    .timeout(Duration::from_secs(1))
                    .fsync(true);
                assert!(matches!(
                    acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock),
                    Err(LockError::Io { .. })
                ));
                // Case 2: Panic during post-commit prune rolls back committed lock cleanly.
                let fs2 = FaultFs::new(PlatformOs::Linux);
                std::fs::create_dir_all(&lock).unwrap();
                fs2.hooks.lock().unwrap().scan_dir =
                    Some(Box::new(|_, _, _| panic!("interrupt in prune")));
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
                    }))
                    .is_err()
                );
                assert!(!held_of(&lock).exists());
            },
        ),
        (
            "empty-lock-recovery-platform-agnostic-and-win-delete-pending",
            |lock| {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                std::fs::create_dir_all(held_of(&lock)).unwrap();
                let lock_c = held_of(&lock);
                // Windows rename onto existing empty dir fails EEXIST -> rmdir clears it even at timeout=0!
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, dst, _| {
                    if dst == lock_c && dst.exists() {
                        return Some(Err(err_eexist()));
                    }
                    None
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
                std::mem::forget(lease);

                // An empty `held` that cannot be removed is a lock that is changing hands.
                std::fs::create_dir(held_of(&lock)).unwrap();
                let fs = FaultFs::windows();
                fail_calls(&fs, Call::Rename, &held_of(&lock), |_| true, err_eexist);
                fail_calls(&fs, Call::Rmdir, &held_of(&lock), |_| true, err_ebusy);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{failure:?}");
                };
                assert_eq!(*holder_state, LockHolderState::Contended, "{failure}");
                std::fs::remove_dir(held_of(&lock)).unwrap();
                assert_dir_empty(lock.parent().unwrap());

                for call in [Call::Lstat, Call::Listdir] {
                    windows_delete_pending_is_retried_boundedly(&lock, call);
                }
                windows_publish_waits_until_a_pending_delete_ends(&lock);
            },
        ),
        ("commit-posix-ebusy-consecutive-absent-backoff", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_ebusy()))));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::Timeout { .. }));
            assert_ne!(clock.sleeps().len(), 0);
        }),
        ("failed-empty-dir-rmdir-sleeps-with-jitter", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            std::fs::create_dir_all(held_of(&lock)).unwrap();
            let lock_c = held_of(&lock);
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eexist()))));
            fs.hooks.lock().unwrap().rmdir = Some(Box::new(move |p, _| {
                if p == lock_c {
                    return Some(Err(err_ebusy()));
                }
                None
            }));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap_err();
            assert!(matches!(
                err,
                LockError::Timeout {
                    holder_state: LockHolderState::Contended,
                    ..
                }
            ));
            assert_ne!(clock.sleeps().len(), 0);
        }),
        ("lost-reply-eexist-enotempty-completes-handoff", |lock| {
            for mk_err in [err_eexist, err_enotempty] {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let lock_c = held_of(&lock);
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                        real.rename(src, dst).unwrap();
                        return Some(Err(mk_err()));
                    }
                    None
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            }
        }),
        (
            "commit-rename-transient-enoent-revalidates-and-retries",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let n = AtomicUsize::new(0);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                    if n.fetch_add(1, Ordering::AcqRel) < 2 {
                        return Some(Err(err_enoent()));
                    }
                    None
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
                assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            },
        ),
        ("acquire-lost-reply-never-leaves-orphan-lock", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = held_of(&lock);
            let lock_c2 = held_of(&lock);
            let once_rename = AtomicBool::new(false);
            let hide_lstat = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !once_rename.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                // First few looks at <lock> wrongly report ENOENT; unsettled token rollback clears it!
                if p == lock_c2 && hide_lstat.fetch_add(1, Ordering::AcqRel) < 1 {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            match acquire_xflock_with_ops(&lock, &opts_fast(200), &fs, &live, &clock) {
                Ok(lease) => {
                    assert!(
                        retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap()
                    );
                    std::mem::forget(lease);
                }
                Err(_) => assert!(!held_of(&lock).exists()),
            }
        }),
        ("staging-failure-honors-timeout-and-names-cause", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_dir_c = lock.clone();
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(lock_dir_c.as_path()) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap_err();
            match err {
                LockError::Timeout { message, .. } => {
                    assert!(
                        message.contains("could not prepare the lock"),
                        "got: {message}"
                    );
                }
                other => panic!("expected Timeout, got {other:?}"),
            }
        }),
        (
            "enotdir-after-committed-rename-restage-sleep-and-reentrant-prune",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let lock_c = held_of(&lock);
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                        real.rename(src, dst).unwrap();
                        return Some(Err(err_enotdir()));
                    }
                    None
                }));
                let held =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
                // Reentrant prune guard never deadlocks.
                let table = LAST_PRUNE_MONO.get();
                let _g1 = table.guard.lock();
                let _g2 = table.guard.lock();
            },
        ),
        ("applied-publish-refused-timeout-rolls-back", |lock| {
            for platform in [PlatformOs::Linux, PlatformOs::Win32] {
                for err in [err_eexist, err_enotempty, err_eacces, err_eperm, err_ebusy] {
                    let fs = FaultFs::new(platform);
                    assert_applied_publish_is_rolled_back_at_timeout(&fs, &lock, err);
                }
            }
            for (fs, smb) in [(FaultFs::nfs(), false), (FaultFs::linux_smb(), true)] {
                show_stage_from_client_cache(&fs, &lock, smb);
                assert_applied_publish_is_rolled_back_at_timeout(&fs, &lock, err_enotempty);
            }
        }),
        ("applied-publish-unproven-stage-rolls-back", |lock| {
            let lock_dir = lock.clone();
            for refused_is_lock_dir in [false, true] {
                for refusal in [err_estale, err_eio, err_eperm] {
                    let make_fs = || {
                        let fs = FaultFs::nfs();
                        show_stage_from_client_cache(&fs, &lock, true);
                        let lock_dir = lock_dir.clone();
                        fs.hooks.lock().unwrap().utime = Some(Box::new(move |path, _, _| {
                            if (path == lock_dir) == refused_is_lock_dir {
                                Some(Err(refusal()))
                            } else {
                                Some(Ok(()))
                            }
                        }));
                        fs
                    };
                    let fs = make_fs();
                    assert_applied_publish_is_rolled_back_at_timeout(&fs, &lock, err_enotempty);
                    assert!(count_events(&fs, "utime:") > 0);

                    let (fs, live, clock) = (make_fs(), FakeLiveness::new(), FakeClock::new());
                    let left = publish_applies_then_reports(&fs, &lock, err_enoent, 0);
                    let held =
                        acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                    assert_eq!(left.load(Ordering::Acquire), 0);
                    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
                    assert_dir_empty(lock.parent().unwrap());
                }
            }
        }),
        ("applied-publish-refused-unreadable-rolls-back", |lock| {
            for err in [err_enotempty, err_eacces] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                publish_applies_then_reports(&fs, &lock, err, usize::MAX);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
                assert!(!failure.to_string().contains(MAY_HOLD_NOTE), "{failure}");
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("applied-publish-refused-interrupt-rolls-back", |lock| {
            for err in [err_enotempty, err_eacces] {
                let fs = FaultFs::new(PlatformOs::Linux);
                assert_applied_publish_is_rolled_back_on_interrupt(&fs, &lock, err);
            }
        }),
        ("plain-timeout-runs-no-rollback", |lock| {
            for holder in ["valid", "unreadable", "invalid"] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let record = held_of(&lock).join(protocol::owner_filename(&token));
                if holder == "invalid" {
                    std::fs::write(&record, "{").unwrap();
                }
                if holder == "unreadable" {
                    let path = held_of(&lock);
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |listed, _| {
                        (listed == path).then(|| Err(err_eacces()))
                    }));
                }
                let state = || {
                    let modified = std::fs::metadata(held_of(&lock))
                        .unwrap()
                        .modified()
                        .unwrap();
                    (std::fs::read(&record).unwrap(), modified)
                };
                let before = state();
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
                let message = failure.to_string();
                assert!(!message.contains(MAY_HOLD_NOTE), "{holder}: {message}");
                assert_eq!(clock.sleeps(), [0.0; 0], "{holder}");
                assert_eq!(count_events(&fs, "retire_rename:"), 0, "{holder}");
                assert_eq!(count_events(&fs, "rename:"), 1, "{holder}");
                let listing = format!("listdir:{}", held_of(&lock).display());
                let listings = fs.events().iter().filter(|e| **e == listing).count();
                assert_eq!(listings, 1, "{holder}");
                assert_eq!(state(), before, "{holder}");
                std::fs::remove_dir_all(&lock).unwrap();
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        // ==================== RECLAIM / LIVENESS ====================
        ("timeout-uninspectable-pid-never-dead", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            live.set_pid_identity(|_| PidIdentityVerdict::Unverified);
            // The PID exists but is not checked against the record, or nothing at all is known.
            for (probe, reason) in [
                (Some(true), "its start time could not be checked"),
                (None, "it may run on another host"),
            ] {
                live.set_probe(move |_, _, _| probe);
                let err =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout {
                    holder_state,
                    message,
                    ..
                } = err
                else {
                    panic!("{probe:?}: {err:?}");
                };
                assert_eq!(holder_state, LockHolderState::Unknown, "{probe:?}");
                assert!(message.contains(reason), "{probe:?}: {message}");
                assert!(message.contains("release_xflock("), "{probe:?}: {message}");
            }
        }),
        ("timeout-dead-holder-unreclaimed-reason", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&held_of(&lock), &live.make_dead_owner());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, dst, _| {
                let name = dst.file_name()?.to_string_lossy();
                name.starts_with("retire-").then(|| Err(err_eacces()))
            }));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(50), &fs, &live, &clock).unwrap_err();
            match err {
                LockError::Timeout {
                    holder_state,
                    message,
                    ..
                } => {
                    assert_eq!(holder_state, LockHolderState::Dead);
                    assert!(message.contains("was not reclaimed before the timeout"));
                    assert!(message.contains("must run as the same user, or share a group"));
                    assert!(message.contains("release_xflock("));
                }
                other => panic!("expected Timeout(Dead), got {other:?}"),
            }
            fs.hooks.lock().unwrap().rename = None;
            let lease = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("aba-two-waiters-reclaim", |lock| {
            // Waiter 2 begins retiring `dead_tok`; while Waiter 2 pauses at `rename(owner, retire)`,
            // Waiter 1 reclaims `dead_tok` and installs successor `S`. Waiter 2 resumes, hits ENOENT,
            // re-inspects, returns false, and never evicts successor `S`.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let dead_tok = plant_lock(&held_of(&lock), &live.make_dead_owner());
            let dead_owner_path = held_of(&lock).join(protocol::owner_filename(&dead_tok));
            let lock_c = lock.clone();
            let succ_slot = Arc::new(Mutex::new(String::new()));
            let succ_slot2 = Arc::clone(&succ_slot);
            let intercepted = Arc::new(AtomicBool::new(false));
            let intercepted2 = Arc::clone(&intercepted);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, _, _| {
                if src == dead_owner_path && !intercepted2.swap(true, Ordering::AcqRel) {
                    let fs1 = FaultFs::new(PlatformOs::Linux);
                    let live1 = FakeLiveness::new();
                    let clock1 = FakeClock::new();
                    let lease1 =
                        acquire_xflock_with_ops(&lock_c, &opts_fast(500), &fs1, &live1, &clock1)
                            .unwrap();
                    *succ_slot2.lock().unwrap() = lease1.token().to_owned();
                    std::mem::forget(lease1);
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert!(!retire_lock(&held_of(&lock), &dead_tok, None, &fs, &clock).unwrap());
            assert!(intercepted.load(Ordering::Acquire));
            let succ_tok = succ_slot.lock().unwrap().clone();
            assert_ne!(succ_tok, "");
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(&succ_tok))
                    .is_file()
            );
            fs.hooks.lock().unwrap().rename = None;
            assert!(retire_lock(&held_of(&lock), &succ_tok, None, &fs, &clock).unwrap());
        }),
        ("linux-hidepid2-is-alive", |_| {
            // With hidepid=2 only `kill` answers for the PID: alive, its start time unknown.
            let judge = |actual_start| {
                protocol::evaluate_pid_probe(
                    PlatformOs::Linux,
                    PidProbeState::Alive,
                    actual_start,
                    Some(500),
                )
            };
            assert_eq!(judge(None), PidIdentityVerdict::Unverified);
            assert_eq!(judge(Some(500)), PidIdentityVerdict::Verified);
            assert_eq!(judge(Some(501)), PidIdentityVerdict::Dead);
        }),
        ("linux-boot-id-bind-mount-rejected", |lock| {
            let _ = &lock; // Used on some platforms only.
            let mi_bind = "28 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                           35 28 0:21 / /proc rw - proc proc rw\n\
                           91 35 0:21 /fake /proc/sys/kernel/random/boot_id ro - proc proc ro\n";
            assert!(protocol::mountinfo_covers_path(
                mi_bind,
                "/proc/sys/kernel/random/boot_id"
            ));
            let mi_ro_sys = "28 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                             35 28 0:21 / /proc rw - proc proc rw\n\
                             91 35 0:21 /sys /proc/sys ro - proc proc ro\n";
            assert!(!protocol::mountinfo_covers_path(
                mi_ro_sys,
                "/proc/sys/kernel/random/boot_id"
            ));
            #[cfg(target_os = "linux")]
            {
                // Exercise `linux_boot_id_is_authentic` directly on real files/symlinks and
                // synthetic mountinfo: a file on tempfs has mismatched st_dev vs `/proc`, and a
                // bind-mounted `/proc/sys/kernel/random/boot_id` is rejected.
                let fake_boot = lock.with_extension("fake_boot_id");
                std::fs::write(&fake_boot, b"00000000-0000-4000-8000-000000000001\n").unwrap();
                let mi_file = lock.with_extension("mountinfo");
                std::fs::write(&mi_file, mi_ro_sys).unwrap();
                assert!(!crate::liveness::linux_boot_id_is_authentic(
                    &fake_boot, &mi_file
                ));
                let real_boot = Path::new("/proc/sys/kernel/random/boot_id");
                if real_boot.is_file() {
                    let sym_boot = lock.with_extension("sym_boot_id");
                    std::os::unix::fs::symlink(real_boot, &sym_boot).unwrap();
                    assert!(!crate::liveness::linux_boot_id_is_authentic(
                        &sym_boot, &mi_file
                    ));
                    std::fs::write(&mi_file, mi_bind).unwrap();
                    assert!(!crate::liveness::linux_boot_id_is_authentic(
                        real_boot, &mi_file
                    ));
                    std::fs::write(&mi_file, mi_ro_sys).unwrap();
                    assert!(crate::liveness::linux_boot_id_is_authentic(
                        real_boot, &mi_file
                    ));
                }
            }
        }),
        ("linux-timens-enoent-vs-eacces", |_| {
            let live = FakeLiveness::new();
            let mut owner = live.build_owner_identity();
            owner.timens = None;
            // Both ENOENT -> TIMENS_UNSUPPORTED ("") matches owner.timens == None!
            let d_ok = protocol::evaluate_liveness_scope(
                &owner,
                &LocalLivenessScope {
                    platform: PlatformOs::Linux,
                    host: owner.host.as_deref().unwrap(),
                    machine_id: owner.machine_id.as_deref(),
                    pidns: owner.pidns.as_deref(),
                    boot_id: owner.boot_id.as_deref(),
                    timens: Some(protocol::TIMENS_UNSUPPORTED),
                },
                None,
            );
            assert_eq!(d_ok, LivenessAction::NeedPidProbe);
            // EACCES -> timens == None -> fails closed to Unknown!
            let d_err = protocol::evaluate_liveness_scope(
                &owner,
                &LocalLivenessScope {
                    platform: PlatformOs::Linux,
                    host: owner.host.as_deref().unwrap(),
                    machine_id: owner.machine_id.as_deref(),
                    pidns: owner.pidns.as_deref(),
                    boot_id: owner.boot_id.as_deref(),
                    timens: None,
                },
                None,
            );
            assert_eq!(d_err, LivenessAction::Unknown);
        }),
        ("win-wait-for-single-object-still-active-259", |_| {
            // WAIT_OBJECT_0 proves exit, also with the exit code STILL_ACTIVE (259). Without
            // SYNCHRONIZE the process counts as alive, its start time unknown.
            for (state, expected) in [
                (PidProbeState::Dead, PidIdentityVerdict::Dead),
                (PidProbeState::Alive, PidIdentityVerdict::Unverified),
            ] {
                let verdict = protocol::evaluate_pid_probe(
                    PlatformOs::Win32,
                    state,
                    None,
                    Some(1_700_000_000_000),
                );
                assert_eq!(verdict, expected);
            }
        }),
        // ==================== RELEASE / RETIRE ====================
        (
            "release-neither-lists-the-lock-nor-reads-the-record",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
                std::fs::write(
                    held_of(&lock).join(protocol::owner_filename(&token)),
                    "{corrupt",
                )
                .unwrap();
                let lists = fail_calls(&fs, Call::Listdir, &held_of(&lock), |_| true, err_eacces);
                let reads = fail_calls(&fs, Call::Read, &held_of(&lock), |_| true, err_eacces);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{failure:?}");
                };
                assert_eq!(*holder_state, LockHolderState::Unknown);
                lists.store(0, Ordering::Release);
                assert!(retire_lock(&held_of(&lock), &token, None, &fs, &clock).unwrap());
                assert_eq!(lists.load(Ordering::Acquire), 0);
                assert_eq!(reads.load(Ordering::Acquire), 0);
                assert_dir_empty(lock.parent().unwrap());
            },
        ),
        ("release-lists-a-nonempty-lock-only-off-smb", |lock| {
            for fs in [FaultFs::linux_smb(), FaultFs::new(PlatformOs::Linux)] {
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
                std::fs::write(held_of(&lock).join("notes.txt"), "keep").unwrap();
                let released = retire_lock(&held_of(&lock), &token, None, &fs, &clock);
                let lists = count_events(&fs, &format!("listdir:{}", held_of(&lock).display()));
                if fs.is_linux_smb_filesystem(&lock) {
                    assert!(released.unwrap());
                    assert_eq!(lists, 0);
                } else {
                    let left = matches!(released, Err(LockError::ForeignEntriesLeftover { .. }));
                    assert!(left, "{released:?}");
                    assert_eq!(lists, 1);
                }
                assert_eq!(RealFs.listdir(&held_of(&lock)).unwrap(), ["notes.txt"]);
                std::fs::remove_dir_all(&lock).unwrap();
            }
        }),
        (
            "displaced-release-symlink-touch-and-stale-fd-order",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let succ_tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let old_tok = "20261219T143012Z-000001-displaced001";
                assert!(!retire_lock(&held_of(&lock), old_tok, None, &fs, &clock).unwrap());
                assert!(
                    held_of(&lock)
                        .join(protocol::owner_filename(&succ_tok))
                        .is_file()
                );
                // touch_dir_nofollow refuses symlinks.
                let fake_link = lock.with_file_name("link_dir");
                fs.hooks.lock().unwrap().lstat = Some(Box::new(|_, _| {
                    Some(Ok(StatInfo {
                        is_dir: false,
                        is_file: false,
                        is_symlink_or_reparse: true,
                        size: 0,
                        mtime_s: 0.0,
                        ctime_s: 0.0,
                        mode: 0,
                        uid: 0,
                    }))
                }));
                assert!(!touch_dir_nofollow(&fs, &fake_link));
            },
        ),
        ("operator-release-unwritable-parent-or-erofs", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(|_, _, _| Some(Err(err_erofs()))));
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_erofs()))));
            assert!(release_xflock_with_ops(&lock, &tok, &fs, &clock).is_err());
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(&tok))
                    .is_file()
            );
        }),
        (
            "delayed-self-release-subprocess-preserves-successor",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok1 = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let lock_c = lock.clone();
                let live_owner = live.build_owner_identity();
                let succ_tok_slot = Arc::new(Mutex::new(String::new()));
                let succ_slot2 = Arc::clone(&succ_tok_slot);
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if !once.swap(true, Ordering::AcqRel) {
                        // Another process reclaims tok1 and publishes successor S right before our rename!
                        std::fs::remove_dir_all(held_of(&lock_c)).unwrap();
                        let s = plant_lock(&held_of(&lock_c), &live_owner);
                        *succ_slot2.lock().unwrap() = s;
                        return Some(real.rename(src, dst));
                    }
                    None
                }));
                assert!(!retire_lock(&held_of(&lock), &tok1, None, &fs, &clock).unwrap());
                let s = succ_tok_slot.lock().unwrap().clone();
                assert!(held_of(&lock).join(protocol::owner_filename(&s)).is_file());
                std::fs::remove_dir_all(&lock).unwrap();

                for route in RELEASE_ROUTES {
                    for by_file in [false, true] {
                        for nth in 0.. {
                            if !release_leaves_what_replaces_its_lock(&lock, route, by_file, nth) {
                                assert!(nth > 5, "{nth}");
                                break;
                            }
                        }
                    }
                }
            },
        ),
        (
            "scoped-exit-propagates-release-oserror-preserves-body",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let lock_c = lock.clone();
                // Normal exit propagates release OSError.
                let res: Result<(), WithLockError<&str>> =
                    with_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock, |_| {
                        fs.hooks.lock().unwrap().rename =
                            Some(Box::new(|_, _, _| Some(Err(err_eio()))));
                        Ok(())
                    });
                assert!(matches!(
                    res,
                    Err(WithLockError::Release(LockError::Io { .. }))
                ));
                fs.hooks.lock().unwrap().rename = None;
                std::fs::remove_dir_all(&lock_c).unwrap();

                // Body error takes precedence when release also fails!
                let res2: Result<(), WithLockError<&str>> =
                    with_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock, |_| {
                        fs.hooks.lock().unwrap().rename =
                            Some(Box::new(|_, _, _| Some(Err(err_eio()))));
                        Err("body boom")
                    });
                match res2 {
                    Err(WithLockError::Body {
                        error,
                        release: Some(LockError::Io { .. }),
                    }) => assert_eq!(error, "body boom"),
                    other => panic!("expected Body error with a release error, got {other:?}"),
                }
            },
        ),
        ("lost-nfs3-retire-rename", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("release-retries-transient-denials", |lock| {
            for mk_err in [err_eacces, err_eperm, err_ebusy] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let n = AtomicUsize::new(0);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                    if n.fetch_add(1, Ordering::AcqRel) < 2 {
                        return Some(Err(mk_err()));
                    }
                    None
                }));
                assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
            }
        }),
        ("persistent-release-denial-raises-with-hint", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let err = release_checked_with_ops(&lock, &tok, None, &fs, &clock).unwrap_err();
            assert!(err.to_string().contains("same user"), "got: {err}");
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(&tok))
                    .is_file()
            );
        }),
        ("delayed-operator-stale-name-preserves-successor", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let succ_tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let stale_tok = "20261219T143012Z-000001-staledead01";
            assert!(!release_xflock_with_ops(&lock, stale_tok, &fs, &clock).unwrap());
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(&succ_tok))
                    .is_file()
            );
        }),
        (
            "release-ordering-zero-open-dir-fds-and-nfs-silly-rename",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let lock_dir = lock.clone();
                let silly = lock_dir.join(".nfs0000000001");
                std::fs::write(&silly, b"silly").unwrap();
                assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
                let ev = fs.events();
                let idx_rmdir_lock = ev
                    .iter()
                    .position(|e| e == &format!("rmdir:{}", held_of(&lock).display()))
                    .unwrap();
                let idx_unlink_retire = ev
                    .iter()
                    .position(|e| e.starts_with("unlink:") && e.contains("retire-"))
                    .unwrap();
                assert!(idx_rmdir_lock < idx_unlink_retire);
                assert!(!ev.contains(&format!("rmdir:{}", lock_dir.display())));
                assert!(silly.is_file(), ".nfs* silly-rename must never be touched");
            },
        ),
        ("retire-lock-caps-retry-window-at-win-retry", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.make_dead_owner());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let long_deadline = clock.monotonic_s() + 30.0;
            assert!(retire_lock(&held_of(&lock), &tok, Some(long_deadline), &fs, &clock).is_err());
            assert!(clock.total_slept() <= 1.2, "slept {}", clock.total_slept());
        }),
        ("release-successor-before-rmdir-returns-true", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let lock_c = held_of(&lock);
            let live_owner = live.build_owner_identity();
            fs.hooks.lock().unwrap().rmdir = Some(Box::new(move |p, _| {
                if p == lock_c {
                    // Successor acquires right before rmdir!
                    let _ = plant_lock(&lock_c, &live_owner);
                    return Some(Err(err_enotempty()));
                }
                None
            }));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
        }),
        ("release-full-disk-direct-unlink-fallback", |lock| {
            for full in [err_enospc, err_edquot] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
                fail_calls(&fs, Call::Rename, &lock, |_| true, full);
                assert!(retire_lock(&held_of(&lock), &token, None, &fs, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("release-rename-enospc-fallback-and-body-note", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_enospc()))));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
            assert!(!held_of(&lock).exists());

            // Also verify `WithLockError::Body` surfaces the release-error recovery note when
            // both the critical section and release fail.
            let fs_body = FaultFs::new(PlatformOs::Linux);
            let fail_release = Arc::new(AtomicBool::new(false));
            let fr_ren = Arc::clone(&fail_release);
            let fr_un = Arc::clone(&fail_release);
            fs_body.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if fr_ren.load(Ordering::Acquire) {
                    return Some(Err(err_eio()));
                }
                None
            }));
            fs_body.hooks.lock().unwrap().unlink = Some(Box::new(move |_, _| {
                if fr_un.load(Ordering::Acquire) {
                    return Some(Err(err_eio()));
                }
                None
            }));
            let res: Result<(), WithLockError<&'static str>> =
                with_xflock_with_ops(&lock, &opts_fast(500), &fs_body, &live, &clock, |_| {
                    fail_release.store(true, Ordering::Release);
                    Err("body boom")
                });
            let err = res.unwrap_err();
            let rendered = err.to_string();
            assert!(rendered.contains("body boom"), "got: {rendered}");
            assert!(
                rendered.contains("failed to release lock"),
                "expected release error note in Body Display, got: {rendered}"
            );
            fail_release.store(false, Ordering::Release);
            let _ = std::fs::remove_dir_all(&lock);

            // The disk is full only after the rename was refused once, or ran without saying so
            // while the client still shows the record.
            for ran in [false, true] {
                let fs = FaultFs::nfs();
                let clock = FakeClock::new();
                let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let (renamed, path) = (Arc::new(AtomicBool::new(false)), held_of(&lock));
                let stale = Arc::clone(&renamed);
                let record =
                    std::fs::read(held_of(&lock).join(protocol::owner_filename(&token))).unwrap();
                let listed = vec![protocol::owner_filename(&token)];
                let mut hooks = fs.hooks.lock().unwrap();
                hooks.rename = Some(Box::new(move |from, to, real| {
                    if renamed.swap(true, Ordering::AcqRel) {
                        return Some(Err(err_enospc()));
                    }
                    if ran {
                        real.rename(from, to).unwrap();
                    }
                    Some(Err(err_ebusy()))
                }));
                if ran {
                    let (again, lock) = (Arc::clone(&stale), held_of(&lock));
                    hooks.listdir = Some(Box::new(move |at, _| {
                        (at == lock && again.load(Ordering::Acquire)).then(|| Ok(listed.clone()))
                    }));
                    let mut receipt_reads = 0;
                    hooks.read_regular = Some(Box::new(move |at, _, _| {
                        if at.parent() == Some(path.as_path()) && stale.load(Ordering::Acquire) {
                            return Some(Ok(ReadRegularResult::Ok(record.clone())));
                        }
                        let of_receipt = at.parent() != Some(path.as_path());
                        receipt_reads += usize::from(of_receipt);
                        (of_receipt && receipt_reads == 1).then(|| Err(err_estale()))
                    }));
                }
                drop(hooks);
                let released = retire_lock(&held_of(&lock), &token, None, &fs, &clock);
                assert!(matches!(released, Ok(true)), "{ran}: {released:?}");
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("release-succeeds-across-remount-dev-ino", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            // The same record in another directory with another inode number.
            let (before, owner_file) = (
                lock.with_file_name("before"),
                protocol::owner_filename(lease.token()),
            );
            std::fs::rename(held_of(&lock), &before).unwrap();
            std::fs::create_dir(held_of(&lock)).unwrap();
            std::fs::copy(before.join(&owner_file), held_of(&lock).join(&owner_file)).unwrap();
            std::fs::remove_dir_all(&before).unwrap();
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("with-block-wrong-loss-retryable-by-token", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = held_of(&lock);
            let wrong_lstat = Arc::new(AtomicBool::new(false));
            let wl2 = Arc::clone(&wrong_lstat);
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == lock_c && wl2.load(Ordering::Acquire) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let res: Result<(), WithLockError<()>> =
                with_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock, |_| {
                    wrong_lstat.store(true, Ordering::Release);
                    Ok(())
                });
            let lost_tok = match res {
                Err(WithLockError::Release(LockError::Lost { token, .. })) => token,
                other => panic!("expected LockLost, got {other:?}"),
            };
            // After network FS recovers, release_xflock(path, token) succeeds cleanly!
            wrong_lstat.store(false, Ordering::Release);
            assert!(release_xflock_with_ops(&lock, &lost_tok, &fs, &clock).unwrap());
            assert!(!held_of(&lock).exists());
        }),
        ("release-receipt-proves-release-after-error", |lock| {
            type MakeError = fn() -> io::Error;
            let local: fn() -> FaultFs = || FaultFs::new(PlatformOs::Linux);
            // The error that the applied rename reports, and one for the first receipt read.
            let cases: [(fn() -> FaultFs, MakeError, Option<MakeError>); 10] = [
                (local, err_eacces, None),
                (local, err_ebusy, None),
                (local, err_enoent, Some(err_enoent)),
                (local, err_eio, None),
                (local, err_etimedout, None),
                (local, err_erofs, None),
                (local, err_enotdir, None),
                (local, err_eexist, None),
                (local, err_enotempty, None),
                (FaultFs::linux_smb, err_eio, Some(err_eio)),
            ];
            for (make_fs, reported, first_read) in cases {
                let fs = make_fs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let lock_dir = lock.clone();
                let mut first_read = first_read;
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    real.rename(src, dst).unwrap();
                    Some(Err(reported()))
                }));
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                    if p.parent() == Some(lock_dir.as_path()) {
                        return first_read.take().map(|make| Err(make()));
                    }
                    None
                }));
                let released = retire_lock(&held_of(&lock), &tok, None, &fs, &clock);
                assert!(
                    matches!(released, Ok(true)),
                    "{:?}: {released:?}",
                    reported()
                );
                assert_eq!(count_events(&fs, "rename:"), 1, "{:?}", reported());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("release-survives-two-wrong-enoent-answers", |lock| {
            // On a full disk the wrong answers come after the retire rename failed, and the
            // unlink of the record in place gives one more.
            fn take(answers: &AtomicUsize, max: usize) -> bool {
                let taken = answers.load(Ordering::Acquire) < max;
                if taken {
                    answers.fetch_add(1, Ordering::AcqRel);
                }
                taken
            }
            for full_disk in [false, true] {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let armed = Arc::new(AtomicBool::new(!full_disk));
                // From `lstat` of `<lock>`, and from the unlink of the record.
                let wrong = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
                let mut hooks = fs.hooks.lock().unwrap();
                let (at_lock, shown, count) =
                    (held_of(&lock), Arc::clone(&armed), Arc::clone(&wrong));
                hooks.lstat = Some(Box::new(move |p, _| {
                    (shown.load(Ordering::Acquire) && p == at_lock && take(&count[0], 2))
                        .then(|| Err(err_enoent()))
                }));
                if full_disk {
                    let full = Arc::clone(&armed);
                    hooks.rename = Some(Box::new(move |_, _, _| {
                        full.store(true, Ordering::Release);
                        Some(Err(err_enospc()))
                    }));
                    let (at_lock, count) = (held_of(&lock), Arc::clone(&wrong));
                    hooks.unlink = Some(Box::new(move |p, _| {
                        (p.parent() == Some(at_lock.as_path()) && take(&count[1], 1))
                            .then(|| Err(err_enoent()))
                    }));
                }
                drop(hooks);
                assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
                assert!(!held_of(&lock).exists());
                let counts = wrong.each_ref().map(|n| n.load(Ordering::Acquire));
                assert_eq!(
                    counts,
                    [2, usize::from(full_disk)],
                    "full disk: {full_disk}"
                );
            }
        }),
        ("full-disk-release-finds-own-rename-receipt", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enospc()));
                }
                None
            }));
            assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
            assert!(!held_of(&lock).exists());
        }),
        ("release-survives-one-wrong-lstat", |lock| {
            for err in [err_enoent, err_enotdir] {
                let failed =
                    release_meets_one_failure_at_each_call(&lock, FaultFs::nfs, |fs, nth| {
                        fail_calls(fs, Call::Lstat, &held_of(&lock), move |n| n == nth, err)
                    });
                assert_eq!(failed, 0, "{}", err());
            }
        }),
        // ==================== WINDOWS COMPAT ====================
        ("win-file-exists-and-eacces-on-non-dir", |lock| {
            for mk_err in [err_eexist, err_eacces] {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                std::fs::write(&lock, b"not a dir").unwrap();
                fs.hooks.lock().unwrap().rename =
                    Some(Box::new(move |_, _, _| Some(Err(mk_err()))));
                let err = acquire_xflock_with_ops(&lock, &opts_fast(5000), &fs, &live, &clock)
                    .unwrap_err();
                assert!(matches!(err, LockError::NotADirectory { .. }));
                assert!(clock.total_slept().abs() < f64::EPSILON);
                std::fs::remove_file(&lock).unwrap();
            }
        }),
        ("win-ntfs-junction-reparse-refused", |lock| {
            // The lock directory, or `held` in it, is a junction.
            for junction in [lock.clone(), held_of(&lock)] {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                std::fs::create_dir_all(&junction).unwrap();
                let lock_c = junction.clone();
                fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                    if p == lock_c {
                        let mut st = real.lstat(p).ok()?;
                        st.is_dir = true;
                        st.is_symlink_or_reparse = true;
                        return Some(Ok(st));
                    }
                    None
                }));
                fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eexist()))));
                let err = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock)
                    .unwrap_err();
                let LockError::NotADirectory { path, .. } = &err else {
                    panic!("{junction:?}: {err:?}");
                };
                assert_eq!(*path, junction);
                std::fs::remove_dir_all(&lock).unwrap();
            }
        }),
        ("win-inspect-transient-oserror-and-size-cap", |lock| {
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            // 1. Transient Windows delete-pending / sharing-violation error on owner read retries
            // cleanly and returns the valid owner.
            let once_perm = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                if !once_perm.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_eacces()));
                }
                None
            }));
            let insp_ok =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp_ok.kind, InspectionKind::Valid);
            assert_eq!(insp_ok.token(), Some(tok.as_str()));
            // 2. Non-permission transient OSError during owner read when lock concurrently
            // vanishes re-lstats cleanly as Absent (not false Invalid/Unexpected).
            let lock_vanish = held_of(&lock);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                let _ = std::fs::remove_dir_all(&lock_vanish);
                Some(Err(io::Error::other("transient race")))
            }));
            let insp_gone =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp_gone.kind, InspectionKind::Absent);
            fs.hooks.lock().unwrap().read_regular = None;
            // 3. A record of 4096 bytes is read. One byte more fails closed as Unexpected.
            let tok2 = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let owner_path = held_of(&lock).join(protocol::owner_filename(&tok2));
            let mut raw = std::fs::read(&owner_path).unwrap();
            for (len, kind) in [
                (4096, InspectionKind::Valid),
                (4097, InspectionKind::Unexpected),
            ] {
                raw.resize(len, b' ');
                std::fs::write(&owner_path, &raw).unwrap();
                let insp =
                    inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock)
                        .unwrap();
                assert_eq!(insp.kind, kind, "{len} bytes");
            }
        }),
        ("win-transient-permission-error-retries", |lock| {
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let n = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |_, _, _| {
                if n.fetch_add(1, Ordering::AcqRel) < 2 {
                    return Some(Err(err_eacces()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&held_of(&lock), lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("win-retry-reclaim-monotonicity-and-concurrency", |lock| {
            // History 1: Transient EACCES during retirement retry while successor S replaces lock
            // -> retry re-inspects, returns false, and never evicts successor S.
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok1 = plant_lock(&held_of(&lock), &live.make_dead_owner());
            let once = AtomicBool::new(false);
            let lock_c = held_of(&lock);
            let live_owner = live.build_owner_identity();
            let succ_slot = Arc::new(Mutex::new(String::new()));
            let succ_slot2 = Arc::clone(&succ_slot);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if !once.swap(true, Ordering::AcqRel) {
                    std::fs::remove_dir_all(&lock_c).unwrap();
                    *succ_slot2.lock().unwrap() = plant_lock(&lock_c, &live_owner);
                    return Some(Err(err_eacces()));
                }
                None
            }));
            assert!(!retire_lock(&held_of(&lock), &tok1, None, &fs, &clock).unwrap());
            let succ = succ_slot.lock().unwrap().clone();
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(&succ))
                    .is_file()
            );
            fs.hooks.lock().unwrap().rename = None;
            assert!(retire_lock(&held_of(&lock), &succ, None, &fs, &clock).unwrap());

            // History 2: Concurrent same-handle `release_with_ops` across threads serializes
            // so strictly one caller returns `Ok(true)` and the handle ends released.
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            let barrier = std::sync::Barrier::new(4);
            let wins = AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        barrier.wait();
                        if lease.release_with_ops(&fs, &live, &clock).unwrap() {
                            wins.fetch_add(1, Ordering::AcqRel);
                        }
                    });
                }
            });
            assert_eq!(wins.load(Ordering::Acquire), 1);
            assert!(lease.is_released());
            assert!(!held_of(&lock).exists());
            std::mem::forget(lease);
        }),
        ("win-path-alias-retirement-excludes-successor", |lock| {
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let succ = plant_lock(&held_of(&lock), &live.build_owner_identity());
            assert!(
                !retire_lock(
                    &held_of(&lock),
                    "20261219T143012Z-000001-oldtoken001",
                    None,
                    &fs,
                    &clock
                )
                .unwrap()
            );
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(&succ))
                    .is_file()
            );
        }),
        (
            "win-inspect-transient-permission-error-on-owner-record",
            |lock| {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let n = Arc::new(AtomicUsize::new(0));
                let n_c = Arc::clone(&n);
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                    if n_c.fetch_add(1, Ordering::AcqRel) < 2 {
                        return Some(Err(err_eacces()));
                    }
                    None
                }));
                let insp =
                    inspect_lock_path(&held_of(&lock), true, &[], f64::INFINITY, &fs, &clock)
                        .unwrap();
                assert_eq!(insp.kind, InspectionKind::Valid);
                assert_eq!(insp.token(), Some(tok.as_str()));
                assert_eq!(n.load(Ordering::Acquire), 3);
            },
        ),
        ("win-read-regular-file-reparse-and-handle-errors", |lock| {
            // Layer 3 classification of ReadRegularResult::Invalid (reparse/dir), Oversized,
            // and Win32 EACCES/sharing errors; native Win32 handle checks live in Layer 1
            // (`fs::tests::windows_live_flush_and_read_regular_file`).
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Ok(ReadRegularResult::Invalid))));
            let insp =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Unexpected);

            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Ok(ReadRegularResult::Oversized))));
            let insp2 =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp2.kind, InspectionKind::Unexpected);

            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let insp3 =
                inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp3.kind, InspectionKind::IoError);
        }),
        // ==================== FAILED RELEASE AND EINTR ====================
        ("retire-rename-failed-handle-retryable", |_| {
            release_error_leaves_handle_retryable();
        }),
        ("eintr-calls-reissued", |_| {
            native_eintr_wrapper_repeats_every_fallible_call_and_forwards_the_rest();
            native_eintr_calls_are_reissued();
        }),
        ("eintr-publish-rename-applied", |_| {
            native_eintr_after_applied_publish_rename_reconciles_by_own_token();
        }),
        ("eintr-retire-rename-applied", |_| {
            native_eintr_after_applied_retire_rename_reconciles_by_receipt();
        }),
        // Windows has no `EINTR`.
        #[cfg(unix)]
        ("eintr-close-issued-once", |lock| {
            crate::fs::INTERRUPTED_CLOSES.set(Some(0));
            let held = acquire_xflock(&lock, &opts_fast(0));
            let closes = crate::fs::INTERRUPTED_CLOSES.take();
            assert_eq!(closes, Some(1));
            assert!(held.unwrap().release().unwrap());
        }),
        #[cfg(not(unix))]
        ("eintr-close-issued-once", |_| {}),
        (
            "release-skips-successor-read-and-damaged-own-read",
            |lock| {
                let live = FakeLiveness::new();
                // 1. Sole successor (healthy and corrupt): release(T1) returns false with 0 reads.
                for corrupt in [false, true] {
                    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                    let tok_t2 = plant_lock(&held_of(&lock), &live.build_owner_identity());
                    if corrupt {
                        std::fs::write(
                            held_of(&lock).join(protocol::owner_filename(&tok_t2)),
                            b"{corrupt",
                        )
                        .unwrap();
                    }
                    let tok_t1 = new_lock_token(&fs, &clock).unwrap();
                    assert!(!retire_lock(&held_of(&lock), &tok_t1, None, &fs, &clock).unwrap());
                    assert_eq!(count_events(&fs, "read_regular:"), 0);
                    assert!(retire_lock(&held_of(&lock), &tok_t2, None, &fs, &clock).unwrap());
                }

                // 2. Damaged own record + transient EINVAL / ENOENT on first retire rename.
                for transient in [err_einval as fn() -> io::Error, err_enoent] {
                    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                    let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                    let owner_path = held_of(&lock).join(protocol::owner_filename(&tok));
                    std::fs::write(&owner_path, b"{corrupt").unwrap();
                    let failed_once = Arc::new(AtomicBool::new(false));
                    let owner_c = owner_path.clone();
                    let failed_c = Arc::clone(&failed_once);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, _, _| {
                        if src == owner_c && !failed_c.swap(true, Ordering::AcqRel) {
                            return Some(Err(transient()));
                        }
                        None
                    }));
                    let owner_event = format!("read_regular:{}", owner_path.display());
                    assert!(retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap());
                    assert!(failed_once.load(Ordering::Acquire));
                    assert_eq!(count_events(&fs, &owner_event), 0);
                    assert!(!held_of(&lock).exists());
                }

                // 3. Planted symlink at own owner-<T1>.json fails closed per XF-PUB-03.
                let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                let tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
                let owner_path = held_of(&lock).join(protocol::owner_filename(&tok));
                let owner_c = owner_path.clone();
                fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, inner| {
                    if p == owner_c {
                        let mut st = inner.lstat(p).unwrap();
                        st.is_symlink_or_reparse = true;
                        st.is_file = false;
                        return Some(Ok(st));
                    }
                    None
                }));
                let err = retire_lock(&held_of(&lock), &tok, None, &fs, &clock).unwrap_err();
                assert!(err.to_string().contains("unreadable"), "{err}");
                std::fs::remove_dir_all(&lock).unwrap();
            },
        ),
        (
            "unsettled-tokens-rollback-checks-lstat-with-foreign-sibling",
            |lock| {
                let live = FakeLiveness::new();
                for mode in ["foreign_sibling", "listdir_eio"] {
                    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                    let rename_count = Arc::new(AtomicUsize::new(0));
                    let listdir_calls = Arc::new(AtomicUsize::new(0));
                    let lock_r = held_of(&lock);
                    let rename_c = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, inner| {
                        if dst == lock_r {
                            let n = rename_c.fetch_add(1, Ordering::AcqRel) + 1;
                            if n == 1 {
                                inner.rename(src, dst).unwrap();
                                if mode == "foreign_sibling" {
                                    std::fs::write(lock_r.join("junk.txt"), b"foreign").unwrap();
                                }
                                return Some(Err(err_enoent()));
                            }
                            if n == 2 {
                                let _ = std::fs::remove_dir_all(src);
                                return Some(Err(err_enoent()));
                            }
                            return Some(Err(err_enospc()));
                        }
                        None
                    }));
                    let lock_l = held_of(&lock);
                    let rename_l = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                        if p == lock_l && rename_l.load(Ordering::Acquire) == 1 {
                            return Some(Err(err_enoent()));
                        }
                        None
                    }));
                    let lock_d = held_of(&lock);
                    let listdir_c = Arc::clone(&listdir_calls);
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                        if p == lock_d {
                            listdir_c.fetch_add(1, Ordering::AcqRel);
                            if mode == "listdir_eio" {
                                return Some(Err(err_eio()));
                            }
                        }
                        None
                    }));
                    let err = acquire_xflock_with_ops(
                        &lock,
                        &opts_fast(1_000).fsync(false),
                        &fs,
                        &live,
                        &clock,
                    )
                    .unwrap_err();
                    assert_eq!(rename_count.load(Ordering::Acquire), 3);
                    assert!(
                        !err.to_string().contains(MAY_HOLD_NOTE),
                        "unexpected note for {mode}: {err}"
                    );
                    let leftover = "unexpected foreign entries remain: \"junk.txt\"";
                    assert_eq!(
                        err.to_string().contains(leftover),
                        mode == "foreign_sibling",
                        "{mode}: {err}"
                    );
                    if mode == "foreign_sibling" {
                        assert_eq!(RealFs.listdir(&held_of(&lock)).unwrap(), ["junk.txt"]);
                    } else {
                        assert_eq!(listdir_calls.load(Ordering::Acquire), 0);
                        assert!(!held_of(&lock).exists());
                    }
                    std::fs::remove_dir_all(&lock).unwrap();
                }
            },
        ),
        ("release-lock-lstat-eio-propagates-and-retries", |lock| {
            let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
            let live = FakeLiveness::new();
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap();
            let fail = Arc::new(AtomicBool::new(true));
            let lock_c = held_of(&lock);
            let fail_c = Arc::clone(&fail);
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == lock_c && fail_c.load(Ordering::Acquire) {
                    return Some(Err(err_eio()));
                }
                None
            }));
            assert!(lease.release_with_ops(&fs, &live, &clock).is_err());
            fail.store(false, Ordering::Release);
            assert!(
                held_of(&lock)
                    .join(protocol::owner_filename(lease.token()))
                    .is_file()
            );
            assert!(lease.release_with_ops(&fs, &live, &clock).unwrap());
            assert!(!held_of(&lock).exists());
        }),
        (
            "restage-adopted-unsettled-token-rolls-back-on-finish-abort",
            |lock| {
                let fs = FaultFs::nfs();
                let clock = Arc::new(FakeClock::new());
                let live = FakeLiveness::new();
                let rename_count = Arc::new(AtomicUsize::new(0));
                let estale_owner = Arc::new(Mutex::new(None::<String>));
                let armed = Arc::new(AtomicBool::new(false));
                let panic_fired = Arc::new(AtomicBool::new(false));

                let lock_r = held_of(&lock);
                let rename_r = Arc::clone(&rename_count);
                let clock_r = Arc::clone(&clock);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                    if dst == lock_r {
                        let n = rename_r.fetch_add(1, Ordering::AcqRel) + 1;
                        if n == 2 {
                            std::fs::remove_dir_all(src).unwrap();
                            clock_r.advance(2.0);
                            return Some(Err(err_enoent()));
                        }
                    }
                    None
                }));

                let lock_d = held_of(&lock);
                let rename_d = Arc::clone(&rename_count);
                let armed_d = Arc::clone(&armed);
                fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                    if p == lock_d && rename_d.load(Ordering::Acquire) == 2 {
                        armed_d.store(true, Ordering::Release);
                    }
                    None
                }));

                let lock_u = held_of(&lock);
                let estale_u = Arc::clone(&estale_owner);
                let armed_u = Arc::clone(&armed);
                let fired_u = Arc::clone(&panic_fired);
                fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                    if p.parent() == Some(lock_u.as_path()) {
                        let mut slot = estale_u.lock().unwrap();
                        if slot.is_none() {
                            *slot = p.file_name().map(|n| n.to_string_lossy().into_owned());
                            return Some(Err(err_estale()));
                        }
                    }
                    if p == lock_u && armed_u.swap(false, Ordering::AcqRel) {
                        fired_u.store(true, Ordering::Release);
                        panic!("interrupt in finish_acquisition after restage adoption");
                    }
                    None
                }));

                let res = catch_unwind(AssertUnwindSafe(|| {
                    acquire_xflock_with_ops(&lock, &opts_fast(1_000), &fs, &live, clock.as_ref())
                }));
                assert!(res.is_err());
                assert_eq!(rename_count.load(Ordering::Acquire), 2);
                assert!(
                    estale_owner
                        .lock()
                        .unwrap()
                        .as_deref()
                        .is_some_and(|n| n.starts_with("owner-"))
                );
                assert!(panic_fired.load(Ordering::Acquire));
                assert_eq!(RealFs.listdir(&lock).unwrap(), Vec::<String>::new());
            },
        ),
        (
            "unsettled-tokens-rollback-skips-inspect-when-lstat-confirms-absent",
            |lock| {
                let live = FakeLiveness::new();
                let root = lock.parent().unwrap();

                // (a) Non-SMB foreign/corrupt <lock> (junk.txt) with unsettled T1:
                // zero listdir, no false 'may still hold' note.
                {
                    let lock_a = root.join("foreign_unsettled.lock");
                    let (fs, clock) = (FaultFs::nfs(), FakeClock::new());
                    let rename_count = Arc::new(AtomicUsize::new(0));
                    let listdir_calls = Arc::new(AtomicUsize::new(0));
                    let lock_r = held_of(&lock_a);
                    let rename_c = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                        if dst == lock_r {
                            let n = rename_c.fetch_add(1, Ordering::AcqRel) + 1;
                            if n == 1 {
                                std::fs::remove_dir_all(src).unwrap();
                                std::fs::create_dir(&lock_r).unwrap();
                                std::fs::write(lock_r.join("junk.txt"), b"foreign").unwrap();
                                return Some(Err(err_enoent()));
                            }
                            return Some(Err(err_enospc()));
                        }
                        None
                    }));
                    let lock_d = held_of(&lock_a);
                    let listdir_c = Arc::clone(&listdir_calls);
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                        if p == lock_d {
                            listdir_c.fetch_add(1, Ordering::AcqRel);
                        }
                        None
                    }));
                    let err = acquire_xflock_with_ops(
                        &lock_a,
                        &opts_fast(1_000).fsync(false),
                        &fs,
                        &live,
                        &clock,
                    )
                    .unwrap_err();
                    assert_eq!(rename_count.load(Ordering::Acquire), 2);
                    assert_eq!(listdir_calls.load(Ordering::Acquire), 0);
                    assert!(!err.to_string().contains(MAY_HOLD_NOTE), "{err}");
                    assert_eq!(RealFs.listdir(&held_of(&lock_a)).unwrap(), ["junk.txt"]);
                    std::fs::remove_dir_all(&lock_a).unwrap();
                }

                // (b1) Linux SMB regular file at <lock> after expired deadline:
                // settles once (~2 s, not 6 s), zero listdir, no false note.
                {
                    let lock_b1 = root.join("smb_file_unsettled.lock");
                    let fs = FaultFs::linux_smb();
                    let clock = Arc::new(FakeClock::new());
                    let lock_r = held_of(&lock_b1);
                    let clock_r = Arc::clone(&clock);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                        if dst == lock_r {
                            std::fs::remove_dir_all(src).unwrap();
                            std::fs::write(&lock_r, b"not a dir").unwrap();
                            clock_r.advance(2.0);
                            return Some(Err(err_enoent()));
                        }
                        None
                    }));
                    let err = acquire_xflock_with_ops(
                        &lock_b1,
                        &opts_fast(1_000).fsync(false),
                        &fs,
                        &live,
                        clock.as_ref(),
                    )
                    .unwrap_err();
                    assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
                    assert!(!err.to_string().contains(MAY_HOLD_NOTE), "{err}");
                    let slept = clock.total_slept();
                    assert!(
                        (1.5..3.0).contains(&slept),
                        "expected single SMB recheck (~2 s), got {slept:.3}s"
                    );
                    assert!(held_of(&lock_b1).is_file());
                    std::fs::remove_file(held_of(&lock_b1)).unwrap();
                }

                // (b2) Linux SMB transient cached non-dir hiding committed T1 after expired
                // deadline: fallback resolves once cache clears and retires T1 cleanly.
                {
                    let lock_b2 = root.join("smb_cached_nondir.lock");
                    let dummy_file = root.join("smb_dummy_regular.txt");
                    std::fs::write(&dummy_file, b"dummy").unwrap();
                    let dummy_st = RealFs.lstat(&dummy_file).unwrap();
                    let fs = FaultFs::linux_smb();
                    let clock = Arc::new(FakeClock::new());
                    let spoof_until = Arc::new(Mutex::new(None::<f64>));
                    let lock_r = held_of(&lock_b2);
                    let clock_r = Arc::clone(&clock);
                    let spoof_r = Arc::clone(&spoof_until);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, inner| {
                        if dst == lock_r {
                            inner.rename(src, dst).unwrap();
                            clock_r.advance(2.0);
                            *spoof_r.lock().unwrap() = Some(clock_r.monotonic_s() + 0.5);
                            return Some(Err(err_enoent()));
                        }
                        None
                    }));
                    let lock_l = held_of(&lock_b2);
                    let clock_l = Arc::clone(&clock);
                    let spoof_l = Arc::clone(&spoof_until);
                    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                        if p == lock_l {
                            if let Some(until) = *spoof_l.lock().unwrap() {
                                if clock_l.monotonic_s() < until {
                                    return Some(Ok(dummy_st));
                                }
                            }
                        }
                        None
                    }));
                    let err = acquire_xflock_with_ops(
                        &lock_b2,
                        &opts_fast(1_000).fsync(false),
                        &fs,
                        &live,
                        clock.as_ref(),
                    )
                    .unwrap_err();
                    assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
                    assert!(!err.to_string().contains(MAY_HOLD_NOTE), "{err}");
                    assert!(!held_of(&lock_b2).exists());
                    std::fs::remove_file(&dummy_file).unwrap();
                }

                // (c) Non-SMB healthy successor T2 with unsettled T1:
                // zero listdir and zero read_regular_file on owner-T2.json.
                {
                    let lock_c = root.join("successor_unsettled.lock");
                    let (fs, clock) = (FaultFs::nfs(), FakeClock::new());
                    let lease2 = acquire_xflock_with_ops(
                        &lock_c,
                        &opts_fast(100).fsync(false),
                        &fs,
                        &live,
                        &clock,
                    )
                    .unwrap();
                    let owner_t2 = held_of(&lock_c).join(protocol::owner_filename(lease2.token()));
                    let rename_count = Arc::new(AtomicUsize::new(0));
                    let listdir_calls = Arc::new(AtomicUsize::new(0));
                    let read_calls = Arc::new(AtomicUsize::new(0));

                    let lock_r = held_of(&lock_c);
                    let rename_c = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                        if dst == lock_r {
                            let n = rename_c.fetch_add(1, Ordering::AcqRel) + 1;
                            if n == 1 {
                                std::fs::remove_dir_all(src).unwrap();
                                return Some(Err(err_enoent()));
                            }
                            return Some(Err(err_enospc()));
                        }
                        None
                    }));
                    let lock_d = held_of(&lock_c);
                    let listdir_c = Arc::clone(&listdir_calls);
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                        if p == lock_d {
                            listdir_c.fetch_add(1, Ordering::AcqRel);
                        }
                        None
                    }));
                    let read_c = Arc::clone(&read_calls);
                    fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                        if p == owner_t2 {
                            read_c.fetch_add(1, Ordering::AcqRel);
                        }
                        None
                    }));

                    let err = acquire_xflock_with_ops(
                        &lock_c,
                        &opts_fast(1_000).fsync(false),
                        &fs,
                        &live,
                        &clock,
                    )
                    .unwrap_err();
                    assert_eq!(rename_count.load(Ordering::Acquire), 2);
                    assert_eq!(listdir_calls.load(Ordering::Acquire), 0);
                    assert_eq!(read_calls.load(Ordering::Acquire), 0);
                    assert!(!err.to_string().contains(MAY_HOLD_NOTE), "{err}");
                    *fs.hooks.lock().unwrap() = FaultHooks::default();
                    assert!(lease2.release_with_ops(&fs, &live, &clock).unwrap());
                    assert!(!held_of(&lock_c).exists());
                }
            },
        ),
    ]
}

#[test]
fn tier3_every_catalog_fault_is_handled() {
    let mut executed = BTreeSet::new();
    for &(id, handler) in catalog_faults() {
        assert!(executed.insert(id), "duplicate fault id {id:?}");
        let dir = tempfile::tempdir().unwrap();
        handler(dir.path().join("target.lock"));
    }

    // Compare with the catalog if it is here, or if XFLOCK_CONFORMANCE_DIR says that it is.
    let catalog_path = if let Ok(explicit) = std::env::var("XFLOCK_CONFORMANCE_DIR") {
        let p = PathBuf::from(&explicit).join("faults/catalog.json");
        assert!(
            p.is_file(),
            "XFLOCK_CONFORMANCE_DIR set but missing {}",
            p.display()
        );
        Some(p)
    } else {
        let p =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../conformance/faults/catalog.json");
        p.is_file().then_some(p)
    };

    if let Some(path) = catalog_path {
        let raw = std::fs::read_to_string(&path).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let catalog_ids: BTreeSet<String> = doc["faults"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["id"].as_str().unwrap().to_owned())
            .collect();
        let exec_strings: BTreeSet<String> = executed.into_iter().map(str::to_owned).collect();
        let missing: Vec<_> = catalog_ids.difference(&exec_strings).collect();
        let extra: Vec<_> = exec_strings.difference(&catalog_ids).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "fault catalog drift: missing={missing:?} extra={extra:?}"
        );
    }
}

// ---- Native-Mapped Unit Tests (Covering `conformance/test-mapping/test-mapping.json`) ----

#[test]
fn native_contention_polling_is_jittered() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("jitter.lock");
    let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .poll_interval(Duration::from_millis(100))
        .fsync(false);
    assert!(acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).is_err());
    let sleeps = clock.sleeps();
    assert!(sleeps.len() >= 10);
    // All non-final sleeps must fall strictly within [0.5 * 0.1, 1.5 * 0.1] and not be identical.
    let non_final = &sleeps[..sleeps.len() - 1];
    assert!(
        non_final
            .iter()
            .all(|&s| (0.05 - 1e-6..=0.15 + 1e-6).contains(&s)),
        "expected non-final sleeps in [0.05, 0.15], got {non_final:?}"
    );
    let min_s = non_final.iter().copied().fold(f64::INFINITY, f64::min);
    let max_s = non_final.iter().copied().fold(0.0f64, f64::max);
    assert!(
        max_s - min_s > 0.001,
        "expected jitter variation, got {non_final:?}"
    );
}

#[test]
fn native_foreign_procfs_makes_local_liveness_unknown() {
    let live = FakeLiveness::new();
    let owner = live.make_dead_owner();
    // Foreign /proc -> local pidns is None -> Rule 6 Stage 1 MUST fail closed to Unknown.
    let decision = protocol::evaluate_liveness_scope(
        &owner,
        &LocalLivenessScope {
            platform: PlatformOs::Linux,
            host: owner.host.as_deref().unwrap(),
            machine_id: owner.machine_id.as_deref(),
            pidns: None,
            boot_id: owner.boot_id.as_deref(),
            timens: None,
        },
        Some(1_600_000_000.0),
    );
    assert_eq!(decision, LivenessAction::Unknown);
}

#[test]
fn native_container_never_proves_earlier_boot_from_pidns() {
    let live = FakeLiveness::new();
    let mut owner = live.build_owner_identity();
    owner.pidns = Some(String::from("pid:[4026539999]"));
    owner.boot_id = Some(String::from("00000000-0000-4000-8000-000000000001"));
    let decision = protocol::evaluate_liveness_scope(
        &owner,
        &LocalLivenessScope {
            platform: PlatformOs::Linux,
            host: owner.host.as_deref().unwrap(),
            machine_id: owner.machine_id.as_deref(),
            pidns: Some("pid:[4026539999]"),
            boot_id: Some("550e8400-e29b-41d4-a716-446655440000"),
            timens: None,
        },
        Some(1_600_000_000.0),
    );
    assert_eq!(decision, LivenessAction::Unknown);
}

#[test]
fn native_initial_pid_namespace_reclaims_earlier_boot_owner() {
    let live = FakeLiveness::new();
    let mut owner = live.build_owner_identity();
    owner.pidns = Some(String::from(protocol::INITIAL_PIDNS));
    owner.boot_id = Some(String::from("00000000-0000-4000-8000-000000000001"));
    let decision = protocol::evaluate_liveness_scope(
        &owner,
        &LocalLivenessScope {
            platform: PlatformOs::Linux,
            host: owner.host.as_deref().unwrap(),
            machine_id: owner.machine_id.as_deref(),
            pidns: Some(protocol::INITIAL_PIDNS),
            boot_id: Some("550e8400-e29b-41d4-a716-446655440000"),
            timens: None,
        },
        Some(1_600_000_000.0),
    );
    assert_eq!(decision, LivenessAction::NeedEarlierBootCheck);
    assert_eq!(
        protocol::evaluate_earlier_boot(true, Some(1_700_000_000.0), Some(1_600_000_000.0)),
        EarlierBootVerdict::Dead
    );
}

#[test]
fn native_fork_pid_collision_never_releases_parents_lock() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    live.pid.store(1, Ordering::Release);
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("pid1.lock");
    let lease = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();

    // Simulate child forked into nested PID namespace where child ALSO has PID == 1,
    // distinguished solely by rotated fork_generation!
    live.fork_gen.fetch_add(1, Ordering::AcqRel);
    let err = lease.release_with_ops(&fs, &live, &clock).unwrap_err();
    assert!(matches!(err, LockError::WrongProcess { .. }));
    assert_eq!(err.lock_path(), Some(lock.as_path()));
    assert_eq!(err.token(), Some(lease.token()));
    // Context exit in forked child is a safe no-op leaving parent's lock intact.
    assert!(
        lease
            .release_for_context_exit_with_ops(&fs, &live, &clock)
            .unwrap()
    );
    assert!(
        held_of(&lock)
            .join(protocol::owner_filename(lease.token()))
            .is_file()
    );

    // Restore parent's fork_generation -> parent releases cleanly.
    live.fork_gen.fetch_sub(1, Ordering::AcqRel);
    assert!(lease.release_with_ops(&fs, &live, &clock).unwrap());
    assert!(!held_of(&lock).exists());
    std::mem::forget(lease);
}

#[test]
fn native_timeout_zero_no_disk_probe() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("audit_a.lock");
    let _tok = plant_lock(&held_of(&lock), &live.build_owner_identity());
    assert!(acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).is_err());
    // Zero probe_fs_now retire-* probes on timeout=0!
    assert!(!fs.events().iter().any(|e| e.contains("retire-")));
}

#[test]
fn native_prune_expired_entries_caps_work_and_drains() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("cap.lock");
    let lock_dir = lock.clone();
    std::fs::create_dir_all(&lock_dir).unwrap();
    for i in 0..80 {
        let f = lock_dir.join(format!("retire-20200101T000000Z-000000-cap{i:04}.json"));
        std::fs::write(&f, b"").unwrap();
    }
    let future = clock.wall_time_s() + 10_000.0;
    let empty = HashSet::new();
    assert!(prune_expired_entries(
        &held_of(&lock),
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    let remaining1 = std::fs::read_dir(&lock_dir).unwrap().count();
    assert_eq!(remaining1, 16, "first pass must cap at 64 pruned entries");
    assert!(prune_expired_entries(
        &held_of(&lock),
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    let remaining2 = std::fs::read_dir(&lock_dir).unwrap().count();
    assert_eq!(remaining2, 0, "second pass drains the remaining 16");
}

/// A lock directory with a huge number of names that xflock ignores does not slow down every
/// acquire.
#[test]
fn native_prune_reads_a_bounded_number_of_names() {
    let limit = MAX_PRUNE_CANDIDATES_PER_ACQUIRE * MAX_PRUNE_SCAN_MULTIPLIER;
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let lock_dir = lock.clone();
    std::fs::create_dir(&lock_dir).unwrap();
    for i in 0..2 * limit {
        std::fs::write(lock_dir.join(format!(".nfs{i:08x}")), b"").unwrap();
    }
    let reads = Arc::new(AtomicUsize::new(0));
    let (counter, scanned) = (Arc::clone(&reads), lock_dir.clone());
    fs.hooks.lock().unwrap().scan_dir = Some(Box::new(move |path, max_scan, real| {
        assert_eq!(path, scanned);
        let entries = std::fs::read_dir(path).unwrap().inspect(|_| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let names = crate::fs::first_entry_names(entries, max_scan);
        let real_names = real.scan_dir_names(path, max_scan).unwrap();
        assert_eq!(real_names.len(), names.as_ref().unwrap().len());
        Some(names)
    }));
    let held = acquire_xflock_with_ops(&lock, &opts_fast(1000), &fs, &live, &clock).unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), limit);
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert_eq!(std::fs::read_dir(&lock_dir).unwrap().count(), 2 * limit);
}

#[test]
fn native_prune_keeps_entries_until_their_retention_ends() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let lock_dir = lock.clone();
    let owner = live.build_owner_identity();
    // The stage of a slow acquirer, a stage that is being cleaned up, and a retire receipt.
    let tokens = [1, 2, 3].map(|n| format!("20261219T143012Z-000001-entry{n:07}"));
    let stage = lock_dir.join(format!("stage-{}", tokens[0]));
    let clean = lock_dir.join(format!("clean-{}", tokens[1]));
    let retire = lock_dir.join(format!("retire-{}.json", tokens[2]));
    for (entry, token) in [(&stage, &tokens[0]), (&clean, &tokens[1])] {
        std::fs::create_dir_all(entry).unwrap();
        let record = protocol::serialize_owner_record(token, &owner);
        std::fs::write(entry.join(protocol::owner_filename(token)), record).unwrap();
    }
    std::fs::write(&retire, b"").unwrap();
    let written = RealFs.lstat(&retire).unwrap().mtime_s;

    let prune = |now: f64| {
        let excluded = HashSet::new();
        prune_expired_entries(&held_of(&lock), Some(now), &excluded, None, &fs, &clock)
    };
    assert!(!prune(written + 3599.0));
    assert!(stage.is_dir() && clean.is_dir() && retire.is_file());
    assert!(prune(written + 3601.0));
    assert_dir_empty(dir.path());
}

#[test]
fn native_dead_owner_stays_without_reclaim_dead() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let token = plant_lock(&held_of(&lock), &live.make_dead_owner());
    let options = opts_fast(50).reclaim_dead(false);
    let err = acquire_xflock_with_ops(&lock, &options, &fs, &live, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::Timeout { holder_state: LockHolderState::Dead, holder_token, .. }
            if holder_token.as_ref() == Some(&token)),
        "{err:?}"
    );
    assert!(
        held_of(&lock)
            .join(protocol::owner_filename(&token))
            .is_file()
    );

    let options = options.reclaim_dead(true);
    let held = acquire_xflock_with_ops(&lock, &options, &fs, &live, &clock).unwrap();
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert_dir_empty(dir.path());
}

#[test]
fn native_prune_throttled_skipped_on_zero_avoids_hol_starvation() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("q15.lock");
    let lock_dir = lock.clone();
    std::fs::create_dir_all(&lock_dir).unwrap();
    let expired_retire = lock_dir.join("retire-20200101T000000Z-000000-q15exp01.json");
    std::fs::write(&expired_retire, b"").unwrap();

    // 1. timeout=0 skips pruning completely.
    let lease0 = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    assert!(expired_retire.is_file());
    assert!(retire_lock(&held_of(&lock), lease0.token(), None, &fs, &clock).unwrap());
    std::mem::forget(lease0);

    // 2. timeout > 0 prunes at most once per interval.
    let state = AcquireState::new(held_of(&lock), &opts_fast(500), &clock);
    assert!(!maybe_prune_expired_entries(&state, &fs, &clock)); // file is fresh against real mtime
    // Immediate second call is throttled (no scan_dir event).
    let scans_before = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert!(!maybe_prune_expired_entries(&state, &fs, &clock));
    let scans_after = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert_eq!(scans_before, scans_after);
    clock.advance(REFRESH_INTERVAL_S + 1.0);
    let _ = maybe_prune_expired_entries(&state, &fs, &clock);
    let scans_later = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert_eq!(scans_later, scans_after + 1);

    // 3. Streaming scan advances past >64 unprunable foreign entries without starving an expired entry!
    for i in 0..80 {
        std::fs::write(lock_dir.join(format!("foreign-{i:04}.tmp")), b"keep").unwrap();
    }
    let future = clock.wall_time_s() + 10_000.0;
    let empty = HashSet::new();
    assert!(prune_expired_entries(
        &held_of(&lock),
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    assert!(
        !expired_retire.exists(),
        "an expired entry must not be starved by >64 foreign entries"
    );

    // 4. Separate `RealClock::new()` instances share one process-wide monotonic origin, so
    // successive fast acquisitions remain monotonically ordered.
    let lock_real = dir.path().join("q15_real_clock.lock");
    std::fs::create_dir_all(&lock_real).unwrap();
    let real_clock_1 = RealClock::new();
    let real_state = AcquireState::new(held_of(&lock_real), &opts_fast(500), &real_clock_1);
    let scans_0 = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    let t1 = real_clock_1.monotonic_s();
    let _ = maybe_prune_expired_entries(&real_state, &fs, &real_clock_1);
    let scans_1 = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert_eq!(scans_1, scans_0 + 1);

    // Immediate second acquisition with a fresh `RealClock::new()` is still throttled.
    let real_clock_2 = RealClock::new();
    let t2 = real_clock_2.monotonic_s();
    assert!(
        t2 >= t1,
        "shared monotonic origin must not go backwards: t1={t1} t2={t2}"
    );
    let _ = maybe_prune_expired_entries(&real_state, &fs, &real_clock_2);
    let scans_2 = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert_eq!(scans_2, scans_1);
}

#[test]
fn native_refresh_does_not_list_or_touch_local_parent() {
    let fs = FaultFs::new(PlatformOs::Linux);
    fs.verified_local.store(true, Ordering::Release);
    let dir = tempfile::tempdir().unwrap();
    revalidate_parent_dir(&fs, dir.path());
    drop_stale_dir_cache(&fs, dir.path(), &[&dir.path().join("x.lock")]);
    assert!(
        fs.events().is_empty(),
        "local FS must skip parent utime/listdir"
    );
}

#[test]
fn native_live_host_and_machine_id_reflect_snapshot_rotation() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("snap.lock");

    let lease1 = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
    let rec1 = protocol::parse_owner_record(
        &std::fs::read(held_of(&lock).join(protocol::owner_filename(lease1.token()))).unwrap(),
        Some(lease1.token()),
    )
    .unwrap();
    assert_eq!(rec1.owner.host.as_deref(), Some("worker-01.test"));
    assert!(retire_lock(&held_of(&lock), lease1.token(), None, &fs, &clock).unwrap());
    std::mem::forget(lease1);

    // Simulate VM snapshot restore rotating hostname and machine_id without clearing cache!
    *live.host.lock().unwrap() = String::from("clone-02.test");
    *live.machine_id.lock().unwrap() = Some(String::from("06358b6c00942a1718357409d607daa1"));

    let lease2 = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
    let rec2 = protocol::parse_owner_record(
        &std::fs::read(held_of(&lock).join(protocol::owner_filename(lease2.token()))).unwrap(),
        Some(lease2.token()),
    )
    .unwrap();
    assert_eq!(rec2.owner.host.as_deref(), Some("clone-02.test"));
    assert_eq!(
        rec2.owner.machine_id.as_deref(),
        Some("06358b6c00942a1718357409d607daa1")
    );
    assert!(retire_lock(&held_of(&lock), lease2.token(), None, &fs, &clock).unwrap());
    std::mem::forget(lease2);
}

#[test]
fn native_rollback_unsettled_token_preserves_notes() {
    // Regression for H1: when primary `state.token` rollback fails with an error note AND an
    // earlier unsettled token (`T1`) actually committed on disk, `rollback_failed_acquire` must
    // still inspect and roll back `T1` (and preserve any failure note on `err`).
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("unsettled.lock");

    let tok_t1 = plant_lock(&held_of(&lock), &live.build_owner_identity());
    let mut state = AcquireState::new(held_of(&lock), &opts_fast(500), &clock);
    state.token = String::from("20261219T143012Z-999999-zzzzzzzzzzzzzzzzzzzz");
    state.rename_attempted = true;
    state.stage_dir = Some(lock.join("stage-gone"));
    state.unsettled_tokens.push(tok_t1.clone());

    // Exhaust `ROLLBACK_ATTEMPTS` (3) on `state.token` with EIO so `rollback_token(state.token)`
    // returns `(false, Some(note))`, then let `find_unsettled_token` + `rollback_token(T1)` run.
    let eio_calls = AtomicUsize::new(0);
    let lock_c = held_of(&lock);
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
        if p == lock_c && eio_calls.fetch_add(1, Ordering::AcqRel) < ROLLBACK_ATTEMPTS {
            return Some(Err(err_eio()));
        }
        None
    }));
    let mut err = LockError::io(err_eio());
    rollback_failed_acquire(&state, Some(&mut err), &fs, &clock);
    // Unsettled token `T1` must have been rolled back off disk despite `state.token`'s EIO note!
    assert!(
        !held_of(&lock).exists(),
        "unsettled token T1 must not be stranded"
    );
    assert!(
        err.to_string().contains(&state.token),
        "expected primary rollback note preserved in error: {err}"
    );

    // Case 2: when `state.token` returns `(false, None)` and `T1` rollback itself fails, `T1`'s
    // recovery note must also be appended to `err` (not dropped).
    let tok_t2 = plant_lock(&held_of(&lock), &live.build_owner_identity());
    let mut state2 = AcquireState::new(held_of(&lock), &opts_fast(500), &clock);
    state2.token = String::from("20261219T143012Z-999998-zzzzzzzzzzzzzzzzzzzz");
    state2.rename_attempted = true;
    state2.stage_dir = state.stage_dir.clone();
    state2.unsettled_tokens.push(tok_t2.clone());
    fs.hooks.lock().unwrap().listdir = None;
    fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eio()))));
    let mut err2 = LockError::io(err_eio());
    rollback_failed_acquire(&state2, Some(&mut err2), &fs, &clock);
    assert!(
        err2.to_string().contains(&tok_t2),
        "expected unsettled token recovery note preserved in error: {err2}"
    );
    let _ = std::fs::remove_dir_all(&lock);
}

#[cfg(unix)]
#[test]
fn native_tables_keep_byte_different_paths_apart() {
    use std::os::unix::ffi::OsStrExt;

    let path = |raw: &'static [u8]| Path::new(OsStr::from_bytes(raw));
    let (one, other) = (path(b"/srv/\xfe/x.lock"), path(b"/srv/\xff/x.lock"));
    assert_eq!(one.to_string_lossy(), other.to_string_lossy());
    assert_ne!(
        normcase_key(one, PlatformOs::Linux),
        normcase_key(other, PlatformOs::Linux)
    );
    assert_eq!(
        normcase_key(Path::new("/A/x.LOCK"), PlatformOs::Win32),
        "/a/x.lock"
    );
}

// ---- Owner Records and Lock Names ----

const RECORD_TOKEN: &str = "20261219T143012Z-000001-record000001";

/// Put `raw` where the owner record of [`RECORD_TOKEN`] belongs, and return its path.
fn plant_record(lock_path: &Path, raw: &str) -> PathBuf {
    std::fs::create_dir_all(held_of(lock_path)).unwrap();
    let record = held_of(lock_path).join(protocol::owner_filename(RECORD_TOKEN));
    std::fs::write(&record, raw).unwrap();
    record
}

/// The record of a dead owner on this machine, with one member replaced.
fn dead_record(member: &str, value: &str) -> String {
    let fields = [
        ("xflock", "\"f01\""),
        ("token", &format!("\"{RECORD_TOKEN}\"") as &str),
        ("host", "\"fault-host.local\""),
        ("pid", "99999"),
        ("machine_id", "null"),
        ("boot_id", "null"),
        ("pidns", "null"),
        ("timens", "null"),
        ("start", "null"),
    ];
    let members: Vec<String> = fields
        .iter()
        .map(|&(key, own)| format!("\"{key}\":{}", if key == member { value } else { own }))
        .collect();
    format!("{{{}}}\n", members.join(","))
}

/// Each record names a dead owner, but not in a form that proves it. So nobody may reclaim,
/// release, or prune it, and the timeout says what is wrong.
#[test]
fn malformed_owner_records_are_kept_and_reported() {
    let bad_values = [
        ("xflock", "1"),
        ("xflock", "2"),
        ("xflock", "\"f00\""),
        ("xflock", "\"f1\""),
        ("xflock", "\"f001\""),
        ("xflock", "\"f010\""),
        ("xflock", "\"F01\""),
        ("xflock", "\"v1\""),
        ("xflock", "\"xflock/f01\""),
        ("xflock", "\"f10000\""),
        ("xflock", "\"f-1\""),
        ("xflock", "\"\""),
        ("xflock", "null"),
        ("token", "\"abc_DEF-123\""),
        ("host", "\"\""),
        ("host", "123"),
        ("pid", "0"),
        ("pid", "null"),
        ("start", "9007199254740992"),
        ("start", "\"1\""),
        ("machine_id", "123"),
        ("boot_id", "\"boot:1700000000\""),
    ];
    let mut cases = vec![
        (
            dead_record("xflock", "\"f02\""),
            "unsupported lock format: f02",
        ),
        (
            dead_record("xflock", "\"f100\""),
            "unsupported lock format: f100",
        ),
        (
            dead_record("xflock", "\"f9999\""),
            "unsupported lock format: f9999",
        ),
        (
            dead_record("pid", "99999")[..40].to_owned(),
            "unreadable owner-",
        ),
        (
            format!("[{}]", dead_record("pid", "99999")),
            "unreadable owner-",
        ),
    ];
    cases.extend(bad_values.map(|(key, value)| (dead_record(key, value), "unreadable owner-")));
    for (raw, detail) in cases {
        let shown = &raw[..raw.len().min(120)];
        let fs = FaultFs::new(PlatformOs::Linux);
        let live = FakeLiveness::new();
        let clock = FakeClock::new();
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("x.lock");
        let path = plant_record(&lock, &raw);
        let err = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
        assert!(
            matches!(
                &err,
                LockError::Timeout {
                    holder_state: LockHolderState::Invalid,
                    ..
                }
            ),
            "{shown}: {err:?}"
        );
        assert!(err.to_string().contains(detail), "{shown}: {err}");
        let insp =
            inspect_lock_path(&held_of(&lock), false, &[], f64::INFINITY, &fs, &clock).unwrap();
        assert_eq!(insp.kind, InspectionKind::Unexpected, "{shown}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw, "{shown}");

        let receipt = lock.join(format!("retire-{RECORD_TOKEN}.json"));
        std::fs::write(&receipt, &raw).unwrap();
        let later = Some(RealFs.lstat(&receipt).unwrap().mtime_s + 10_000.0);
        let none = HashSet::new();
        let pruned = prune_expired_entries(&held_of(&lock), later, &none, None, &fs, &clock);
        assert!(!pruned && receipt.is_file(), "{shown}");

        // Who knows the token can release the lock all the same.
        assert!(release_xflock_with_ops(&lock, RECORD_TOKEN, &fs, &clock).unwrap());
        assert!(!held_of(&lock).exists(), "{shown}");
    }
}

#[test]
fn written_record_has_exactly_the_schema_members() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("schema.lock");
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    let raw = std::fs::read(held_of(&lock).join(protocol::owner_filename(held.token()))).unwrap();
    let record: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let members: Vec<&String> = record.as_object().unwrap().keys().collect();
    assert_eq!(
        BTreeSet::from_iter(members),
        BTreeSet::from_iter(
            [
                "xflock",
                "token",
                "host",
                "pid",
                "machine_id",
                "boot_id",
                "pidns",
                "timens",
                "start"
            ]
            .map(String::from)
            .iter()
        )
    );
    assert_eq!(record["xflock"], "f01");
    assert_eq!(record["token"], held.token());
    assert_eq!(record["pid"], std::process::id());
    assert!(held.release().unwrap());
}

#[test]
fn owner_file_without_a_generated_token_is_unexpected() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    std::fs::create_dir_all(held_of(&lock)).unwrap();
    let entry = held_of(&lock).join("owner-abc_DEF-123.json");
    let owner = FakeLiveness::new().make_dead_owner();
    let raw = protocol::serialize_owner_record("abc_DEF-123", &owner);
    std::fs::write(&entry, raw).unwrap();
    let err = acquire_xflock(&lock, &opts_fast(0)).unwrap_err();
    assert!(
        matches!(
            &err,
            LockError::Timeout {
                holder_state: LockHolderState::Invalid,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("unexpected entry"), "{err}");
    assert!(entry.is_file());
    assert_eq!(RealFs.listdir(&lock).unwrap(), [protocol::HELD_DIR_NAME]);
}

#[test]
fn unusable_lock_names_are_rejected_before_any_file_system_call() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let too_long = "x".repeat(129);
    let names: [std::ffi::OsString; 23] = [
        &too_long,
        "my index.lock",
        "host:port.lock",
        "\u{e9}.lock",
        "index.lock\n",
        ".",
        "..",
        "...",
        ".foo.",
        ".locktmp",
        ".LOCKTMP",
        ".a.lock.locktmp",
        ".foo.locktmp",
        ".foo.LOCKTMP",
        "foo.locktmp",
        "foo.LockTmp",
        "-x.lock",
        "-app.lock",
        "trailing.",
        "NUL",
        "NUL.lock",
        "con.lock",
        "COM1.lock",
    ]
    .map(Into::into);
    #[cfg(unix)]
    let names = {
        use std::os::unix::ffi::OsStringExt;
        let not_text = std::ffi::OsString::from_vec(b"bad\xff.lock".to_vec());
        names
            .into_iter()
            .chain(["back\\slash.lock".into(), not_text])
    };
    for name in names {
        let lock = dir.path().join(&name);
        let acquired = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock);
        let released = release_xflock_with_ops(&lock, RECORD_TOKEN, &fs, &clock);
        for err in [acquired.unwrap_err(), released.unwrap_err()] {
            assert!(matches!(err, LockError::InvalidInput { .. }), "{err:?}");
            let shown = err.to_string();
            assert!(shown.contains("invalid lock path name"), "{shown}");
            assert!(shown.contains("1 to 128 ASCII letters"), "{shown}");
        }
    }
    assert_eq!(fs.events(), Vec::<String>::new());

    for name in [
        &"x".repeat(128),
        "_My-app_2..lock",
        "COM0.lock",
        "locktmp",
        ".xflock",
        ".app.lock",
        ".cache.lock",
        ".NUL",
        ".con.lock",
        "..a",
        ".a-b_c",
    ] {
        let held = acquire_xflock(dir.path().join(name), &opts_fast(0)).unwrap();
        assert!(held.release().unwrap(), "{name}");
    }

    // A name with a leading dot keeps everything in its own directory, as any other.
    let dot_lock = dir.path().join(".app.lock");
    let held = acquire_xflock(&dot_lock, &opts_fast(0)).unwrap();
    assert!(
        held_of(&dot_lock)
            .join(protocol::owner_filename(held.token()))
            .is_file()
    );
    let err = acquire_xflock(&dot_lock, &opts_fast(0)).unwrap_err();
    assert!(
        matches!(
            &err,
            LockError::Timeout {
                holder_state: LockHolderState::Running,
                holder_token: Some(tok),
                ..
            } if tok == held.token()
        ),
        "{err:?}"
    );
    assert!(held.release().unwrap());
    assert!(dot_lock.is_dir() && !held_of(&dot_lock).exists());
    let names = RealFs.listdir(dir.path()).unwrap();
    assert!(
        !names.iter().any(|name| name.ends_with(".locktmp")),
        "{names:?}"
    );
    assert_dir_empty(dir.path());
}

/// Windows records no boot ID, so the machine ID scopes the PID.
#[cfg(windows)]
#[test]
fn windows_reclaims_a_dead_owner_without_a_boot_id() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let own = RealLiveness.build_owner_identity();
    assert!(own.machine_id.is_some());
    assert_eq!(own.boot_id, None);
    let dead = OwnerIdentity {
        pid: 2_147_483_647,
        start: Some(100_000),
        ..own.clone()
    };
    plant_lock(&held_of(&lock), &dead);
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    assert!(held.release().unwrap());

    // A live PID without a recorded start time is never reclaimed.
    let alive = OwnerIdentity { start: None, ..own };
    let token = plant_lock(&held_of(&lock), &alive);
    let err = acquire_xflock(&lock, &opts_fast(0)).unwrap_err();
    assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
    assert!(release_xflock(&lock, &token).unwrap());
}

// ---- Errors About the Lock's Parent Directory ----

#[cfg(unix)]
#[test]
fn acquire_reports_why_the_parent_cannot_be_examined() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("a".repeat(300));
    let lock = parent.join("x.lock");
    for make_parents in [false, true] {
        let options = opts_fast(0).make_parents(make_parents);
        let err = acquire_xflock(&lock, &options).unwrap_err();
        assert!(
            matches!(&err, LockError::Io { source, .. }
                if source.raw_os_error() == Some(libc::ENAMETOOLONG)),
            "{err:?}"
        );
        assert_eq!(err.lock_path(), Some(lock.as_path()));
        let shown = err.to_string();
        let expected = format!(
            "cannot examine lock parent directory {}: ",
            parent.display()
        );
        assert!(shown.starts_with(&expected), "{shown}");
    }

    let own_link = dir.path().join("loop");
    std::os::unix::fs::symlink(&own_link, &own_link).unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    for no_dir in [
        dir.path().join("missing"),
        own_link,
        file.join("below"),
        file,
    ] {
        let err = acquire_xflock(no_dir.join("x.lock"), &opts_fast(0)).unwrap_err();
        assert!(
            matches!(&err, LockError::ParentNotFound { parent, .. } if *parent == no_dir),
            "{err:?}"
        );
    }
}

/// The later looks at the parent, which decide between a retry and a missing parent.
#[test]
fn parent_error_after_staging_began_is_reported_and_leaves_nothing() {
    let arm: [fn(&mut FaultHooks); 2] = [
        |hooks| {
            hooks.rename = Some(Box::new(|stage, _, _| {
                std::fs::remove_dir_all(stage).unwrap();
                Some(Err(err_enoent()))
            }));
        },
        |hooks| {
            hooks.mkdir = Some(Box::new(|path, _, _| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with("stage-").then(|| Err(err_enoent()))
            }));
        },
    ];
    for arm in arm {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("x.lock");
        let fs = FaultFs::new(PlatformOs::Linux);
        {
            let mut hooks = fs.hooks.lock().unwrap();
            arm(&mut hooks);
            let mut looks = 0;
            hooks.stat = Some(Box::new(move |_| {
                looks += 1;
                (looks > 1).then(|| Err(err_eio()))
            }));
        }
        let live = FakeLiveness::new();
        let err = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &FakeClock::new())
            .unwrap_err();
        assert!(
            matches!(&err, LockError::Io { source, .. } if crate::fs::is_eio_error(source)),
            "{err:?}"
        );
        assert_eq!(err.lock_path(), Some(lock.as_path()));
        assert_dir_empty(dir.path());
    }
}

#[test]
fn make_parents_below_a_regular_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let options = opts_fast(0).make_parents(true);

    let err = acquire_xflock(file.join("x.lock"), &options).unwrap_err();
    assert!(
        matches!(&err, LockError::Io { source, .. } if source.kind() == ErrorKind::AlreadyExists),
        "{err:?}"
    );

    // Windows reports the file itself, as above.
    #[cfg(unix)]
    {
        let below = file.join("below");
        let err = acquire_xflock(below.join("x.lock"), &options).unwrap_err();
        assert!(
            matches!(&err, LockError::NotADirectory { path, .. } if *path == below),
            "{err:?}"
        );
        assert_eq!(err.lock_path(), Some(below.join("x.lock").as_path()));
        assert_eq!(err.token(), None);
    }
}

// ---- The Lock Directory and `held` ----

/// Every name in `dir`, sorted, with what each file holds.
fn tree(dir: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let mut names = RealFs.listdir(dir).unwrap();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let content = std::fs::read(dir.join(&name)).ok();
            (name, content)
        })
        .collect()
}

/// The lock directory and `held` in it must be real directories (rule 2).
#[test]
fn lock_dir_and_held_must_be_real_directories() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let lock = dir.path().join("x.lock");
    // Symbolic links need a privilege on Windows.
    let links: &[bool] = if cfg!(unix) { &[false, true] } else { &[false] };
    let cases = links
        .iter()
        .flat_map(|&link| [(lock.clone(), link), (held_of(&lock), link)]);
    for (bad, link) in cases {
        std::fs::create_dir_all(bad.parent().unwrap()).unwrap();
        if link {
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &bad).unwrap();
        } else {
            std::fs::write(&bad, "not a directory").unwrap();
        }
        let acquired = acquire_xflock(&lock, &opts_fast(0)).unwrap_err();
        let released = release_xflock(&lock, RECORD_TOKEN).unwrap_err();
        for err in [acquired, released] {
            let LockError::NotADirectory { path, .. } = &err else {
                panic!("{bad:?}: {err:?}");
            };
            assert_eq!(*path, bad, "{err}");
            assert_eq!(err.lock_path(), Some(lock.as_path()));
        }
        assert_eq!(RealFs.listdir(&target).unwrap(), Vec::<String>::new());
        if bad == lock {
            std::fs::remove_file(&lock).unwrap();
        } else {
            assert_eq!(RealFs.listdir(&lock).unwrap(), [protocol::HELD_DIR_NAME]);
            std::fs::remove_dir_all(&lock).unwrap();
        }
    }
}

/// xflock never removes the lock directory, and the files of others in it change nothing
/// (rules 4 and 5).
#[test]
fn lock_dir_stays_and_its_foreign_files_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    std::fs::create_dir(&lock).unwrap();
    std::fs::write(lock.join(".DS_Store"), "theirs").unwrap();
    std::fs::write(lock.join("notes.txt"), "theirs").unwrap();
    std::fs::create_dir(lock.join("theirs")).unwrap();
    let theirs = tree(&lock);
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());

    // A release, a timeout, and a rollback.
    let fs = FaultFs::new(PlatformOs::Linux);
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert_eq!(tree(&lock), theirs);
    let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
    let err = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap_err();
    assert!(matches!(err, LockError::Timeout { .. }), "{err:?}");
    assert!(release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
    assert_eq!(tree(&lock), theirs);
    let (fs, at) = (FaultFs::new(PlatformOs::Linux), held_of(&lock));
    fs.hooks.lock().unwrap().utime = Some(Box::new(move |path, _, _| {
        assert!(path != at, "interrupted after the publish");
        None
    }));
    let interrupted = catch_unwind(AssertUnwindSafe(|| {
        acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock)
    }));
    assert!(interrupted.is_err());
    assert_eq!(tree(&lock), theirs);

    // Pruning takes only expired entries of xflock, and leaves `held` and every other name.
    let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
    let old = "20200101T000000Z-000000-expired0001";
    let record = protocol::serialize_owner_record(old, &live.make_dead_owner());
    let stage = lock.join(format!("stage-{old}"));
    std::fs::create_dir(&stage).unwrap();
    std::fs::write(stage.join(protocol::owner_filename(old)), &record).unwrap();
    std::fs::write(lock.join(format!("retire-{old}.json")), &record).unwrap();
    let later = Some(clock.wall_time_s() + 10_000.0);
    let fs = FaultFs::new(PlatformOs::Linux);
    assert!(prune_expired_entries(
        &held_of(&lock),
        later,
        &HashSet::new(),
        None,
        &fs,
        &clock
    ));
    let mut with_held = theirs.clone();
    with_held.push((String::from(protocol::HELD_DIR_NAME), None));
    with_held.sort();
    assert_eq!(tree(&lock), with_held);
    assert!(release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
    assert_eq!(tree(&lock), theirs);
}

/// An acquisition that finds a lock of xflock 0.2 or earlier fails at once and changes nothing
/// (rule 9). A listing of the lock directory that fails is not such a lock.
#[test]
fn acquire_refuses_a_lock_of_xflock_0_2_or_earlier_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    // What old versions leave: records directly in the lock directory, and their own directory.
    // The message names the first record in sorted order.
    let record = lock.join(protocol::owner_filename(RECORD_TOKEN));
    let later = lock.join(protocol::owner_filename(
        &RECORD_TOKEN.replace("000001", "000009"),
    ));
    std::fs::create_dir(&lock).unwrap();
    std::fs::write(&later, dead_record("pid", "99998")).unwrap();
    std::fs::write(&record, dead_record("pid", "99999")).unwrap();
    let old_dir = dir.path().join(".x.lock.locktmp");
    std::fs::create_dir(&old_dir).unwrap();
    let before = (tree(dir.path()), tree(&lock));

    let fs = FaultFs::new(PlatformOs::Linux);
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let opts = opts_fast(60_000).reclaim_dead(true);
    let err = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap_err();
    let expected = format!(
        "lock {lock} is held by xflock 0.2 or earlier ({record} names its process), and this \
         version cannot share a lock with it: stop every program that uses xflock 0.2 or earlier \
         on this lock, delete {record} if it is still there, upgrade those programs to xflock 0.3 \
         or later, and run this again",
        lock = lock.display(),
        record = record.display(),
    );
    let LockError::Io {
        message, source, ..
    } = &err
    else {
        panic!("{err:?}");
    };
    assert_eq!(*message, expected);
    assert_eq!(source.kind(), ErrorKind::Unsupported);
    assert_eq!(err.lock_path(), Some(lock.as_path()));
    assert_eq!(
        err.to_string(),
        format!("{expected} (lock {})", lock.display())
    );
    assert_eq!(clock.sleeps(), [0.0; 0]);
    assert_eq!(count_events(&fs, "rename:"), 0);
    assert_eq!((tree(dir.path()), tree(&lock)), before);

    // Deleting only the old records is enough; their directory may stay.
    std::fs::remove_file(&record).unwrap();
    std::fs::remove_file(&later).unwrap();
    let held = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap();
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert!(old_dir.is_dir());

    // A lock directory that cannot be listed: gone means stage again, another error fails.
    for (error, acquired) in [(err_enoent as fn() -> io::Error, true), (err_eacces, false)] {
        let fs = FaultFs::new(PlatformOs::Linux);
        fail_calls(&fs, Call::Listdir, &lock, |n| n == 0, error);
        let (live, clock) = (FakeLiveness::new(), FakeClock::new());
        let result = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock);
        let stages = fs
            .events()
            .iter()
            .filter(|e| e.contains("stage-") && e.starts_with("mkdir:"))
            .count();
        assert_eq!(stages, if acquired { 2 } else { 1 });
        match result {
            Ok(held) => assert!(acquired && held.release_with_ops(&fs, &live, &clock).unwrap()),
            Err(err) => assert!(
                !acquired
                    && matches!(&err, LockError::Io { source, .. } if source.kind() == ErrorKind::PermissionDenied),
                "{err:?}"
            ),
        }
        assert_dir_empty(&lock);
    }
}

/// In a sticky directory that everyone may write, the lock directory must belong to the owner of
/// that directory or to the user that the record of this process belongs to (rule 10).
#[test]
fn sticky_parent_refuses_a_lock_dir_of_another_user() {
    const ROOT: u32 = 0;
    const ME: u32 = 1000;
    const OTHER: u32 = 2000;
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let sticky_parent = |fs: &FaultFs, parent_owner: u32, perms: u32| {
        let parent = dir.path().to_path_buf();
        fs.hooks.lock().unwrap().stat = Some(Box::new(move |path| {
            let mut st = RealFs.stat(path).ok()?;
            (path == parent).then(|| {
                st.uid = parent_owner;
                st.mode = (st.mode & !0o7777) | perms;
                Ok(st)
            })
        }));
    };
    // How the lock directory and its parent look to an acquisition, and whether it may use it. A
    // sticky directory that only a group may write is trusted, as in xflock 0.2.
    let cases = [
        (OTHER, 0o1777, false),
        (OTHER, 0o1770, true),
        (ROOT, 0o1777, true),
        (ME, 0o1777, true),
        (OTHER, 0o777, true),
    ];
    for (owner, perms, allowed) in cases {
        std::fs::create_dir(&lock).unwrap();
        let fs = FaultFs::new(PlatformOs::Linux);
        *fs.record_owner.lock().unwrap() = Some(ME);
        sticky_parent(&fs, ROOT, perms);
        let at = lock.clone();
        fs.hooks.lock().unwrap().lstat = Some(Box::new(move |path, real| {
            let mut st = real.lstat(path).ok()?;
            (path == at).then(|| {
                st.uid = owner;
                Ok(st)
            })
        }));
        let (live, clock) = (FakeLiveness::new(), FakeClock::new());
        let result = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock);
        let case = format!("owner {owner}, parent {perms:o}");
        if allowed {
            assert!(
                result
                    .unwrap()
                    .release_with_ops(&fs, &live, &clock)
                    .unwrap(),
                "{case}"
            );
        } else {
            let err = result.unwrap_err();
            let LockError::Io { source, .. } = &err else {
                panic!("{case}: {err:?}");
            };
            assert_eq!(source.kind(), ErrorKind::PermissionDenied, "{case}");
            #[cfg(unix)]
            assert_eq!(source.raw_os_error(), Some(libc::EPERM), "{case}");
            let expected = format!(
                "refusing to use lock directory {lock}: it belongs to another user, and {parent} \
                 has the sticky bit: use a directory that only the programs that share this lock \
                 can write, or let the owner of {parent} create {lock}",
                lock = lock.display(),
                parent = dir.path().display(),
            );
            assert!(
                matches!(&err, LockError::Io { message, .. } if *message == expected),
                "{case}: {err:?}"
            );
            assert_eq!(clock.sleeps(), [0.0; 0], "{case}");
            assert_dir_empty(&lock); // The stage is gone.

            // A release and an inspection do not apply the rule.
            let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
            let info = inspect_xflock_with_ops(&lock, &fs, &live, &clock).unwrap();
            assert_eq!(info.status, LockStatus::Locked, "{case}");
            assert!(
                release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap(),
                "{case}"
            );
        }
        std::fs::remove_dir(&lock).unwrap();
    }

    // A lock directory that this process makes has the owner of its records: `fstat` says so.
    let fs = FaultFs::new(PlatformOs::Linux);
    sticky_parent(&fs, u32::MAX - 1, 0o1777);
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());

    // A lookup that fails gives no answer: gone means stage again, another error fails.
    let stages = |fs: &FaultFs| {
        let events = fs.events();
        events
            .iter()
            .filter(|e| e.starts_with("mkdir:") && e.contains("stage-"))
            .count()
    };
    let fs = FaultFs::new(PlatformOs::Linux);
    *fs.record_owner.lock().unwrap() = Some(ME); // Windows itself gives none.
    let (parent, failed) = (dir.path().to_path_buf(), AtomicBool::new(false));
    let lock_dir = lock.clone();
    fs.hooks.lock().unwrap().stat = Some(Box::new(move |path| {
        let mut st = RealFs.stat(path).ok()?;
        if path != parent {
            return None;
        }
        // Only the lookup of the rule, which comes after the stage.
        let has_stage = std::fs::read_dir(&lock_dir)
            .into_iter()
            .flatten()
            .any(|e| e.is_ok_and(|e| e.file_name().to_string_lossy().starts_with("stage-")));
        if has_stage && !failed.swap(true, Ordering::AcqRel) {
            return Some(Err(err_enoent()));
        }
        st.mode |= 0o1777;
        Some(Ok(st))
    }));
    let held = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert_eq!(stages(&fs), 2);
    let fs = FaultFs::new(PlatformOs::Linux);
    *fs.record_owner.lock().unwrap() = Some(ME); // Windows itself gives none.
    sticky_parent(&fs, ROOT, 0o1777);
    // The first `lstat` of the lock directory is that of its `mkdir`, the second that of the rule.
    fail_calls(&fs, Call::Lstat, &lock, |n| n == 1, err_eacces);
    let err = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::Io { source, .. } if source.kind() == ErrorKind::PermissionDenied),
        "{err:?}"
    );
    assert_eq!(stages(&fs), 1);
    assert_dir_empty(&lock);
}

/// On a Linux SMB mount, a clean listing of the lock directory leaves the marker `.xflock`, and no
/// later stage lists the directory while an entry of that name is there (XF-LAY-07). Nothing else
/// makes it, and nothing removes it.
#[test]
fn smb_marker_spares_later_stages_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let marker = lock.join(protocol::SMB_MARKER_NAME);
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let listing = format!("listdir:{}", lock.display());
    let making = format!("write:{}:", marker.display());
    // The events of one acquisition and its release.
    let acquire = |fs: &FaultFs| {
        let held = acquire_xflock_with_ops(&lock, &opts_fast(0), fs, &live, &clock).unwrap();
        assert!(held.release_with_ops(fs, &live, &clock).unwrap());
        fs.events()
    };
    // When the lock directory itself was listed, and when the marker was made.
    let listed = |events: &[String]| events.iter().position(|e| *e == listing);
    let made = |events: &[String]| events.iter().position(|e| e.starts_with(&making));
    let only_marker = || vec![(String::from(protocol::SMB_MARKER_NAME), Some(Vec::new()))];

    // Never made off SMB.
    for fs in [FaultFs::new(PlatformOs::Linux), FaultFs::nfs()] {
        let events = acquire(&fs);
        assert!(!events.iter().any(|e| e.contains(protocol::SMB_MARKER_NAME)));
        assert_eq!(tree(&lock), []);
    }

    // Made after the own stage and a clean listing, then no listing while it exists.
    let events = acquire(&FaultFs::linux_smb());
    let staged = events
        .iter()
        .position(|e| e.starts_with("mkdir:") && e.contains("stage-"));
    let (list_at, made_at) = (listed(&events), made(&events));
    assert!(
        staged.is_some() && staged < list_at && list_at < made_at,
        "{events:?}"
    );
    assert_eq!(tree(&lock), only_marker());
    let events = acquire(&FaultFs::linux_smb());
    assert_eq!((listed(&events), made(&events)), (None, None));
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap(); // Any entry of that name.
    let events = acquire(&FaultFs::linux_smb());
    assert_eq!((listed(&events), made(&events)), (None, None));
    std::fs::remove_dir(&marker).unwrap();

    // An error when making it is ignored, and the next stage lists again. So does a stage after
    // someone deleted it.
    let fs = FaultFs::linux_smb();
    let at = marker.clone();
    fs.hooks.lock().unwrap().write_exclusive = Some(Box::new(move |path, _, _, _, _| {
        (path == at).then(|| Err(err_eacces()))
    }));
    let events = acquire(&fs);
    assert!(listed(&events).is_some() && !marker.exists());
    let events = acquire(&FaultFs::linux_smb());
    assert!(listed(&events).is_some() && marker.is_file());

    // Another error of its lookup is that of a failed listing.
    let fs = FaultFs::linux_smb();
    fail_calls(&fs, Call::Lstat, &marker, |n| n == 0, err_eacces);
    let err = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::Io { source, .. } if source.kind() == ErrorKind::PermissionDenied),
        "{err:?}"
    );
    assert_eq!(tree(&lock), only_marker());

    // Not made when the listing finds an old record.
    std::fs::remove_file(&marker).unwrap();
    let record = lock.join(protocol::owner_filename(RECORD_TOKEN));
    std::fs::write(&record, dead_record("pid", "99999")).unwrap();
    let fs = FaultFs::linux_smb();
    let err = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::Io { source, .. } if source.kind() == ErrorKind::Unsupported),
        "{err:?}"
    );
    assert!(!marker.exists() && made(&fs.events()).is_none());
    std::fs::remove_file(&record).unwrap();

    // Pruning and inspection leave it alone.
    acquire(&FaultFs::linux_smb());
    for fs in [FaultFs::linux_smb(), FaultFs::new(PlatformOs::Linux)] {
        let info = inspect_xflock_with_ops(&lock, &fs, &live, &clock).unwrap();
        assert_eq!(info.status, LockStatus::Unlocked);
        // On SMB, it spares the inspection the listing too.
        assert_eq!(
            listed(&fs.events()).is_none(),
            !fs.may_look_into(&held_of(&lock))
        );
    }
    // If the look at it fails, the listing gives the answer.
    let fs = FaultFs::linux_smb();
    fail_calls(&fs, Call::Lstat, &marker, |n| n == 0, err_eacces);
    let info = inspect_xflock_with_ops(&lock, &fs, &live, &clock).unwrap();
    assert_eq!(info.status, LockStatus::Unlocked);
    assert!(listed(&fs.events()).is_some());
    let token = plant_lock(&held_of(&lock), &live.build_owner_identity());
    let fs = FaultFs::new(PlatformOs::Linux);
    let info = inspect_xflock_with_ops(&lock, &fs, &live, &clock).unwrap();
    assert_eq!(info.status, LockStatus::Locked);
    let later = Some(clock.wall_time_s() + 10_000.0);
    prune_expired_entries(&held_of(&lock), later, &HashSet::new(), None, &fs, &clock);
    assert!(release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
    assert_eq!(tree(&lock), only_marker());
}

/// A release through a link to a lock directory changes nothing in the directory it names, not
/// even a timestamp (rule 2).
#[cfg(unix)]
#[test]
fn release_through_a_linked_lock_dir_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (target, link) = (dir.path().join("target.lock"), dir.path().join("link.lock"));
    let held = acquire_xflock(&target, &opts_fast(0)).unwrap();
    let record = held_of(&target).join(protocol::owner_filename(held.token()));
    let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    for at in [&record, &held_of(&target)] {
        std::fs::File::open(at)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
    }
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let stamp = |at: &Path| std::fs::symlink_metadata(at).unwrap().modified().unwrap();
    let look = || {
        let stamps = (stamp(&record), stamp(&held_of(&target)));
        (tree(&target), tree(&held_of(&target)), stamps)
    };
    let before = look();

    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
    let err = release_xflock_with_ops(&link, held.token(), &fs, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::NotADirectory { path, .. } if *path == link),
        "{err:?}"
    );
    assert_eq!(look(), before);
    assert_eq!(before.2, (long_ago, long_ago));
    assert!(held.release().unwrap());
}

/// A lock directory that exists is used, although `mkdir` answers a permission error for it, as
/// Windows and some network file systems do in a directory that this user may not write.
#[test]
fn existing_lock_dir_is_used_when_mkdir_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let refusing = |platform| {
        let (fs, at) = (FaultFs::new(platform), lock.clone());
        fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |path, _, _| {
            (path == at).then(|| Err(err_eacces()))
        }));
        fs
    };
    let fs = refusing(PlatformOs::Linux);
    let err = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::Io { source, .. } if source.kind() == ErrorKind::PermissionDenied),
        "{err:?}"
    );
    assert!(!lock.exists());
    std::fs::create_dir(&lock).unwrap();
    for platform in [PlatformOs::Linux, PlatformOs::Win32] {
        let fs = refusing(platform);
        let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
        assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    }
    assert_eq!(clock.sleeps(), [0.0; 0]);
}

// ---- Handle State ----

/// `?` or `unwrap` uses up the `Result`, so only the handle itself can warn. Without its
/// `#[must_use]` the expectation is not met, and this does not compile.
#[test]
fn discarded_handle_is_a_warning_and_releases_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    #[expect(unused_must_use, reason = "the slip under test")]
    {
        acquire_xflock(&lock, &opts_fast(0)).unwrap();
    }
    assert_dir_empty(dir.path());
}

// ---- Handle State After a Failed Release ----

fn fail_renames(fs: &FaultFs) {
    fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eio()))));
}

fn heal_renames(fs: &FaultFs) {
    fs.hooks.lock().unwrap().rename = None;
}

#[test]
fn release_error_leaves_handle_retryable() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    fail_renames(&fs);
    let err = held.release_with_ops(&fs, &live, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::Io { source, .. } if crate::fs::is_eio_error(source)),
        "{err:?}"
    );
    assert_eq!(err.lock_path(), Some(lock.as_path()));
    assert_eq!(err.token(), Some(held.token()));
    let shown = err.to_string();
    assert!(
        shown.ends_with(&format!(
            "(lock {}, token={})",
            lock.display(),
            held.token()
        )),
        "{shown}"
    );
    assert_eq!(count_events(&fs, "retire_rename:"), 1);
    assert!(!held.is_released());
    assert!(
        held_of(&lock)
            .join(protocol::owner_filename(held.token()))
            .is_file()
    );
    heal_renames(&fs);
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert!(held.is_released());
    assert_dir_empty(dir.path());
}

#[test]
fn acquire_error_names_lock_path() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    fail_calls(&fs, Call::Rename, &lock, |_| true, err_enospc);
    let err = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &FakeLiveness::new(), &clock)
        .unwrap_err();
    assert!(matches!(err, LockError::Io { .. }), "{err:?}");
    assert_eq!(err.lock_path(), Some(lock.as_path()));
    assert_eq!(err.token(), None);
}

/// Every way to release, and every error it can return for a lock that it was given.
#[test]
fn with_xflock_release_error_names_lock_and_token() {
    type Break = fn(&FaultFs, &Path);
    // What breaks the release, the expected error, and whether the lock is still held.
    let cases: [(Break, &str, bool); 4] = [
        (|fs, _| fail_renames(fs), "Io", true),
        (
            |_, lock| {
                std::fs::remove_dir_all(held_of(lock)).unwrap();
                std::fs::write(held_of(lock), b"").unwrap();
            },
            "NotADirectory",
            false,
        ),
        (
            |_, lock| {
                std::fs::remove_dir_all(lock).unwrap();
                std::fs::write(lock, b"").unwrap();
            },
            "NotADirectory",
            false,
        ),
        (
            |_, lock| std::fs::write(held_of(lock).join("foreign"), b"").unwrap(),
            "ForeignEntriesLeftover",
            false,
        ),
    ];
    for (break_release, kind, still_held) in cases {
        for way in ["with_xflock", "release", "release_xflock"] {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let dir = tempfile::tempdir().unwrap();
            let lock = dir.path().join("x.lock");
            let mut token = String::new();
            let mut direct = None;
            let scoped: Result<(), WithLockError<()>> =
                with_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock, |held| {
                    held.token().clone_into(&mut token);
                    break_release(&fs, &lock);
                    direct = match way {
                        "release" => Some(held.release_with_ops(&fs, &live, &clock)),
                        "release_xflock" => {
                            Some(release_xflock_with_ops(&lock, held.token(), &fs, &clock))
                        }
                        _ => None,
                    };
                    Ok(())
                });
            let err = match (direct, scoped) {
                (Some(result), _) => result.unwrap_err(),
                (None, Err(WithLockError::Release(err))) => err,
                (None, other) => panic!("{kind}: {other:?}"),
            };
            assert!(format!("{err:?}").starts_with(kind), "{way}: {err:?}");
            assert_eq!(err.lock_path(), Some(lock.as_path()), "{way}: {err:?}");
            assert_eq!(err.token(), Some(token.as_str()), "{way}: {err:?}");
            assert!(err.to_string().contains(&token), "{way}: {err}");
            if still_held {
                heal_renames(&fs);
                let (path, token) = (err.lock_path().unwrap(), err.token().unwrap());
                assert!(release_xflock_with_ops(path, token, &fs, &clock).unwrap());
                assert_dir_empty(dir.path());
            }
        }
    }
}

#[test]
fn with_xflock_makes_one_release_attempt() {
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let one_release = {
        let fs = FaultFs::new(PlatformOs::Linux);
        let held =
            acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &RealLiveness, &clock).unwrap();
        fail_renames(&fs);
        assert!(held.release_with_ops(&fs, &RealLiveness, &clock).is_err());
        count_events(&fs, "retire_rename:")
    };
    assert_dir_empty(dir.path());

    let fs = FaultFs::new(PlatformOs::Linux);
    let mut owner_file = PathBuf::new();
    let result: Result<(), WithLockError<()>> =
        with_xflock_with_ops(&lock, &opts_fast(0), &fs, &RealLiveness, &clock, |held| {
            owner_file = held_of(&lock).join(protocol::owner_filename(held.token()));
            fail_renames(&fs);
            Ok(())
        });
    assert!(matches!(result, Err(WithLockError::Release(_))));
    assert_eq!(count_events(&fs, "retire_rename:"), one_release);
    // `Drop` releases through the real file system, where a second attempt would succeed.
    assert!(owner_file.is_file());
}

#[test]
fn with_xflock_body_error_wins_and_carries_lost() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let result: Result<(), WithLockError<&str>> = with_xflock_with_ops(
        &lock,
        &opts_fast(0),
        &fs,
        &FakeLiveness::new(),
        &clock,
        |_| {
            std::fs::remove_dir_all(held_of(&lock)).unwrap();
            Err("boom")
        },
    );
    assert!(
        matches!(
            result,
            Err(WithLockError::Body {
                error: "boom",
                release: Some(LockError::Lost { .. })
            })
        ),
        "{result:?}"
    );
}

#[test]
fn with_xflock_acquire_failure_is_acquire_variant() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    plant_lock(&held_of(&lock), &live.build_owner_identity());
    let mut ran = false;
    let result: Result<(), WithLockError<()>> =
        with_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock, |_| {
            ran = true;
            Ok(())
        });
    assert!(
        matches!(
            result,
            Err(WithLockError::Acquire(LockError::Timeout { .. }))
        ),
        "{result:?}"
    );
    assert!(!ran);
}

#[test]
fn drop_after_failed_release_tries_once_more() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &RealLiveness, &clock).unwrap();
    fail_renames(&fs);
    assert!(held.release_with_ops(&fs, &RealLiveness, &clock).is_err());
    assert!(held_of(&lock).is_dir());
    drop(held);
    assert_dir_empty(dir.path());
}

#[cfg(unix)]
#[test]
fn cleaning_up_a_failed_stage_follows_and_removes_no_symlink() {
    for replace_stage in [true, false] {
        let fs = FaultFs::new(PlatformOs::Linux);
        let dir = tempfile::tempdir().unwrap();
        let (lock, outside) = (dir.path().join("x.lock"), dir.path().join("outside"));
        std::fs::create_dir(&outside).unwrap();
        let (theirs, planted) = (outside.clone(), Arc::new(Mutex::new(PathBuf::new())));
        let link = Arc::clone(&planted);
        // The write of the record finds that another process has put a symlink in its way.
        fs.hooks.lock().unwrap().write_exclusive = Some(Box::new(move |record, _, _, _, _| {
            let their_file = theirs.join(record.file_name()?);
            std::fs::write(&their_file, "theirs").unwrap();
            let (target, at) = if replace_stage {
                std::fs::remove_dir(record.parent()?).unwrap();
                (theirs.as_path(), record.parent()?)
            } else {
                (their_file.as_path(), record)
            };
            std::os::unix::fs::symlink(target, at).unwrap();
            *link.lock().unwrap() = at.to_path_buf();
            Some(Err(err_eio()))
        }));
        let live = FakeLiveness::new();
        let failure = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &FakeClock::new());
        assert!(matches!(failure, Err(LockError::Io { .. })), "{failure:?}");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        assert!(planted.lock().unwrap().is_symlink());
        assert!(!held_of(&lock).exists());
    }
}

#[test]
fn foreign_entries_leftover_marks_handle_released() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &RealLiveness, &clock).unwrap();
    let owner_file = held_of(&lock).join(protocol::owner_filename(held.token()));
    let record = std::fs::read(&owner_file).unwrap();
    let foreign = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];
    for name in foreign.iter().rev() {
        std::fs::write(held_of(&lock).join(name), b"").unwrap();
    }
    let err = held
        .release_with_ops(&fs, &RealLiveness, &clock)
        .unwrap_err();
    let LockError::ForeignEntriesLeftover {
        lock_path, entries, ..
    } = &err
    else {
        panic!("{err:?}");
    };
    assert_eq!(*lock_path, lock);
    assert_eq!(*entries, foreign);
    assert!(err.to_string().ends_with(r#""i", "j" (+2 more)"#), "{err}");
    assert!(held.is_released());
    assert!(!held.release_with_ops(&fs, &RealLiveness, &clock).unwrap());
    // Put the record back: a release by `Drop` would retire it again.
    std::fs::write(&owner_file, record).unwrap();
    drop(held);
    assert!(owner_file.is_file());
}

// ---- Interrupted System Calls (`EINTR`) ----

#[test]
fn native_eintr_wrapper_repeats_every_fallible_call_and_forwards_the_rest() {
    let inner = FaultFs::new(PlatformOs::Win32);
    let fs = EintrRetry(&inner);
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    let calls: [(&str, &dyn Fn() -> io::Result<()>); 15] = [
        ("mkdir_all:", &|| fs.mkdir_all(&at("a/b"))),
        ("mkdir:", &|| fs.mkdir(&at("d"), LOCK_DIR_MODE)),
        ("write:", &|| {
            fs.write_exclusive_file(&at("d/f"), b"x", OWNER_FILE_MODE, true)
                .map(drop)
        }),
        ("lstat:", &|| fs.lstat(&at("d")).map(drop)),
        ("stat:", &|| fs.stat(&at("d")).map(drop)),
        ("listdir:", &|| fs.listdir(&at("d")).map(drop)),
        ("scan:", &|| fs.scan_dir_names(&at("d"), 1).map(drop)),
        ("fsync_dir:", &|| {
            fs.fsync_dir_if_supported(&at("d")).map(drop)
        }),
        ("read_regular:", &|| {
            fs.read_regular_file(&at("d/f"), 1).map(drop)
        }),
        ("utime:", &|| fs.utime_now(&at("d/f"), false)),
        ("retire_rename:", &|| {
            fs.rename_file_for_retire(&at("d/f"), &at("d/g"))
        }),
        ("rename:", &|| fs.rename(&at("d"), &at("e"))),
        ("unlink:", &|| fs.unlink(&at("e/g"))),
        ("rmdir:", &|| fs.rmdir(&at("e"))),
        ("random:", &|| fs.fill_random_bytes(&mut [0u8; 4])),
    ];
    for (event, call) in calls {
        inner.events.lock().unwrap().clear();
        *inner.interrupt_once.lock().unwrap() = Some(|_| true);
        call().unwrap_or_else(|err| panic!("{event} {err}"));
        let events = inner.events();
        assert!(events[0].starts_with(event), "{event} {events:?}");
        assert_eq!(events.get(1), Some(&events[0]), "{event}");
    }

    inner.verified_local.store(false, Ordering::Release);
    inner.linux_smb.store(true, Ordering::Release);
    *inner.linux_fuse.lock().unwrap() = Some(dir.path().to_path_buf());
    assert_eq!(fs.platform_os(), PlatformOs::Win32);
    assert!(!fs.is_verified_local_filesystem(dir.path()));
    assert!(fs.is_linux_smb_filesystem(dir.path()));
    assert!(!fs.may_look_into(dir.path()));
    assert!(fs.is_linux_fuse_mount(dir.path()));
    assert_eq!(fs.realpath(&at("a")), inner.realpath(&at("a")));
}

#[test]
fn native_eintr_calls_are_reissued() {
    // For each case: whether release makes the interrupted call, and which call that is.
    let cases: [(bool, fn(&str) -> bool); 9] = [
        (false, |e| e.starts_with("mkdir:") && e.contains("stage-")),
        (false, |e| e.starts_with("write:")),
        (false, |e| e.starts_with("fsync_dir:")),
        (false, |e| e.starts_with("rename:") && e.ends_with("held")),
        (true, |e| e.starts_with("lstat:") && e.ends_with("held")),
        (true, |e| e.starts_with("utime:") && e.contains("owner-")),
        (true, |e| e.starts_with("retire_rename:")),
        (true, |e| e.starts_with("rmdir:") && e.ends_with("held")),
        (true, |e| e.starts_with("unlink:") && e.contains("retire-")),
    ];
    for (index, (in_release, selects)) in cases.into_iter().enumerate() {
        let fs = FaultFs::new(PlatformOs::Linux);
        let live = FakeLiveness::new();
        let clock = FakeClock::new();
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("x.lock");
        let opts = opts_fast(0).fsync(true);
        if !in_release {
            *fs.interrupt_once.lock().unwrap() = Some(selects);
        }
        let held = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock)
            .unwrap_or_else(|err| panic!("case {index}: {err:?}"));
        let before_release = fs.events().len();
        if in_release {
            *fs.interrupt_once.lock().unwrap() = Some(selects);
        }
        assert!(
            matches!(held.release_with_ops(&fs, &live, &clock), Ok(true)),
            "case {index}"
        );

        assert!(fs.interrupt_once.lock().unwrap().is_none(), "case {index}");
        let events = fs.events();
        let phase = &events[if in_release { before_release } else { 0 }..];
        let at = phase.iter().position(|e| selects(e)).unwrap();
        assert_eq!(phase.get(at + 1), Some(&phase[at]), "case {index}");
        let stage = lock.join(format!("stage-{}", held.token()));
        assert!(
            events
                .iter()
                .filter(|e| e.starts_with("mkdir:") && e.contains("stage-"))
                .all(|e| e.starts_with(&format!("mkdir:{}:", stage.display()))),
            "case {index}: staged again"
        );
        assert_dir_empty(dir.path());
    }
}

/// Make every rename that takes effect report `EINTR`, and return what each rename reported.
fn interrupt_applied_renames(fs: &FaultFs) -> Arc<Mutex<Vec<ErrorKind>>> {
    let reported = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&reported);
    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
        let err = real
            .rename(src, dst)
            .err()
            .unwrap_or_else(|| ErrorKind::Interrupted.into());
        log.lock().unwrap().push(err.kind());
        Some(Err(err))
    }));
    reported
}

#[test]
fn native_eintr_after_applied_publish_rename_reconciles_by_own_token() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let reported = interrupt_applied_renames(&fs);
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    assert_eq!(
        *reported.lock().unwrap(),
        [ErrorKind::Interrupted, ErrorKind::NotFound]
    );
    let stages: Vec<String> = fs
        .events()
        .into_iter()
        .filter(|e| e.starts_with("mkdir:") && e.contains("stage-"))
        .collect();
    assert_eq!(stages.len(), 1, "{stages:?}");
    assert!(stages[0].contains(held.token()), "{stages:?}");
    assert!(
        held_of(&lock)
            .join(protocol::owner_filename(held.token()))
            .is_file()
    );
    fs.hooks.lock().unwrap().rename = None;
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert_dir_empty(dir.path());
}

#[test]
fn native_eintr_after_applied_retire_rename_reconciles_by_receipt() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    let reported = interrupt_applied_renames(&fs);
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert_eq!(
        *reported.lock().unwrap(),
        [ErrorKind::Interrupted, ErrorKind::NotFound]
    );
    let receipts: BTreeSet<String> = fs
        .events()
        .into_iter()
        .filter(|e| e.starts_with("retire_rename:"))
        .collect();
    assert_eq!(receipts.len(), 1, "{receipts:?}");
    assert_dir_empty(dir.path());
}

#[test]
fn native_inspect_xflock_strictly_read_only_smb_fuse_estale_and_d9_recheck() {
    let dir = tempfile::tempdir().unwrap();
    let live = FakeLiveness::new();
    let clock = FakeClock::new();

    let assert_no_mutations = |fs: &FaultFs, label: &str| {
        let mutating: Vec<String> = fs
            .events()
            .into_iter()
            .filter(|e| {
                e.starts_with("mkdir:")
                    || e.starts_with("rmdir:")
                    || e.starts_with("unlink:")
                    || e.starts_with("rename:")
                    || e.starts_with("retire_rename:")
                    || e.starts_with("write:")
                    || e.starts_with("utime:")
            })
            .collect();
        assert!(mutating.is_empty(), "{label}: mutated fs: {mutating:?}");
    };

    // 1. XF-INS-05: Linux SMB returns Unlisted without calling listdir.
    let smb_lock = dir.path().join("smb.lock");
    std::fs::create_dir_all(held_of(&smb_lock)).unwrap();
    let fs_smb = FaultFs::linux_smb();
    fs_smb.hooks.lock().unwrap().listdir = Some(Box::new(|p, _| {
        panic!("XF-INS-05 forbade listdir on {p:?}")
    }));
    let info_smb = inspect_xflock_with_ops(&smb_lock, &fs_smb, &live, &clock).unwrap();
    assert_eq!(info_smb.status, LockStatus::Unlisted);
    assert_eq!(info_smb.holder_state, None);
    assert!(
        info_smb
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("XF-INS-05")
    );
    assert_no_mutations(&fs_smb, "smb unlisted");

    // 2. XF-NAM-05: Linux FUSE refusal is skipped on read-only inspect_xflock.
    let fs_fuse = FaultFs::new(PlatformOs::Linux);
    *fs_fuse.linux_fuse.lock().unwrap() = Some(dir.path().to_path_buf());
    let info_fuse = inspect_xflock_with_ops(&smb_lock, &fs_fuse, &live, &clock).unwrap();
    assert_eq!(info_fuse.status, LockStatus::Empty);
    assert_no_mutations(&fs_fuse, "fuse skip");

    // 3. ESTALE churn during owner read returns Contended and never calls rmdir/utime.
    let churn_lock = dir.path().join("churn.lock");
    let _churn_tok = plant_lock(&held_of(&churn_lock), &live.build_owner_identity());
    let fs_churn = FaultFs::nfs();
    fs_churn.hooks.lock().unwrap().read_regular = Some(Box::new(|_, _, _| Some(Err(err_estale()))));
    let info_churn = inspect_xflock_with_ops(&churn_lock, &fs_churn, &live, &clock).unwrap();
    assert_eq!(info_churn.status, LockStatus::Contended);
    assert_eq!(info_churn.holder_state, None);
    assert!(held_of(&churn_lock).is_dir());
    assert_no_mutations(&fs_churn, "estale churn");

    // 4. Linux SMB non-dir recheck in read-only mode never calls utime(parent).
    let smb_file = dir.path().join("smb_file.lock");
    std::fs::write(&smb_file, b"file").unwrap();
    let fs_smb_file = FaultFs::linux_smb();
    let err = inspect_xflock_with_ops(&smb_file, &fs_smb_file, &live, &clock).unwrap_err();
    assert!(matches!(err, LockError::NotADirectory { .. }), "{err:?}");
    assert_no_mutations(&fs_smb_file, "smb non-dir recheck");

    // 5. D9 false-dead recheck: owner disappears between read and lstat recheck -> retries -> Unlocked.
    let d9_lock = dir.path().join("d9.lock");
    let d9_tok = plant_lock(&held_of(&d9_lock), &live.make_dead_owner());
    let d9_owner_file = held_of(&d9_lock).join(protocol::owner_filename(&d9_tok));
    let fs_d9 = FaultFs::new(PlatformOs::Linux);
    let live_d9 = FakeLiveness::new();
    let probe_count = Arc::new(AtomicUsize::new(0));
    let probe_count_hook = Arc::clone(&probe_count);
    live_d9.set_probe(move |_, _, _| {
        probe_count_hook.fetch_add(1, Ordering::AcqRel);
        Some(false)
    });
    let probe_count_lstat = Arc::clone(&probe_count);
    let d9_lock_c = held_of(&d9_lock);
    let d9_owner_c = d9_owner_file.clone();
    fs_d9.hooks.lock().unwrap().lstat = Some(Box::new(move |at, _| {
        if probe_count_lstat.load(Ordering::Acquire) > 0 && (at == d9_owner_c || at == d9_lock_c) {
            return Some(Err(err_enoent()));
        }
        None
    }));
    let info_d9 = inspect_xflock_with_ops(&d9_lock, &fs_d9, &live_d9, &clock).unwrap();
    assert_eq!(probe_count.load(Ordering::Acquire), 1);
    assert_eq!(info_d9.status, LockStatus::Unlocked);
    assert_no_mutations(&fs_d9, "d9 recheck");

    // 6. Operational EIO on listdir propagates directly as LockError::Io.
    let fs_eio = FaultFs::new(PlatformOs::Linux);
    fs_eio.hooks.lock().unwrap().listdir = Some(Box::new(|_, _| Some(Err(err_eio()))));
    let err_io = inspect_xflock_with_ops(&smb_lock, &fs_eio, &live, &clock).unwrap_err();
    assert!(matches!(err_io, LockError::Io { .. }), "{err_io:?}");
    assert_no_mutations(&fs_eio, "eio");
}
