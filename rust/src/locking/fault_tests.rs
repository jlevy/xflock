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
    euid_override: Mutex<Option<u32>>,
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
            euid_override: Mutex::new(None),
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

    /// On Linux SMB (Option 3B / XF-INS-05), no call may list `<lock>` or `<lock>/held`,
    /// `fsync_dir` anything other than a `stage-*` directory, or read `<lock>/held/*`.
    fn record_open(&self, call: &str, path: &Path) -> io::Result<()> {
        let in_lock = path
            .iter()
            .any(|part| Path::new(part).extension().is_some_and(|ext| ext == "lock"));
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let allowed_on_smb = match call {
            "fsync_dir" => name.starts_with("stage-"),
            "read_regular" => protocol::match_retire_entry(name).is_some(),
            _ => false,
        };
        assert!(
            !in_lock
                || allowed_on_smb
                || !self.linux_smb.load(Ordering::Acquire)
                || std::thread::panicking(),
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
    ) -> io::Result<()> {
        self.record(format!("write:{}:{mode:o}:fsync={fsync}", path.display()))?;
        if let Some(res) = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_exclusive
            .as_mut()
            .and_then(|h| h(path, data, mode, fsync, &RealFs))
        {
            return res;
        }
        RealFs.write_exclusive_file(path, data, mode, fsync)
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

    fn current_euid(&self) -> Option<u32> {
        if let Some(uid) = *self.euid_override.lock().unwrap() {
            return Some(uid);
        }
        RealFs.current_euid()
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

fn err_eremoteio() -> io::Error {
    io::Error::other(crate::fs::SyntheticEremoteio)
}

fn count_events(fs: &FaultFs, prefix: &str) -> usize {
    fs.events().iter().filter(|e| e.starts_with(prefix)).count()
}

/// Nothing is left in `dir`, except idle `f02` lock containers whose sole entry is `.xflock-f02`.
fn assert_dir_empty(dir: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let mut left = Vec::new();
        if path.is_dir() {
            for child in std::fs::read_dir(&path).unwrap() {
                left.push(child.unwrap().file_name().to_string_lossy().into_owned());
            }
        }
        let idle_container = path.is_dir() && left == [MARKER_FILE_NAME];
        assert!(idle_container, "left behind: {} {left:?}", path.display());
    }
}

fn make_container(lock_path: &Path) {
    std::fs::create_dir_all(lock_path).unwrap();
    let marker = protocol::marker_file(lock_path);
    if !marker.exists() {
        std::fs::write(&marker, b"").unwrap();
    }
}

fn plant_lock(lock_path: &Path, owner: &OwnerIdentity) -> String {
    let tok = format!(
        "20261219T143012Z-000001-{}",
        protocol::encode_base36_96({
            let mut b = [0u8; 12];
            RealFs.fill_random_bytes(&mut b).unwrap();
            b
        })
    );
    make_container(lock_path);
    let held = protocol::held_dir(lock_path);
    std::fs::create_dir_all(&held).unwrap();
    let raw = protocol::serialize_owner_record(&tok, owner);
    std::fs::write(held.join(protocol::owner_filename(&tok)), raw).unwrap();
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

/// The first rename onto `<lock>/held` runs and then reports `err`. After it, `failures` listings
/// of `<lock>/held` fail. Returns how many of them are left.
fn publish_applies_then_reports(
    fs: &FaultFs,
    lock: &Path,
    err: fn() -> io::Error,
    failures: usize,
) -> Arc<AtomicUsize> {
    let held = protocol::held_dir(lock);
    let left = Arc::new(AtomicUsize::new(0));
    let (path, armed, mut published) = (held.clone(), Arc::clone(&left), false);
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
    let (path, armed) = (held, Arc::clone(&left));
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
    let container = lock.to_path_buf();
    hooks.utime = Some(Box::new(move |path, _, _| {
        let mut stage = cached.lock().unwrap();
        if path == container {
            *stage = None;
        }
        (is_stage(path) && stage.is_some()).then_some(Ok(()))
    }));
}

/// Windows denies `call` on `<lock>/held` while its deletion is pending.
fn windows_delete_pending_is_retried_boundedly(lock: &Path, call: Call) {
    let live = FakeLiveness::new();
    let token = plant_lock(lock, &live.build_owner_identity());
    let held = protocol::held_dir(lock);
    let inspect = |fs: &FaultFs, clock: &FakeClock, raise| {
        inspect_lock_path(lock, raise, &[], f64::INFINITY, fs, clock)
    };

    // A short denial hides neither the holder nor, after the deletion, that the lock is gone.
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    fail_calls(&fs, call, &held, |nth| nth < 2, err_eacces);
    assert_eq!(
        inspect(&fs, &clock, true).unwrap().token(),
        Some(token.as_str())
    );
    assert_eq!(clock.sleeps().len(), 2, "{call:?}");

    // A lasting one ends after 50 ms, and does not say that the lock is free.
    let calls = fail_calls(&fs, call, &held, |_| true, err_eacces);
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
    let calls = fail_calls(&fs, call, &held, |_| true, err_eacces);
    let seen = inspect(&fs, &clock, false).unwrap();
    assert_eq!(seen.kind, InspectionKind::IoError, "{call:?}");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(clock.sleeps().is_empty(), "{call:?}");

    // The deletion ends between two of the calls.
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    let gone = held.clone();
    let deletes = move |nth| {
        if nth == 1 {
            std::fs::remove_dir_all(&gone).unwrap();
        }
        nth < 2
    };
    fail_calls(&fs, call, &held, deletes, err_eacces);
    let seen = inspect(&fs, &clock, true).unwrap();
    assert_eq!(seen.kind, InspectionKind::Absent, "{call:?}");
}

/// Windows refuses to publish over `<lock>/held` whose deletion is pending, although it shows no lock.
fn windows_publish_waits_until_a_pending_delete_ends(lock: &Path) {
    let live = FakeLiveness::new();
    let held_path = protocol::held_dir(lock);
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    fail_calls(&fs, Call::Rename, &held_path, |nth| nth < 3, err_eacces);
    let held = acquire_xflock_with_ops(lock, &opts_fast(5_000), &fs, &live, &clock).unwrap();
    assert!(clock.total_slept() < 1.0, "{:?}", clock.sleeps());
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());

    let clock = FakeClock::new();
    let calls = fail_calls(&fs, Call::Rename, &held_path, |_| true, err_eacces);
    let failure = acquire_xflock_with_ops(lock, &opts_fast(200), &fs, &live, &clock).unwrap_err();
    assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
    assert!(clock.total_slept() < 0.3, "{:?}", clock.sleeps());
    assert!(calls.load(Ordering::Acquire) < 50, "{calls:?}");
    assert_dir_empty(lock.parent().unwrap());
}

/// The record of the holder looks absent for a moment, so release inspects `<lock>/held`, and a
/// successor replaces `<lock>/held` during a call that `inject` makes answer wrongly. The release
/// does not touch the lock of the successor. It fails or says that the lock is lost, and so does
/// the next one, which gets no wrong answer.
fn release_leaves_a_successor_that_came_meanwhile(
    lock: &Path,
    inject: impl FnOnce(&FaultFs, &Path, Box<dyn Fn() + Send>),
) {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let held = protocol::held_dir(lock);
    let ready = lock.with_file_name("ready");
    let successor = plant_lock(lock, &live.build_owner_identity());
    std::fs::rename(&held, &ready).unwrap();
    let old = plant_lock(lock, &live.build_owner_identity());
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
    if let Ok(released) = retire_lock(lock, &old, None, None, &fs, &clock) {
        assert!(!released);
    }
    assert!(!retire_lock(lock, &old, None, None, &fs, &clock).unwrap());
    let seen = inspect_lock_path(lock, true, &[], f64::INFINITY, &fs, &clock).unwrap();
    assert_eq!(seen.token(), Some(successor.as_str()));
    std::fs::remove_dir_all(&held).unwrap();
    assert_dir_empty(lock.parent().unwrap());
}

/// A client goes on listing a record that is gone, and opening it fails with `err`. An empty held
/// dir is removed. One that has another record by now stays, and is not reported as free.
fn lasting_stale_listing_removes_only_an_empty_lock(
    lock: &Path,
    err: fn() -> io::Error,
    raise: bool,
) {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let fs = FaultFs::nfs();
    let held = protocol::held_dir(lock);
    let old = plant_lock(lock, &live.build_owner_identity());
    std::fs::remove_dir_all(&held).unwrap();
    let path = held.clone();
    let listed = vec![protocol::owner_filename(&old)];
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |at, _| {
        (at == path).then(|| Ok(listed.clone()))
    }));
    let reads = fail_calls(&fs, Call::Read, &held, |_| true, err);

    std::fs::create_dir(&held).unwrap();
    let seen = inspect_lock_path(lock, raise, &[], f64::INFINITY, &fs, &clock).unwrap();
    assert_eq!(seen.kind, InspectionKind::Absent);
    assert!(!held.exists());

    let successor = plant_lock(lock, &live.build_owner_identity());
    reads.store(0, Ordering::Release);
    match inspect_lock_path(lock, raise, &[], f64::INFINITY, &fs, &clock) {
        Ok(seen) => assert_eq!(seen.kind, InspectionKind::IoError, "{}", seen.detail),
        Err(error) => assert!(raise && is_missing_error(&error), "{error}"),
    }
    assert!(reads.load(Ordering::Acquire) <= INSPECT_TRANSITION_RETRIES);
    assert!(retire_lock(lock, &old, None, None, &fs, &clock).is_err());
    assert_eq!(
        RealFs.listdir(&held).unwrap(),
        [protocol::owner_filename(&successor)]
    );
    std::fs::remove_dir_all(&held).unwrap();
}

/// How a release gets rid of the record: into `<lock>/retire-*`, or in place because disk is full.
const RELEASE_ROUTES: [fn(&FaultFs, &Path); 2] = [
    |_, _| {},
    |fs, lock| {
        let container = lock.to_path_buf();
        fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, dst, _| {
            (dst.parent() == Some(container.as_path())).then(|| Err(err_enospc()))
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
            let token = plant_lock(lock, &live.build_owner_identity());
            let record = protocol::held_dir(lock).join(protocol::owner_filename(&token));
            route(&fs, lock);
            let calls = fail_nth(&fs, nth);
            match retire_lock(lock, &token, None, None, &fs, &clock) {
                Ok(released) => assert!(released, "call {nth}: said to be lost"),
                Err(error) => {
                    failed += 1;
                    assert!(record.is_file(), "call {nth}: {error}");
                    assert!(retire_lock(lock, &token, None, None, &fs, &clock).unwrap());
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

/// Just before the `nth` call of a release, another process moves `<lock>/held` away and puts its
/// own one, or a file, in its place. The release leaves that alone, and tells truly whether it has
/// released its own record. Returns whether the release made that many calls.
fn release_leaves_what_replaces_its_lock(
    lock: &Path,
    route: fn(&FaultFs, &Path),
    by_file: bool,
    nth: usize,
) -> bool {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let held = protocol::held_dir(lock);
    let (theirs, moved) = (lock.with_file_name("theirs"), lock.with_file_name("moved"));
    let their_token = plant_lock(lock, &live.build_owner_identity());
    let their_record = protocol::owner_filename(&their_token);
    std::fs::rename(&held, &theirs).unwrap();
    if by_file {
        std::fs::rename(theirs.join(&their_record), lock.with_file_name("file")).unwrap();
        std::fs::remove_dir(&theirs).unwrap();
        std::fs::rename(lock.with_file_name("file"), &theirs).unwrap();
    }
    let content = |at: &Path| {
        std::fs::read(if by_file {
            at.to_path_buf()
        } else {
            at.join(&their_record)
        })
    };
    let expected = content(&theirs).unwrap();
    let token = plant_lock(lock, &live.build_owner_identity());

    let fs = FaultFs::new(PlatformOs::Linux);
    route(&fs, lock);
    let calls = Arc::new(AtomicUsize::new(0));
    let replaced_before = Arc::new(Mutex::new(""));
    let replace = {
        let (calls, held_c) = (Arc::clone(&calls), held.clone());
        let (theirs, moved) = (theirs.clone(), moved.clone());
        let replaced_before = Arc::clone(&replaced_before);
        move |call, _at: &Path| {
            if calls.fetch_add(1, Ordering::AcqRel) == nth {
                let _ = std::fs::rename(&held_c, &moved);
                std::fs::rename(&theirs, &held_c).unwrap();
                *replaced_before.lock().unwrap() = call;
            }
            None
        }
    };
    let prev_rename = fs.hooks.lock().unwrap().rename.take();
    before_each_call(&fs, replace);
    if let Some(mut route_rename) = prev_rename {
        let mut hooked_rename = fs.hooks.lock().unwrap().rename.take();
        fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
            if let Some(res) = hooked_rename.as_mut().and_then(|h| h(src, dst, real)) {
                return Some(res);
            }
            route_rename(src, dst, real)
        }));
    }

    let result = retire_lock(lock, &token, None, None, &fs, &clock);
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
                        || ["rename", "unlink"].contains(&call),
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
        make_container(lock);
        let calls = Arc::new(AtomicUsize::new(0));
        let (seen, container) = (Arc::clone(&calls), lock.to_path_buf());
        before_each_call(&fs, move |_, at| {
            let entry = at.strip_prefix(&container).ok()?.components().next()?;
            let entry_str = entry.as_os_str().to_str()?;
            if !entry_str.starts_with("stage-") {
                return None;
            }
            let stage = container.join(entry);
            (seen.fetch_add(1, Ordering::AcqRel) == nth)
                .then(|| on_nth(&stage))
                .flatten()
        });
        let holder = held.then(|| plant_lock(lock, &live.build_owner_identity()));
        let result = acquire_xflock_with_ops(lock, &options, &fs, &live, &clock);
        *fs.hooks.lock().unwrap() = FaultHooks::default();
        if let Some(holder) = holder {
            let Err(LockError::Timeout { holder_token, .. }) = &result else {
                panic!("call {nth}: {result:?}");
            };
            assert_eq!(*holder_token, Some(holder.clone()), "call {nth}");
            assert!(retire_lock(lock, &holder, None, None, &fs, &clock).unwrap());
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
    let held_path = protocol::held_dir(lock);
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
        let path = held_path.clone();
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
        let seen = inspect_lock_path(lock, true, &[], f64::INFINITY, &RealFs, &clock).unwrap();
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
            let held = protocol::held_dir(&lock);
            // Contended transitioning (rename EEXIST on held, held absent at timeout)
            fail_calls(&fs, Call::Rename, &held, |_| true, err_eexist);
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
                plant_lock(&lock, &live.build_owner_identity());
                let fs = FaultFs::nfs();
                fail_calls(&fs, call, &held, |_| true, err_estale);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{call:?}: {failure:?}");
                };
                assert_eq!(*holder_state, expected, "{call:?}: {failure}");
                std::fs::remove_dir_all(&held).unwrap();
            }
            // Unexpected foreign entry inside <lock>/held -> invalid
            fs.hooks.lock().unwrap().rename = None;
            make_container(&lock);
            std::fs::create_dir(&held).unwrap();
            std::fs::write(held.join("stranger.txt"), "hi").unwrap();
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
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let held_c = held.clone();
            let removed = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if !removed.swap(true, Ordering::AcqRel) && p.starts_with(&held_c) {
                    let _ = std::fs::remove_dir_all(&held_c);
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let insp = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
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
                    fail_calls(fs, call, &held, comes, err);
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
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            // Owner vanishes between listdir and read -> re-lists as empty, never unexpected.
            let held_c = held.clone();
            let tok_file = held.join(protocol::owner_filename(&tok));
            let vanished = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if p == tok_file && !vanished.swap(true, Ordering::AcqRel) {
                    let _ = std::fs::remove_file(&tok_file);
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let insp = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Empty);
            // Token mismatch -> unexpected.
            let other_tok = "20261219T143012Z-000001-mismatch0001";
            let raw = protocol::serialize_owner_record(other_tok, &live.build_owner_identity());
            std::fs::write(held_c.join(protocol::owner_filename(&tok)), raw).unwrap();
            fs.hooks.lock().unwrap().read_regular = None;
            let insp2 = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp2.kind, InspectionKind::Unexpected);
            // Two entries -> unexpected, and nothing is removed.
            let second = held.join("owner-20261219T143012Z-000001-second000001.json");
            std::fs::write(&second, "{}").unwrap();
            let failure =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            let LockError::Timeout { holder_state, .. } = &failure else {
                panic!("{failure:?}");
            };
            assert_eq!(*holder_state, LockHolderState::Invalid, "{failure}");
            assert_eq!(RealFs.listdir(&held).unwrap().len(), 2);
            std::fs::remove_dir_all(&held).unwrap();

            // A holder releases its own record beside another entry, and only its own.
            for (theirs, released) in [(true, Some(false)), (false, None)] {
                let token = plant_lock(&lock, &live.build_owner_identity());
                let record = held.join(protocol::owner_filename(&token));
                if !theirs {
                    std::fs::rename(&record, held.join("foreign")).unwrap();
                }
                std::fs::write(held.join("stranger.txt"), "hi").unwrap();
                let old = new_lock_token(&fs, &clock).unwrap();
                let result = retire_lock(&lock, &old, None, None, &fs, &clock);
                assert_eq!(result.as_ref().ok().copied(), released, "{result:?}");
                assert_eq!(RealFs.listdir(&held).unwrap().len(), 2);
                std::fs::remove_dir_all(&held).unwrap();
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
            let held = protocol::held_dir(&lock);
            let _tok = plant_lock(&lock, &live.build_owner_identity());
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
                fail_calls(&fs, call, &held, |_| true, err);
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
            assert!(retire_lock(&lock, held.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(held);
        }),
        // ==================== LINUX SMB ====================
        ("smb-transient-eio-retried-only-on-smb", |lock| {
            // On SMB: transient EIO on retire rename is retried and succeeds.
            let fs_smb = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let count = AtomicUsize::new(0);
            fs_smb.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if count.fetch_add(1, Ordering::AcqRel) < 2 {
                    return Some(Err(err_eio()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, None, &fs_smb, &clock).unwrap());

            // On local FS: EIO propagates immediately without retry.
            let fs_local = FaultFs::new(PlatformOs::Linux);
            let tok2 = plant_lock(&lock, &live.build_owner_identity());
            fs_local.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eio()))));
            assert!(retire_lock(&lock, &tok2, None, None, &fs_local, &clock).is_err());
            std::fs::remove_dir_all(&lock).unwrap();

            for call in [Call::Lstat, Call::Listdir, Call::Read, Call::Unlink] {
                let failed =
                    release_meets_one_failure_at_each_call(&lock, FaultFs::linux_smb, |fs, nth| {
                        fail_calls(fs, call, &held, move |n| n == nth, err_eio)
                    });
                assert_eq!(failed, 0, "{call:?}");
            }
        }),
        ("smb-synthetic-inode-and-enotdir", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            // `StatInfo` has no inode number, so a changing one has no effect.
            let insp = inspect_lock_path(
                &lock,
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
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // The same for a release.
            let (fs, clock) = (FaultFs::linux_smb(), FakeClock::new());
            let token = plant_lock(&lock, &live.build_owner_identity());
            fail_calls(&fs, Call::Rename, &lock, |nth| nth == 0, err_enotdir);
            assert!(retire_lock(&lock, &token, None, None, &fs, &clock).unwrap());
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-transient-non-dir-lstat-rechecked", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&lock, &live.build_owner_identity());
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
            let _tok = plant_lock(&lock, &live.build_owner_identity());
            let held_c = protocol::held_dir(&lock);
            // Persistent false non-dir on SMB with short timeout -> Timeout(Unknown), NOT NotADirectory.
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == held_c {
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
            make_container(&lock);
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
            let held_path = protocol::held_dir(&lock);
            let opts = opts_fast(200_000).poll_interval(Duration::from_secs(1));
            fail_calls(&fs, Call::Rename, &held_path, |nth| nth < 60, err_eacces);
            let held = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap();
            assert!(clock.total_slept() > 30.0);
            assert!(held.release_with_ops(&fs, &live, &clock).unwrap());

            fail_calls(&fs, Call::Rename, &held_path, |_| true, err_eacces);
            let failure = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap_err();
            assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
            assert!(failure.to_string().contains("was refused with"));
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-leaked-handle-eio-release", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let unlink_owner_called = Arc::new(AtomicBool::new(false));
            let unlink_owner_flag = Arc::clone(&unlink_owner_called);
            let owner_name = protocol::owner_filename(&tok);
            let owner_path = held.join(&owner_name);
            let owner_path_c = owner_path.clone();
            fs.hooks.lock().unwrap().unlink = Some(Box::new(move |p, _| {
                if p == owner_path_c {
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
            assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
            assert!(clock.total_slept() > 1.0);
            assert!(!unlink_owner_called.load(Ordering::Acquire));
            assert!(
                !fs.events()
                    .iter()
                    .any(|e| e == &format!("unlink:{}", owner_path.display()))
            );
        }),
        ("smb-held-lock-is-never-listed-or-opened", |lock| {
            let live = FakeLiveness::new();
            for owner in [live.make_dead_owner(), live.build_owner_identity()] {
                let token = plant_lock(&lock, &owner);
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
                assert!(!retire_lock(&lock, other, None, None, &fs, &clock).unwrap());
                assert!(retire_lock(&lock, &token, None, None, &fs, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("smb-mount-that-fails-statfs-is-not-looked-into", |lock| {
            let live = FakeLiveness::new();
            let held = protocol::held_dir(&lock);
            let token = plant_lock(&lock, &live.make_dead_owner());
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
            // A release does not list `<lock>/held` when a foreign entry keeps it.
            for fails_at in 1.. {
                let token = plant_lock(&lock, &live.make_dead_owner());
                std::fs::create_dir(held.join("junk")).unwrap();
                fs.fs_checks.store(0, Ordering::Release);
                fs.statfs_fails_at.store(fails_at, Ordering::Release);
                assert!(release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
                fs.statfs_fails_at.store(0, Ordering::Release);
                std::fs::remove_dir(held.join("junk")).unwrap();
                std::fs::remove_dir(&held).unwrap();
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
            let token = plant_lock(&lock, &live.build_owner_identity());
            let record = protocol::held_dir(&lock).join(protocol::owner_filename(&token));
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
            make_container(&lock);
            let planted = protocol::held_dir(&lock).join(protocol::owner_filename(&token));
            std::fs::create_dir_all(&planted).unwrap();
            assert!(!release_xflock_with_ops(&lock, &token, &fs, &clock).unwrap());
            assert!(planted.is_dir());
            std::fs::remove_dir_all(protocol::held_dir(&lock)).unwrap();
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("smb-lost-release-settled-by-names", |lock| {
            let held = protocol::held_dir(&lock);
            for there in ["nothing", "successor", "cached record"] {
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let fs = FaultFs::linux_smb();
                let token = plant_lock(&lock, &live.build_owner_identity());
                let record = held.join(protocol::owner_filename(&token));
                let shown = RealFs.lstat(&held).unwrap();
                let shown_record = RealFs.lstat(&record).unwrap();
                std::fs::remove_dir_all(&held).unwrap();
                if there == "successor" {
                    plant_lock(&lock, &live.build_owner_identity());
                }
                if there == "cached record" {
                    // For a second, another mount still shows it. Each change to it fails.
                    let path = held.clone();
                    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |asked, _| {
                        let cached = [(&path, shown), (&record, shown_record)];
                        let hit = cached.iter().find(|(at, _)| asked == at.as_path());
                        hit.map(|(_, st)| Ok(*st))
                    }));
                }
                assert!(!retire_lock(&lock, &token, None, None, &fs, &clock).unwrap());
                assert!(clock.total_slept() < 0.5, "{}", clock.total_slept());
                if there == "successor" {
                    std::fs::remove_dir_all(&held).unwrap();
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
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let n = AtomicUsize::new(0);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                    match n.fetch_add(1, Ordering::AcqRel) {
                        0 | 2 => Some(Err(err_eio())),
                        1 => Some(Err(err_enoent())),
                        _ => None,
                    }
                }));
                assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
            },
        ),
        ("smb-failed-acquire-cleanup-shares-single-limit", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let held_c = held.clone();
            // Interrupt right after commit (during post-commit touch_dir_nofollow on `held`);
            // rollback retire rename persistently fails with EIO. All 3 rollback attempts must
            // share ONE 60s budget!
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, _, _| {
                if src.parent() == Some(held_c.as_path()) {
                    return Some(Err(err_eio()));
                }
                None
            }));
            let held_u = held;
            let panicked = AtomicBool::new(false);
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                assert!(
                    p != held_u || panicked.swap(true, Ordering::AcqRel),
                    "interrupt after commit"
                );
                None
            }));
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
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let once = AtomicBool::new(false);
            let held_c = protocol::held_dir(&lock);
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == held_c && !once.swap(true, Ordering::AcqRel) {
                    let mut st = real.lstat(p).ok()?;
                    st.is_dir = false;
                    st.is_file = true;
                    return Some(Ok(st));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
        }),
        ("smb-applied-publish-settled-by-names", |lock| {
            let held_path = protocol::held_dir(&lock);
            for err in [err_eio, err_enotdir] {
                let fs = FaultFs::linux_smb();
                assert_applied_publish_is_rolled_back_at_timeout(&fs, &lock, err);
                let fs = FaultFs::linux_smb();
                assert_applied_publish_is_rolled_back_on_interrupt(&fs, &lock, err);
            }
            let hide_lock = |fs: &FaultFs| {
                let path = held_path.clone();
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
                make_container(&lock);
                if err().kind() == ErrorKind::NotFound {
                    hide_lock(&fs);
                }
                let live = FakeLiveness::new();
                publish_applies_then_reports(&fs, &lock, err, 0);
                let opts = opts_fast(timeout_ms);
                let held = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock);
                let owner_writes = fs
                    .events()
                    .iter()
                    .filter(|e| e.starts_with("write:") && e.contains("owner-"))
                    .count();
                assert_eq!(owner_writes, stages);
                assert!(held.unwrap().release_with_ops(&fs, &live, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        // ==================== NFS CACHE ====================
        ("nfs4-cached-negative-lookup-sleeps", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            fail_calls(
                &fs,
                Call::Rename,
                &protocol::held_dir(&lock),
                |_| true,
                err_eexist,
            );
            let _ =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap_err();
            assert_ne!(clock.sleeps().len(), 0);
        }),
        (
            "lost-nfs3-commit-empty-same-inode-and-retire-errnos",
            |lock| {
                let held = protocol::held_dir(&lock);
                // Test ENOENT, ESTALE, and EINVAL lost retire rename receipts.
                for mk_err in [err_enoent, err_estale, err_einval] {
                    let fs = FaultFs::nfs();
                    let live = FakeLiveness::new();
                    let clock = FakeClock::new();
                    let tok = plant_lock(&lock, &live.build_owner_identity());
                    let once = AtomicBool::new(false);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                        if !once.swap(true, Ordering::AcqRel) {
                            real.rename(src, dst).unwrap();
                            return Some(Err(mk_err()));
                        }
                        None
                    }));
                    assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
                    assert!(!held.exists());

                    // The same error after another process released the lock returns `false`.
                    let tok = plant_lock(&lock, &live.build_owner_identity());
                    let raced = held.clone();
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, _, _| {
                        if src.parent() == Some(raced.as_path()) && raced.exists() {
                            std::fs::remove_file(src).unwrap();
                            std::fs::remove_dir(&raced).unwrap();
                            return Some(Err(mk_err()));
                        }
                        None
                    }));
                    assert!(!retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
                }
            },
        ),
        (
            "inspect-stale-readdir-estale-recovery-and-live-raise",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let held = protocol::held_dir(&lock);
                // Empty held dir whose stale READDIR returns a vanished owner that raises ESTALE -> recovers as Absent!
                make_container(&lock);
                std::fs::create_dir(&held).unwrap();
                let held_c = held.clone();
                fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                    if p == held_c {
                        return Some(Ok(vec![String::from(
                            "owner-20261219T143012Z-000001-stale0001.json",
                        )]));
                    }
                    None
                }));
                fs.hooks.lock().unwrap().read_regular =
                    Some(Box::new(|_, _, _| Some(Err(err_estale()))));
                let insp = inspect_lock_path(&lock, true, &[], f64::INFINITY, &fs, &clock).unwrap();
                assert_eq!(insp.kind, InspectionKind::Absent);
                // Live non-empty held dir with ESTALE on owner -> raises ESTALE when raise_on_error=true!
                let _tok = plant_lock(&lock, &live.build_owner_identity());
                fs.hooks.lock().unwrap().listdir = None;
                let err =
                    inspect_lock_path(&lock, true, &[], f64::INFINITY, &fs, &clock).unwrap_err();
                assert!(is_estale_error(&err));
            },
        ),
        ("release-recovers-from-stale-cached-locktmp", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let refreshed = Arc::new(AtomicBool::new(false));
            let ref2 = Arc::clone(&refreshed);
            let container = lock.clone();
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                if p == container {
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
            assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
        }),
        ("acquire-recovers-from-stale-cached-lock-path", |lock| {
            // What the client shows until a timestamp changes: no lock, an error, or an empty one.
            type Shown = fn(&mut FaultHooks, Arc<AtomicBool>, PathBuf);
            fn stale(fresh: &AtomicBool, at: &Path, target: &Path) -> bool {
                at == target && !fresh.load(Ordering::Acquire)
            }
            let shown: [Shown; 4] = [
                |hooks, fresh, held| {
                    hooks.lstat = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &held).then(|| Err(err_enoent()))
                    }));
                },
                |hooks, fresh, held| {
                    hooks.lstat = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &held).then(|| Err(err_estale()))
                    }));
                },
                |hooks, fresh, held| {
                    hooks.listdir = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &held).then(|| Err(err_estale()))
                    }));
                },
                |hooks, fresh, held| {
                    hooks.listdir = Some(Box::new(move |at, _| {
                        stale(&fresh, at, &held).then(|| Ok(Vec::new()))
                    }));
                },
            ];
            let held_path = protocol::held_dir(&lock);
            for show in shown {
                let fs = FaultFs::nfs();
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                plant_lock(&lock, &live.make_dead_owner());
                let fresh = Arc::new(AtomicBool::new(false));
                let (parent, container, held_u) = (
                    lock.parent().unwrap().to_path_buf(),
                    lock.clone(),
                    held_path.clone(),
                );
                let mut hooks = fs.hooks.lock().unwrap();
                show(&mut hooks, Arc::clone(&fresh), held_path.clone());
                hooks.utime = Some(Box::new(move |at, _, _| {
                    if at == held_u || at == container || at == parent {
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
                make_container(&lock);
                let parent = lock.parent().unwrap().to_path_buf();
                let stale = Arc::new(AtomicBool::new(true));
                let (shown, refreshed) = (Arc::clone(&stale), Arc::clone(&stale));
                let container_c = lock.clone();
                let mut hooks = fs.hooks.lock().unwrap();
                hooks.utime = Some(Box::new(move |p, _, _| {
                    if p == parent {
                        refreshed.store(false, Ordering::Release);
                    }
                    Some(Ok(()))
                }));
                hooks.mkdir = Some(Box::new(move |p, _, _| {
                    (p.parent() == Some(container_c.as_path()) && shown.load(Ordering::Acquire))
                        .then(|| Err(err_enoent()))
                }));
                drop(hooks);
                let held =
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
                assert!(!stale.swap(true, Ordering::AcqRel));
                let container_r = lock.clone();
                let shown_r = Arc::clone(&stale);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, dst, _| {
                    (dst.parent() == Some(container_r.as_path()) && shown_r.load(Ordering::Acquire))
                        .then(|| Err(err_enoent()))
                }));
                assert!(retire_lock(&lock, held.token(), None, None, &fs, &clock).unwrap());
                assert!(!stale.load(Ordering::Acquire) && !protocol::held_dir(&lock).exists());
                std::mem::forget(held);
            },
        ),
        // ==================== POSIX COMPAT ====================
        ("posix-eacces-eperm-cross-user-hint", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            let held_path = protocol::held_dir(&lock);
            let acquire =
                || acquire_xflock_with_ops(&lock, &opts_fast(200), &fs, &live, &clock).unwrap_err();
            let container = lock.clone();
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |at, _, _| {
                (at.parent() == Some(container.as_path())).then(|| Err(err_eacces()))
            }));
            let err = acquire();
            assert!(matches!(err, LockError::Io { .. }), "{err:?}");
            assert!(err.to_string().contains("same user"), "got: {err}");
            fs.hooks.lock().unwrap().mkdir = None;
            assert_eq!(clock.total_slept(), 0.0);

            fail_calls(&fs, Call::Rename, &held_path, |_| true, err_eperm);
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
            let held_path = protocol::held_dir(&lock);
            for err in [err_enospc, err_edquot] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                fail_calls(&fs, Call::Rename, &held_path, |_| true, err);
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
            let held_path = protocol::held_dir(&lock);
            for err in [
                err_enoent, err_eio, err_eacces, err_eperm, err_ebusy, err_einval,
            ] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let calls = fail_calls(&fs, Call::Rename, &held_path, |nth| nth < 6, err);
                let held = acquire_xflock_with_ops(&lock, &opts_fast(30_000), &fs, &live, &clock);
                assert!(held.unwrap().release_with_ops(&fs, &live, &clock).unwrap());
                assert_eq!(calls.load(Ordering::Acquire), 7);

                fail_calls(&fs, Call::Rename, &held_path, |_| true, err);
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
            let held_path = protocol::held_dir(&lock);
            plant_lock(&lock, &live.build_owner_identity());
            let path = held_path;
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
                let _tok = plant_lock(&lock, &live.build_owner_identity());
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(|_, _, _| {
                    Some(Err(io::Error::from_raw_os_error(libc::EMLINK)))
                }));
                let insp =
                    inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
                assert_eq!(insp.kind, InspectionKind::Unexpected);
            }
        }),
        // ==================== PRUNING ====================
        ("pruned-stage-dir-refresh-and-recovery", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
            let mut state = AcquireState::new(lock.clone(), &opts_fast(5000), &clock);
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            let sd = state.stage_dir.clone().unwrap();
            // Past the refresh interval -> touches stage_dir.
            clock.advance(SIDECAR_INTERVAL_S + 1.0);
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            assert!(
                fs.events()
                    .iter()
                    .any(|e| e.starts_with(&format!("utime:{}", sd.display())))
            );
            // Remove stage_dir mid-wait -> next refresh abandons and restages!
            std::fs::remove_dir_all(&sd).unwrap();
            clock.advance(SIDECAR_INTERVAL_S + 1.0);
            assert!(!ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            let _ = std::fs::remove_dir_all(&lock_c);
        }),
        ("interrupted-stage-prune-detaches-first", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            make_container(&lock);
            let held = protocol::held_dir(&lock);
            let tok = "20200101T000000Z-000000-expired0001";
            let stage = lock.join(format!("stage-{tok}"));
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
                prune_expired_sidecars(
                    &lock,
                    Some(clock.wall_time_s() + 10_000.0),
                    &empty,
                    None,
                    &fs,
                    &clock,
                )
            }));
            assert!(res.is_err());
            // Paused acquirer trying to publish original stage-<tok> fails ENOENT, never publishes empty dir!
            assert!(RealFs.rename(&stage, &held).is_err());
            assert!(!held.exists());
        }),
        ("detach-first-clean-dir-stage-pruning", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            make_container(&lock);
            let tok = "20200101T000000Z-000000-detach0001";
            let stage = lock.join(format!("stage-{tok}"));
            std::fs::create_dir_all(&stage).unwrap();
            std::fs::write(
                stage.join(protocol::owner_filename(tok)),
                protocol::serialize_owner_record(tok, &live.build_owner_identity()),
            )
            .unwrap();
            let empty = HashSet::new();
            assert!(prune_expired_sidecars(
                &lock,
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
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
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
            fs.hooks.lock().unwrap().write_exclusive = Some(Box::new(|p, _, _, _, _| {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                name.starts_with("owner-").then(|| Err(err_enospc()))
            }));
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
            let held = protocol::held_dir(&lock);
            let held_c = held.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == held_c && !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let lease = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            assert!(held.join(protocol::owner_filename(lease.token())).is_file());
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("publish-ok-but-lock-empty", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let lost = Arc::new(AtomicUsize::new(0));
            for timeout_ms in [0, 500] {
                let (held_c, lost_c) = (held.clone(), Arc::clone(&lost));
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst != held_c || once.swap(true, Ordering::AcqRel) {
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
                    assert!(!held.exists());
                    continue;
                }
                let lease = got.unwrap();
                assert!(held.join(protocol::owner_filename(lease.token())).is_file());
                assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            }
            assert_eq!(lost.load(Ordering::Acquire), 2);
        }),
        ("publish-ok-but-record-unreachable", |lock| {
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let fs = FaultFs::nfs();
            let held = protocol::held_dir(&lock);
            let held_c = held.clone();
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst != held_c {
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
            assert!(err.to_string().contains("is not a directory"), "{err}");
            assert_eq!(std::fs::read_to_string(&held).unwrap(), "not a lock");
            std::fs::remove_file(&held).unwrap();

            #[cfg(unix)]
            let eloop = || io::Error::from_raw_os_error(libc::ELOOP);
            #[cfg(not(unix))]
            let eloop = err_enotdir;
            let errors: [fn() -> io::Error; 3] = [err_enotdir, eloop, err_estale];
            for (err, timeout_ms) in errors.iter().flat_map(|&err| [(err, 0), (err, 500)]) {
                let fs = FaultFs::nfs();
                let held_c = held.clone();
                let first = Arc::new(Mutex::new(None));
                let first_c = Arc::clone(&first);
                fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                    let mut first = first_c.lock().unwrap();
                    if p.parent() != Some(&held_c) || first.is_some() {
                        return None;
                    }
                    *first = Some(p.to_path_buf());
                    Some(Err(err()))
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(timeout_ms), &fs, &live, &clock)
                        .unwrap();
                let record = held.join(protocol::owner_filename(lease.token()));
                assert!(record.is_file());
                assert_eq!(first.lock().unwrap().as_ref(), Some(&record));
                assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            }
        }),
        ("post-commit-base-exception-and-lazy-fs-probe", |lock| {
            // Uncontended acquire with timeout=0 performs zero probe_fs_now writes and refreshes commit mtime.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let lease = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            assert!(!fs.events().iter().any(|e| e.contains("retire-")));
            assert!(
                fs.events()
                    .iter()
                    .any(|e| e.starts_with(&format!("utime:{}", held.display())))
            );
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // Panic immediately after commit rolls back the committed lock!
            let fs2 = FaultFs::new(PlatformOs::Linux);
            let held_c = held.clone();
            let once = AtomicBool::new(false);
            fs2.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                assert!(
                    p != held_c || once.swap(true, Ordering::AcqRel),
                    "post-commit panic"
                );
                None
            }));
            let res = catch_unwind(AssertUnwindSafe(|| {
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
            }));
            assert!(res.is_err());
            assert!(!held.exists());
        }),
        ("post-commit-interrupt", |lock| {
            // Post-commit interrupt releases our token; pre-commit interrupt preserves existing holder.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let held_c = held.clone();
            let panic_once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                assert!(
                    p != held_c || panic_once.swap(true, Ordering::AcqRel),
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
            assert!(!held.exists());

            // Pre-commit interrupt preserves existing holder!
            let holder_tok = plant_lock(&lock, &live.build_owner_identity());
            let fs2 = FaultFs::new(PlatformOs::Linux);
            let held_c2 = held.clone();
            fs2.hooks.lock().unwrap().rename = Some(Box::new(move |_, dst, _| {
                assert!(dst != held_c2, "pre-commit interrupt");
                None
            }));
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
                }))
                .is_err()
            );
            assert!(held.join(protocol::owner_filename(&holder_tok)).is_file());
        }),
        ("publish-that-ran-and-reported-eio-is-adopted", |lock| {
            let (live, clock) = (FakeLiveness::new(), FakeClock::new());
            let held_path = protocol::held_dir(&lock);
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
                    let record = held_path.join(protocol::owner_filename(held.token()));
                    assert!(record.is_file());

                    // It did not run, because another process holds the lock.
                    fail_calls(&fs, Call::Rename, &held_path, |_| true, err);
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
            // Someone deletes the idle `<lock>/` container just before `mkdir(stage-*)` during acquire.
            {
                let fs = FaultFs::new(PlatformOs::Linux);
                let left = Arc::new(AtomicUsize::new(1));
                let (dir, still) = (lock.clone(), Arc::clone(&left));
                fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |at, _, _| {
                    if at.parent() == Some(dir.as_path()) && still.load(Ordering::Acquire) > 0 {
                        still.fetch_sub(1, Ordering::AcqRel);
                        std::fs::remove_dir_all(&dir).unwrap();
                    }
                    None
                }));
                let held =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                assert_eq!(left.load(Ordering::Acquire), 0);
                assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }

            // Release fails cleanly and preserves the lock if the target container reports ENOENT on every rename.
            let token = plant_lock(&lock, &live.build_owner_identity());
            let fs = FaultFs::new(PlatformOs::Linux);
            fail_calls(&fs, Call::Rename, &lock, |_| true, err_enoent);
            let err = retire_lock(&lock, &token, None, None, &fs, &clock).unwrap_err();
            assert!(matches!(err, LockError::Io { ref source, .. } if is_missing_error(source)));
            assert!(
                protocol::held_dir(&lock)
                    .join(protocol::owner_filename(&token))
                    .is_file()
            );
        }),
        ("ambiguous-commit-recovery-matrix", |lock| {
            let held = protocol::held_dir(&lock);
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
                let held_c = held.clone();
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst == held_c && !once.swap(true, Ordering::AcqRel) {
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
                assert!(!held.exists(), "orphan lock left behind");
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
            let container = lock.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(container.as_path()) && !once.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_eexist()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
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
                            inspect_lock_path(&lock, true, &[], f64::INFINITY, fs, clock).unwrap();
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
            fs.hooks.lock().unwrap().write_exclusive = Some(Box::new(|p, _, _, _, _| {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                name.starts_with("owner-").then(|| Err(err_enoent()))
            }));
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
            let held = protocol::held_dir(&lock);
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
            let idx_rename = ev
                .iter()
                .position(|e| e.starts_with("rename:") && e.ends_with(&held.display().to_string()))
                .unwrap();
            assert!(idx_write < idx_fsync_dir && idx_fsync_dir < idx_rename);
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            let fs2 = FaultFs::new(PlatformOs::Linux);
            let lease2 =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock).unwrap();
            assert!(!fs2.events().iter().any(|e| e.starts_with("fsync_dir:")));
            assert!(retire_lock(&lock, lease2.token(), None, None, &fs2, &clock).unwrap());
            std::mem::forget(lease2);
        }),
        ("failed-acquire-unreconciled-names-token", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let held_c = held.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == held_c && !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_eio()));
                }
                if src.parent() == Some(held_c.as_path()) || dst == held_c {
                    return Some(Err(err_eio()));
                }
                None
            }));
            // The acquirer cannot see that it has the lock, and cannot release it.
            fail_calls(&fs, Call::Listdir, &held, |_| true, err_eio);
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
                let held = protocol::held_dir(&lock);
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
                make_container(&lock);
                fs2.hooks.lock().unwrap().scan_dir =
                    Some(Box::new(|_, _, _| panic!("interrupt in prune")));
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
                    }))
                    .is_err()
                );
                assert!(!held.exists());
            },
        ),
        (
            "empty-lock-recovery-platform-agnostic-and-win-delete-pending",
            |lock| {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let held = protocol::held_dir(&lock);
                make_container(&lock);
                std::fs::create_dir(&held).unwrap();
                let held_c = held.clone();
                // Windows rename onto existing empty held dir fails EEXIST -> rmdir clears it even at timeout=0!
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, dst, _| {
                    if dst == held_c && dst.exists() {
                        return Some(Err(err_eexist()));
                    }
                    None
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
                std::mem::forget(lease);

                // An empty <lock>/held that cannot be removed is a lock that is changing hands.
                std::fs::create_dir(&held).unwrap();
                let fs = FaultFs::windows();
                fail_calls(&fs, Call::Rename, &held, |_| true, err_eexist);
                fail_calls(&fs, Call::Rmdir, &held, |_| true, err_ebusy);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{failure:?}");
                };
                assert_eq!(*holder_state, LockHolderState::Contended, "{failure}");
                std::fs::remove_dir(&held).unwrap();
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
            fail_calls(
                &fs,
                Call::Rename,
                &protocol::held_dir(&lock),
                |_| true,
                err_ebusy,
            );
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::Timeout { .. }));
            assert_ne!(clock.sleeps().len(), 0);
        }),
        ("failed-empty-dir-rmdir-sleeps-with-jitter", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            make_container(&lock);
            std::fs::create_dir(&held).unwrap();
            fail_calls(&fs, Call::Rename, &held, |_| true, err_eexist);
            fail_calls(&fs, Call::Rmdir, &held, |_| true, err_ebusy);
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
            let held = protocol::held_dir(&lock);
            for mk_err in [err_eexist, err_enotempty] {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let held_c = held.clone();
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst == held_c && !once.swap(true, Ordering::AcqRel) {
                        real.rename(src, dst).unwrap();
                        return Some(Err(mk_err()));
                    }
                    None
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            }
        }),
        (
            "commit-rename-transient-enoent-revalidates-and-retries",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                fail_calls(
                    &fs,
                    Call::Rename,
                    &protocol::held_dir(&lock),
                    |n| n < 2,
                    err_enoent,
                );
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
                assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            },
        ),
        ("acquire-lost-reply-never-leaves-orphan-lock", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let held_c = held.clone();
            let held_c2 = held.clone();
            let once_rename = AtomicBool::new(false);
            let hide_lstat = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == held_c && !once_rename.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                // First look at <lock>/held wrongly reports ENOENT; unsettled token rollback clears it!
                if p == held_c2 && hide_lstat.fetch_add(1, Ordering::AcqRel) < 1 {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            match acquire_xflock_with_ops(&lock, &opts_fast(200), &fs, &live, &clock) {
                Ok(lease) => {
                    assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
                    std::mem::forget(lease);
                }
                Err(_) => assert!(!held.exists()),
            }
        }),
        ("staging-failure-honors-timeout-and-names-cause", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let container = lock.clone();
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(container.as_path()) {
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
                let held_c = protocol::held_dir(&lock);
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst == held_c && !once.swap(true, Ordering::AcqRel) {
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
            for refused_is_container in [false, true] {
                for refusal in [err_estale, err_eio, err_eperm] {
                    let make_fs = || {
                        let fs = FaultFs::nfs();
                        show_stage_from_client_cache(&fs, &lock, true);
                        let container = lock.clone();
                        fs.hooks.lock().unwrap().utime = Some(Box::new(move |path, _, _| {
                            if (path == container) == refused_is_container {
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
            let held = protocol::held_dir(&lock);
            for holder in ["valid", "unreadable", "invalid"] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&lock, &live.build_owner_identity());
                let record = held.join(protocol::owner_filename(&token));
                if holder == "invalid" {
                    std::fs::write(&record, "{").unwrap();
                }
                if holder == "unreadable" {
                    let path = held.clone();
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |listed, _| {
                        (listed == path).then(|| Err(err_eacces()))
                    }));
                }
                let state = || {
                    let modified = std::fs::metadata(&held).unwrap().modified().unwrap();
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
                let listing = format!("listdir:{}", held.display());
                let listings = fs.events().iter().filter(|e| **e == listing).count();
                assert_eq!(listings, 1, "{holder}");
                assert_eq!(state(), before, "{holder}");
                std::fs::remove_dir_all(&held).unwrap();
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        // ==================== RECLAIM / LIVENESS ====================
        ("timeout-uninspectable-pid-never-dead", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&lock, &live.build_owner_identity());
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
            let _tok = plant_lock(&lock, &live.make_dead_owner());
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
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("aba-two-waiters-reclaim", |lock| {
            // Waiter 2 begins retiring `dead_tok`; while Waiter 2 pauses at `rename(owner, retire)`,
            // Waiter 1 reclaims `dead_tok` and installs successor `S`. Waiter 2 resumes, hits ENOENT,
            // re-inspects, returns false, and never evicts successor `S`.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let dead_tok = plant_lock(&lock, &live.make_dead_owner());
            let dead_owner_path = held.join(protocol::owner_filename(&dead_tok));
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
            assert!(!retire_lock(&lock, &dead_tok, None, None, &fs, &clock).unwrap());
            assert!(intercepted.load(Ordering::Acquire));
            let succ_tok = succ_slot.lock().unwrap().clone();
            assert_ne!(succ_tok, "");
            assert!(held.join(protocol::owner_filename(&succ_tok)).is_file());
            fs.hooks.lock().unwrap().rename = None;
            assert!(retire_lock(&lock, &succ_tok, None, None, &fs, &clock).unwrap());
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
                let held = protocol::held_dir(&lock);
                let token = plant_lock(&lock, &live.build_owner_identity());
                std::fs::write(held.join(protocol::owner_filename(&token)), "{corrupt").unwrap();
                let lists = fail_calls(&fs, Call::Listdir, &held, |_| true, err_eacces);
                let reads = fail_calls(&fs, Call::Read, &held, |_| true, err_eacces);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{failure:?}");
                };
                assert_eq!(*holder_state, LockHolderState::Unknown);
                lists.store(0, Ordering::Release);
                assert!(retire_lock(&lock, &token, None, None, &fs, &clock).unwrap());
                assert_eq!(lists.load(Ordering::Acquire), 0);
                assert_eq!(reads.load(Ordering::Acquire), 0);
                assert_dir_empty(lock.parent().unwrap());
            },
        ),
        ("release-lists-a-nonempty-lock-only-off-smb", |lock| {
            let held = protocol::held_dir(&lock);
            for fs in [FaultFs::linux_smb(), FaultFs::new(PlatformOs::Linux)] {
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&lock, &live.build_owner_identity());
                std::fs::write(held.join("notes.txt"), "keep").unwrap();
                let released = retire_lock(&lock, &token, None, None, &fs, &clock);
                let lists = count_events(&fs, &format!("listdir:{}", held.display()));
                if fs.is_linux_smb_filesystem(&lock) {
                    assert!(released.unwrap());
                    assert_eq!(lists, 0);
                } else {
                    let left = matches!(released, Err(LockError::ForeignEntriesLeftover { .. }));
                    assert!(left, "{released:?}");
                    assert_eq!(lists, 1);
                }
                assert_eq!(RealFs.listdir(&held).unwrap(), ["notes.txt"]);
                std::fs::remove_dir_all(&held).unwrap();
            }
        }),
        (
            "displaced-release-symlink-touch-and-stale-fd-order",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let held = protocol::held_dir(&lock);
                let succ_tok = plant_lock(&lock, &live.build_owner_identity());
                let old_tok = "20261219T143012Z-000001-displaced001";
                assert!(!retire_lock(&lock, old_tok, None, None, &fs, &clock).unwrap());
                assert!(held.join(protocol::owner_filename(&succ_tok)).is_file());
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
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_erofs()))));
            assert!(release_xflock_with_ops(&lock, &tok, &fs, &clock).is_err());
            assert!(held.join(protocol::owner_filename(&tok)).is_file());
        }),
        (
            "delayed-self-release-subprocess-preserves-successor",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let held = protocol::held_dir(&lock);
                let tok1 = plant_lock(&lock, &live.build_owner_identity());
                let lock_c = lock.clone();
                let held_c = held.clone();
                let live_owner = live.build_owner_identity();
                let succ_tok_slot = Arc::new(Mutex::new(String::new()));
                let succ_slot2 = Arc::clone(&succ_tok_slot);
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if !once.swap(true, Ordering::AcqRel) {
                        // Another process reclaims tok1 and publishes successor S right before our rename!
                        std::fs::remove_dir_all(&held_c).unwrap();
                        let s = plant_lock(&lock_c, &live_owner);
                        *succ_slot2.lock().unwrap() = s;
                        return Some(real.rename(src, dst));
                    }
                    None
                }));
                assert!(!retire_lock(&lock, &tok1, None, None, &fs, &clock).unwrap());
                let s = succ_tok_slot.lock().unwrap().clone();
                assert!(held.join(protocol::owner_filename(&s)).is_file());
                std::fs::remove_dir_all(&held).unwrap();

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
                let held = protocol::held_dir(&lock);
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
                std::fs::remove_dir_all(&held).unwrap();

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
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
            assert_dir_empty(lock.parent().unwrap());
        }),
        ("release-retries-transient-denials", |lock| {
            for mk_err in [err_eacces, err_eperm, err_ebusy] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let n = AtomicUsize::new(0);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                    if n.fetch_add(1, Ordering::AcqRel) < 2 {
                        return Some(Err(mk_err()));
                    }
                    None
                }));
                assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
            }
        }),
        ("persistent-release-denial-raises-with-hint", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let err = release_checked_with_ops(&lock, &tok, None, None, &fs, &clock).unwrap_err();
            assert!(err.to_string().contains("same user"), "got: {err}");
            assert!(held.join(protocol::owner_filename(&tok)).is_file());
        }),
        ("delayed-operator-stale-name-preserves-successor", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let succ_tok = plant_lock(&lock, &live.build_owner_identity());
            let stale_tok = "20261219T143012Z-000001-staledead01";
            assert!(!release_xflock_with_ops(&lock, stale_tok, &fs, &clock).unwrap());
            assert!(held.join(protocol::owner_filename(&succ_tok)).is_file());
        }),
        (
            "release-ordering-zero-open-dir-fds-and-nfs-silly-rename",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let held = protocol::held_dir(&lock);
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let silly = lock.join(".nfs0000000001");
                std::fs::write(&silly, b"silly").unwrap();
                assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
                let ev = fs.events();
                let idx_rmdir_held = ev
                    .iter()
                    .position(|e| e == &format!("rmdir:{}", held.display()))
                    .unwrap();
                let idx_unlink_retire = ev
                    .iter()
                    .position(|e| e.starts_with("unlink:") && e.contains("retire-"))
                    .unwrap();
                assert!(idx_rmdir_held < idx_unlink_retire);
                assert!(!ev.contains(&format!("rmdir:{}", lock.display())));
                assert!(silly.is_file(), ".nfs* silly-rename must never be touched");
            },
        ),
        ("retire-lock-caps-retry-window-at-win-retry", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.make_dead_owner());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let long_deadline = clock.monotonic_s() + 30.0;
            assert!(retire_lock(&lock, &tok, Some(long_deadline), None, &fs, &clock).is_err());
            assert!(clock.total_slept() <= 1.2, "slept {}", clock.total_slept());
        }),
        ("release-successor-before-rmdir-returns-true", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let lock_c = lock.clone();
            let held_c = held;
            let live_owner = live.build_owner_identity();
            fs.hooks.lock().unwrap().rmdir = Some(Box::new(move |p, _| {
                if p == held_c {
                    // Successor acquires right before rmdir!
                    let _ = plant_lock(&lock_c, &live_owner);
                    return Some(Err(err_enotempty()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
        }),
        ("release-full-disk-direct-unlink-fallback", |lock| {
            for full in [err_enospc, err_edquot] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&lock, &live.build_owner_identity());
                fail_calls(&fs, Call::Rename, &lock, |_| true, full);
                assert!(retire_lock(&lock, &token, None, None, &fs, &clock).unwrap());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("release-rename-enospc-fallback-and-body-note", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_enospc()))));
            assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
            assert!(!held.exists());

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
                let token = plant_lock(&lock, &live.build_owner_identity());
                let (renamed, held_c) = (Arc::new(AtomicBool::new(false)), held.clone());
                let stale = Arc::clone(&renamed);
                let record = std::fs::read(held.join(protocol::owner_filename(&token))).unwrap();
                let listed = vec![protocol::owner_filename(&token)];
                let mut hooks = fs.hooks.lock().unwrap();
                let rename_calls = AtomicUsize::new(0);
                hooks.rename = Some(Box::new(move |from, to, real| {
                    let n = rename_calls.fetch_add(1, Ordering::AcqRel);
                    if n == 0 {
                        if ran {
                            real.rename(from, to).unwrap();
                        }
                        renamed.store(true, Ordering::Release);
                        return Some(Err(err_ebusy()));
                    }
                    Some(Err(err_enospc()))
                }));
                if ran {
                    let (again, held_l) = (Arc::clone(&stale), held.clone());
                    hooks.listdir = Some(Box::new(move |at, _| {
                        (at == held_l && again.load(Ordering::Acquire)).then(|| Ok(listed.clone()))
                    }));
                    let mut receipt_reads = 0;
                    hooks.read_regular = Some(Box::new(move |at, _, _| {
                        if at.parent() == Some(held_c.as_path()) && stale.load(Ordering::Acquire) {
                            return Some(Ok(ReadRegularResult::Ok(record.clone())));
                        }
                        let of_receipt = at.parent() != Some(held_c.as_path());
                        receipt_reads += usize::from(of_receipt);
                        (of_receipt && receipt_reads == 1).then(|| Err(err_estale()))
                    }));
                }
                drop(hooks);
                let released = retire_lock(&lock, &token, None, None, &fs, &clock);
                assert!(matches!(released, Ok(true)), "{ran}: {released:?}");
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("release-succeeds-across-remount-dev-ino", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            // The same record in another `held` directory with another inode number.
            let (before, owner_file) = (
                lock.with_file_name("before"),
                protocol::owner_filename(lease.token()),
            );
            std::fs::rename(&held, &before).unwrap();
            std::fs::create_dir(&held).unwrap();
            std::fs::copy(before.join(&owner_file), held.join(&owner_file)).unwrap();
            std::fs::remove_dir_all(&before).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("with-block-wrong-loss-retryable-by-token", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let held_c = held.clone();
            let wrong_lstat = Arc::new(AtomicBool::new(false));
            let wl2 = Arc::clone(&wrong_lstat);
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == held_c && wl2.load(Ordering::Acquire) {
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
            assert!(!held.exists());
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
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let container = lock.clone();
                let mut first_read = first_read;
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    real.rename(src, dst).unwrap();
                    Some(Err(reported()))
                }));
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                    if p.parent() == Some(container.as_path()) {
                        return first_read.take().map(|make| Err(make()));
                    }
                    None
                }));
                let released = retire_lock(&lock, &tok, None, None, &fs, &clock);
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
            let held = protocol::held_dir(&lock);
            for full_disk in [false, true] {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let armed = Arc::new(AtomicBool::new(!full_disk));
                // From `lstat` of `<lock>/held`, and from the unlink of the record.
                let wrong = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
                let mut hooks = fs.hooks.lock().unwrap();
                let (at_held, shown, count) =
                    (held.clone(), Arc::clone(&armed), Arc::clone(&wrong));
                hooks.lstat = Some(Box::new(move |p, _| {
                    (shown.load(Ordering::Acquire) && p == at_held && take(&count[0], 2))
                        .then(|| Err(err_enoent()))
                }));
                if full_disk {
                    let full = Arc::clone(&armed);
                    hooks.rename = Some(Box::new(move |_, _, _| {
                        full.store(true, Ordering::Release);
                        Some(Err(err_enospc()))
                    }));
                    let (at_held, count) = (held.clone(), Arc::clone(&wrong));
                    hooks.unlink = Some(Box::new(move |p, _| {
                        (p.parent() == Some(at_held.as_path()) && take(&count[1], 1))
                            .then(|| Err(err_enoent()))
                    }));
                }
                drop(hooks);
                assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
                assert!(!held.exists());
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
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enospc()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
            assert!(!protocol::held_dir(&lock).exists());
        }),
        ("release-survives-one-wrong-lstat", |lock| {
            let held = protocol::held_dir(&lock);
            for err in [err_enoent, err_enotdir] {
                let failed =
                    release_meets_one_failure_at_each_call(&lock, FaultFs::nfs, |fs, nth| {
                        fail_calls(fs, Call::Lstat, &held, move |n| n == nth, err)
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
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            std::fs::create_dir(&lock).unwrap();
            let lock_c = lock.clone();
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
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::NotADirectory { .. }));
        }),
        ("win-inspect-transient-oserror-and-size-cap", |lock| {
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let tok = plant_lock(&lock, &live.build_owner_identity());
            // 1. Transient Windows delete-pending / sharing-violation error on owner read retries
            // cleanly and returns the valid owner.
            let once_perm = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                if !once_perm.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_eacces()));
                }
                None
            }));
            let insp_ok = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp_ok.kind, InspectionKind::Valid);
            assert_eq!(insp_ok.token(), Some(tok.as_str()));
            // 2. Non-permission transient OSError during owner read when held concurrently
            // vanishes re-lstats cleanly as Absent (not false Invalid/Unexpected).
            let held_vanish = held.clone();
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                let _ = std::fs::remove_dir_all(&held_vanish);
                Some(Err(io::Error::other("transient race")))
            }));
            let insp_gone =
                inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp_gone.kind, InspectionKind::Absent);
            fs.hooks.lock().unwrap().read_regular = None;
            // 3. A record of 4096 bytes is read. One byte more fails closed as Unexpected.
            let tok2 = plant_lock(&lock, &live.build_owner_identity());
            let owner_path = held.join(protocol::owner_filename(&tok2));
            let mut raw = std::fs::read(&owner_path).unwrap();
            for (len, kind) in [
                (4096, InspectionKind::Valid),
                (4097, InspectionKind::Unexpected),
            ] {
                raw.resize(len, b' ');
                std::fs::write(&owner_path, &raw).unwrap();
                let insp =
                    inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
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
            assert!(retire_lock(&lock, lease.token(), None, None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("win-retry-reclaim-monotonicity-and-concurrency", |lock| {
            // History 1: Transient EACCES during retirement retry while successor S replaces lock
            // -> retry re-inspects, returns false, and never evicts successor S.
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let tok1 = plant_lock(&lock, &live.make_dead_owner());
            let once = AtomicBool::new(false);
            let lock_c = lock.clone();
            let held_c = held.clone();
            let live_owner = live.build_owner_identity();
            let succ_slot = Arc::new(Mutex::new(String::new()));
            let succ_slot2 = Arc::clone(&succ_slot);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if !once.swap(true, Ordering::AcqRel) {
                    std::fs::remove_dir_all(&held_c).unwrap();
                    *succ_slot2.lock().unwrap() = plant_lock(&lock_c, &live_owner);
                    return Some(Err(err_eacces()));
                }
                None
            }));
            assert!(!retire_lock(&lock, &tok1, None, None, &fs, &clock).unwrap());
            let succ = succ_slot.lock().unwrap().clone();
            assert!(held.join(protocol::owner_filename(&succ)).is_file());
            fs.hooks.lock().unwrap().rename = None;
            assert!(retire_lock(&lock, &succ, None, None, &fs, &clock).unwrap());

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
            assert!(!held.exists());
            std::mem::forget(lease);
        }),
        ("win-path-alias-retirement-excludes-successor", |lock| {
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let held = protocol::held_dir(&lock);
            let succ = plant_lock(&lock, &live.build_owner_identity());
            assert!(
                !retire_lock(
                    &lock,
                    "20261219T143012Z-000001-oldtoken001",
                    None,
                    None,
                    &fs,
                    &clock
                )
                .unwrap()
            );
            assert!(held.join(protocol::owner_filename(&succ)).is_file());
        }),
        (
            "win-inspect-transient-permission-error-on-owner-record",
            |lock| {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let n = Arc::new(AtomicUsize::new(0));
                let n_c = Arc::clone(&n);
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                    if n_c.fetch_add(1, Ordering::AcqRel) < 2 {
                        return Some(Err(err_eacces()));
                    }
                    None
                }));
                let insp = inspect_lock_path(&lock, true, &[], f64::INFINITY, &fs, &clock).unwrap();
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
            let _tok = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Ok(ReadRegularResult::Invalid))));
            let insp = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Unexpected);

            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Ok(ReadRegularResult::Oversized))));
            let insp2 = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
            assert_eq!(insp2.kind, InspectionKind::Unexpected);

            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let insp3 = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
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
            make_container(&lock);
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
                let held = protocol::held_dir(&lock);
                // 1. Sole successor (healthy and corrupt): release(T1) returns false with 0 reads.
                for corrupt in [false, true] {
                    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                    let tok_t2 = plant_lock(&lock, &live.build_owner_identity());
                    if corrupt {
                        std::fs::write(held.join(protocol::owner_filename(&tok_t2)), b"{corrupt")
                            .unwrap();
                    }
                    let tok_t1 = new_lock_token(&fs, &clock).unwrap();
                    assert!(!retire_lock(&lock, &tok_t1, None, None, &fs, &clock).unwrap());
                    assert_eq!(count_events(&fs, "read_regular:"), 0);
                    assert!(retire_lock(&lock, &tok_t2, None, None, &fs, &clock).unwrap());
                }

                // 2. Damaged own record + transient EINVAL / ENOENT on first retire rename.
                for transient in [err_einval as fn() -> io::Error, err_enoent] {
                    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                    let tok = plant_lock(&lock, &live.build_owner_identity());
                    let owner_path = held.join(protocol::owner_filename(&tok));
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
                    assert!(retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap());
                    assert!(failed_once.load(Ordering::Acquire));
                    assert_eq!(count_events(&fs, &owner_event), 0);
                    assert!(!held.exists());
                }

                // 3. Planted symlink at own owner-<T1>.json fails closed per XF-PUB-03.
                let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let owner_path = held.join(protocol::owner_filename(&tok));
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
                let err = retire_lock(&lock, &tok, None, None, &fs, &clock).unwrap_err();
                assert!(err.to_string().contains("unreadable"), "{err}");
                std::fs::remove_dir_all(&held).unwrap();
            },
        ),
        (
            "unsettled-tokens-rollback-checks-lstat-with-foreign-sibling",
            |lock| {
                let live = FakeLiveness::new();
                let held = protocol::held_dir(&lock);
                for mode in ["foreign_sibling", "listdir_eio"] {
                    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
                    let rename_count = Arc::new(AtomicUsize::new(0));
                    let listdir_calls = Arc::new(AtomicUsize::new(0));
                    let held_r = held.clone();
                    let rename_c = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, inner| {
                        if dst == held_r {
                            let n = rename_c.fetch_add(1, Ordering::AcqRel) + 1;
                            if n == 1 {
                                inner.rename(src, dst).unwrap();
                                if mode == "foreign_sibling" {
                                    std::fs::write(held_r.join("junk.txt"), b"foreign").unwrap();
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
                    let held_l = held.clone();
                    let rename_l = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                        if p == held_l && rename_l.load(Ordering::Acquire) == 1 {
                            return Some(Err(err_enoent()));
                        }
                        None
                    }));
                    let held_d = held.clone();
                    let listdir_c = Arc::clone(&listdir_calls);
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                        if p == held_d {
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
                        assert_eq!(RealFs.listdir(&held).unwrap(), ["junk.txt"]);
                        std::fs::remove_dir_all(&held).unwrap();
                    } else {
                        assert_eq!(listdir_calls.load(Ordering::Acquire), 0);
                        assert!(!held.exists());
                    }
                    let _ = std::fs::remove_dir_all(&lock);
                }
            },
        ),
        ("release-lock-lstat-eio-propagates-and-retries", |lock| {
            let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
            let live = FakeLiveness::new();
            let held = protocol::held_dir(&lock);
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(100), &fs, &live, &clock).unwrap();
            let fail = Arc::new(AtomicBool::new(true));
            let held_c = held.clone();
            let fail_c = Arc::clone(&fail);
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == held_c && fail_c.load(Ordering::Acquire) {
                    return Some(Err(err_eio()));
                }
                None
            }));
            assert!(lease.release_with_ops(&fs, &live, &clock).is_err());
            fail.store(false, Ordering::Release);
            assert!(held.join(protocol::owner_filename(lease.token())).is_file());
            assert!(lease.release_with_ops(&fs, &live, &clock).unwrap());
            assert!(!held.exists());
        }),
        (
            "restage-adopted-unsettled-token-rolls-back-on-finish-abort",
            |lock| {
                let fs = FaultFs::nfs();
                let clock = Arc::new(FakeClock::new());
                let live = FakeLiveness::new();
                let held = protocol::held_dir(&lock);
                let rename_count = Arc::new(AtomicUsize::new(0));
                let estale_owner = Arc::new(Mutex::new(None::<String>));
                let armed = Arc::new(AtomicBool::new(false));
                let panic_fired = Arc::new(AtomicBool::new(false));

                let held_r = held.clone();
                let rename_r = Arc::clone(&rename_count);
                let clock_r = Arc::clone(&clock);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                    if dst == held_r {
                        let n = rename_r.fetch_add(1, Ordering::AcqRel) + 1;
                        if n == 2 {
                            std::fs::remove_dir_all(src).unwrap();
                            clock_r.advance(2.0);
                            return Some(Err(err_enoent()));
                        }
                    }
                    None
                }));

                let held_d = held.clone();
                let rename_d = Arc::clone(&rename_count);
                let armed_d = Arc::clone(&armed);
                fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                    if p == held_d && rename_d.load(Ordering::Acquire) == 2 {
                        armed_d.store(true, Ordering::Release);
                    }
                    None
                }));

                let held_u = held.clone();
                let estale_u = Arc::clone(&estale_owner);
                let armed_u = Arc::clone(&armed);
                let fired_u = Arc::clone(&panic_fired);
                fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                    if p.parent() == Some(held_u.as_path()) {
                        let mut slot = estale_u.lock().unwrap();
                        if slot.is_none() {
                            *slot = p.file_name().map(|n| n.to_string_lossy().into_owned());
                            return Some(Err(err_estale()));
                        }
                    }
                    if p == held_u && armed_u.swap(false, Ordering::AcqRel) {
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
                assert!(!held.exists());
                assert_dir_empty(lock.parent().unwrap());
            },
        ),
        (
            "unsettled-tokens-rollback-skips-inspect-when-lstat-confirms-absent",
            |lock| {
                let live = FakeLiveness::new();
                let root = lock.parent().unwrap();

                // (a) Non-SMB foreign/corrupt <lock>/held (junk.txt) with unsettled T1:
                // zero listdir on held, no false 'may still hold' note.
                {
                    let lock_a = root.join("foreign_unsettled.lock");
                    let held_a = protocol::held_dir(&lock_a);
                    let (fs, clock) = (FaultFs::nfs(), FakeClock::new());
                    let rename_count = Arc::new(AtomicUsize::new(0));
                    let listdir_calls = Arc::new(AtomicUsize::new(0));
                    let held_r = held_a.clone();
                    let rename_c = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                        if dst == held_r {
                            let n = rename_c.fetch_add(1, Ordering::AcqRel) + 1;
                            if n == 1 {
                                std::fs::remove_dir_all(src).unwrap();
                                std::fs::create_dir(&held_r).unwrap();
                                std::fs::write(held_r.join("junk.txt"), b"foreign").unwrap();
                                return Some(Err(err_enoent()));
                            }
                            return Some(Err(err_enospc()));
                        }
                        None
                    }));
                    let held_d = held_a.clone();
                    let listdir_c = Arc::clone(&listdir_calls);
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                        if p == held_d {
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
                    assert_eq!(RealFs.listdir(&held_a).unwrap(), ["junk.txt"]);
                    std::fs::remove_dir_all(&lock_a).unwrap();
                }

                // (b1) Linux SMB regular file at <lock>/held after expired deadline:
                // settles once (~2 s, not 6 s), zero listdir, no false note.
                {
                    let lock_b1 = root.join("smb_file_unsettled.lock");
                    let held_b1 = protocol::held_dir(&lock_b1);
                    let fs = FaultFs::linux_smb();
                    let clock = Arc::new(FakeClock::new());
                    let held_r = held_b1.clone();
                    let clock_r = Arc::clone(&clock);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                        if dst == held_r {
                            std::fs::remove_dir_all(src).unwrap();
                            std::fs::write(&held_r, b"not a dir").unwrap();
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
                    assert!(held_b1.is_file());
                    std::fs::remove_dir_all(&lock_b1).unwrap();
                }

                // (b2) Linux SMB transient cached non-dir hiding committed T1 after expired
                // deadline: fallback resolves once cache clears and retires T1 cleanly.
                {
                    let lock_b2 = root.join("smb_cached_nondir.lock");
                    let held_b2 = protocol::held_dir(&lock_b2);
                    let dummy_file = root.join("smb_dummy_regular.txt");
                    std::fs::write(&dummy_file, b"dummy").unwrap();
                    let dummy_st = RealFs.lstat(&dummy_file).unwrap();
                    let fs = FaultFs::linux_smb();
                    let clock = Arc::new(FakeClock::new());
                    let spoof_until = Arc::new(Mutex::new(None::<f64>));
                    let held_r = held_b2.clone();
                    let clock_r = Arc::clone(&clock);
                    let spoof_r = Arc::clone(&spoof_until);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, inner| {
                        if dst == held_r {
                            inner.rename(src, dst).unwrap();
                            clock_r.advance(2.0);
                            *spoof_r.lock().unwrap() = Some(clock_r.monotonic_s() + 0.5);
                            return Some(Err(err_enoent()));
                        }
                        None
                    }));
                    let held_l = held_b2.clone();
                    let clock_l = Arc::clone(&clock);
                    let spoof_l = Arc::clone(&spoof_until);
                    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                        if p == held_l {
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
                    assert!(!held_b2.exists());
                    std::fs::remove_file(&dummy_file).unwrap();
                }

                // (c) Non-SMB healthy successor T2 with unsettled T1:
                // zero listdir on held and zero read_regular_file on owner-T2.json.
                {
                    let lock_c = root.join("successor_unsettled.lock");
                    let held_c = protocol::held_dir(&lock_c);
                    let (fs, clock) = (FaultFs::nfs(), FakeClock::new());
                    let lease2 = acquire_xflock_with_ops(
                        &lock_c,
                        &opts_fast(100).fsync(false),
                        &fs,
                        &live,
                        &clock,
                    )
                    .unwrap();
                    let owner_t2 = held_c.join(protocol::owner_filename(lease2.token()));
                    let rename_count = Arc::new(AtomicUsize::new(0));
                    let listdir_calls = Arc::new(AtomicUsize::new(0));
                    let read_calls = Arc::new(AtomicUsize::new(0));

                    let held_r = held_c.clone();
                    let rename_c = Arc::clone(&rename_count);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, _| {
                        if dst == held_r {
                            let n = rename_c.fetch_add(1, Ordering::AcqRel) + 1;
                            if n == 1 {
                                std::fs::remove_dir_all(src).unwrap();
                                return Some(Err(err_enoent()));
                            }
                            return Some(Err(err_enospc()));
                        }
                        None
                    }));
                    let held_d = held_c.clone();
                    let listdir_c = Arc::clone(&listdir_calls);
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
                        if p == held_d {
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
                    assert!(!held_c.exists());
                }
            },
        ),
        ("sticky-parent-foreign-owner-refused", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            make_container(&lock);
            let parent = lock.parent().unwrap().to_path_buf();
            let lp = lock.clone();
            *fs.euid_override.lock().unwrap() = Some(1000);
            fs.hooks.lock().unwrap().stat = Some(Box::new(move |p| {
                if p == parent {
                    return Some(Ok(StatInfo {
                        is_dir: true,
                        is_file: false,
                        is_symlink_or_reparse: false,
                        size: 0,
                        mtime_s: 0.0,
                        ctime_s: 0.0,
                        mode: 0o41777,
                        uid: 0,
                    }));
                }
                None
            }));
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, inner| {
                if p == lp {
                    let mut st = inner.lstat(p).ok()?;
                    st.uid = 2000;
                    return Some(Ok(st));
                }
                None
            }));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            assert!(
                matches!(err, LockError::Io { ref source, ref message, .. }
                    if source.kind() == ErrorKind::PermissionDenied
                    && message.contains("sticky world-writable")
                    && !message.contains("umask 002")),
                "expected plain sticky ownership refusal without cross-user hint, got {err:?}"
            );
        }),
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
    let _tok = plant_lock(&lock, &live.build_owner_identity());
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
        protocol::held_dir(&lock)
            .join(protocol::owner_filename(lease.token()))
            .is_file()
    );

    // Restore parent's fork_generation -> parent releases cleanly.
    live.fork_gen.fetch_sub(1, Ordering::AcqRel);
    assert!(lease.release_with_ops(&fs, &live, &clock).unwrap());
    assert!(!protocol::held_dir(&lock).exists());
    std::mem::forget(lease);
}

#[test]
fn native_timeout_zero_no_disk_probe() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("audit_a.lock");
    let _tok = plant_lock(&lock, &live.build_owner_identity());
    assert!(acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).is_err());
    // Zero probe_fs_now retire-* probes on timeout=0!
    assert!(!fs.events().iter().any(|e| e.contains("retire-")));
}

#[test]
fn native_prune_expired_sidecars_caps_work_and_drains() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("cap.lock");
    make_container(&lock);
    for i in 0..80 {
        let f = lock.join(format!("retire-20200101T000000Z-000000-cap{i:04}.json"));
        std::fs::write(&f, b"").unwrap();
    }
    let future = clock.wall_time_s() + 10_000.0;
    let empty = HashSet::new();
    assert!(prune_expired_sidecars(
        &lock,
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    let remaining1 = std::fs::read_dir(&lock).unwrap().count();
    assert_eq!(
        remaining1, 17,
        "first pass must cap at 64 pruned entries (+1 marker)"
    );
    assert!(prune_expired_sidecars(
        &lock,
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    let remaining2 = std::fs::read_dir(&lock).unwrap().count();
    assert_eq!(
        remaining2, 1,
        "second pass drains the remaining 16 leaving only .xflock-f02"
    );
}

/// A huge `<lock>/` of names that xflock ignores does not slow down every acquire.
#[test]
fn native_prune_reads_a_bounded_number_of_names() {
    let limit = MAX_PRUNE_CANDIDATES_PER_ACQUIRE * MAX_PRUNE_SCAN_MULTIPLIER;
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    make_container(&lock);
    for i in 0..2 * limit {
        std::fs::write(lock.join(format!(".nfs{i:08x}")), b"").unwrap();
    }
    let reads = Arc::new(AtomicUsize::new(0));
    let (counter, scanned) = (Arc::clone(&reads), lock.clone());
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
    assert_eq!(std::fs::read_dir(&lock).unwrap().count(), 2 * limit + 1);
}

#[test]
fn native_prune_keeps_sidecars_until_their_retention_ends() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    make_container(&lock);
    let owner = live.build_owner_identity();
    // The stage of a slow acquirer, a stage that is being cleaned up, a retire receipt, and an init file.
    let tokens = [1, 2, 3, 4].map(|n| format!("20261219T143012Z-000001-sidecar{n:05}"));
    let stage = lock.join(format!("stage-{}", tokens[0]));
    let clean = lock.join(format!("clean-{}", tokens[1]));
    let retire = lock.join(format!("retire-{}.json", tokens[2]));
    let init_f = lock.join(format!(".init-{}", tokens[3]));
    for (sidecar, token) in [(&stage, &tokens[0]), (&clean, &tokens[1])] {
        std::fs::create_dir_all(sidecar).unwrap();
        let record = protocol::serialize_owner_record(token, &owner);
        std::fs::write(sidecar.join(protocol::owner_filename(token)), record).unwrap();
    }
    std::fs::write(&retire, b"").unwrap();
    std::fs::write(&init_f, b"").unwrap();
    let written = RealFs.lstat(&retire).unwrap().mtime_s;

    let prune = |now: f64| {
        let excluded = HashSet::new();
        prune_expired_sidecars(&lock, Some(now), &excluded, None, &fs, &clock)
    };
    assert!(!prune(written + 3599.0));
    assert!(stage.is_dir() && clean.is_dir() && retire.is_file() && init_f.is_file());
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
    let token = plant_lock(&lock, &live.make_dead_owner());
    let options = opts_fast(50).reclaim_dead(false);
    let err = acquire_xflock_with_ops(&lock, &options, &fs, &live, &clock).unwrap_err();
    assert!(
        matches!(&err, LockError::Timeout { holder_state: LockHolderState::Dead, holder_token, .. }
            if holder_token.as_ref() == Some(&token)),
        "{err:?}"
    );
    assert!(
        protocol::held_dir(&lock)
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
    make_container(&lock);
    let expired_retire = lock.join("retire-20200101T000000Z-000000-q15exp01.json");
    std::fs::write(&expired_retire, b"").unwrap();

    // 1. timeout=0 skips sidecar pruning completely.
    let lease0 = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    assert!(expired_retire.is_file());
    assert!(retire_lock(&lock, lease0.token(), None, None, &fs, &clock).unwrap());
    std::mem::forget(lease0);

    // 2. timeout > 0 prunes at most once per interval.
    let state = AcquireState::new(lock.clone(), &opts_fast(500), &clock);
    assert!(!maybe_prune_expired_sidecars(&state, &fs, &clock)); // file is fresh against real mtime
    // Immediate second call is throttled (no scan_dir event).
    let scans_before = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert!(!maybe_prune_expired_sidecars(&state, &fs, &clock));
    let scans_after = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert_eq!(scans_before, scans_after);
    clock.advance(SIDECAR_INTERVAL_S + 1.0);
    let _ = maybe_prune_expired_sidecars(&state, &fs, &clock);
    let scans_later = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert_eq!(scans_later, scans_after + 1);

    // 3. Streaming scan advances past >64 unprunable foreign entries without starving expired sidecar!
    for i in 0..80 {
        std::fs::write(lock.join(format!("foreign-{i:04}.tmp")), b"keep").unwrap();
    }
    let future = clock.wall_time_s() + 10_000.0;
    let empty = HashSet::new();
    assert!(prune_expired_sidecars(
        &lock,
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    assert!(
        !expired_retire.exists(),
        "expired sidecar must not be starved by >64 foreign entries"
    );

    // 4. Separate `RealClock::new()` instances share one process-wide monotonic origin, so
    // successive fast acquisitions remain monotonically ordered.
    let lock_real = dir.path().join("q15_real_clock.lock");
    make_container(&lock_real);
    let real_clock_1 = RealClock::new();
    let real_state = AcquireState::new(lock_real.clone(), &opts_fast(500), &real_clock_1);
    let scans_0 = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    let t1 = real_clock_1.monotonic_s();
    let _ = maybe_prune_expired_sidecars(&real_state, &fs, &real_clock_1);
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
    let _ = maybe_prune_expired_sidecars(&real_state, &fs, &real_clock_2);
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
    let held = protocol::held_dir(&lock);

    let lease1 = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
    let rec1 = protocol::parse_owner_record(
        &std::fs::read(held.join(protocol::owner_filename(lease1.token()))).unwrap(),
        Some(lease1.token()),
    )
    .unwrap();
    assert_eq!(rec1.owner.host.as_deref(), Some("worker-01.test"));
    assert!(retire_lock(&lock, lease1.token(), None, None, &fs, &clock).unwrap());
    std::mem::forget(lease1);

    // Simulate VM snapshot restore rotating hostname and machine_id without clearing cache!
    *live.host.lock().unwrap() = String::from("clone-02.test");
    *live.machine_id.lock().unwrap() = Some(String::from("06358b6c00942a1718357409d607daa1"));

    let lease2 = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
    let rec2 = protocol::parse_owner_record(
        &std::fs::read(held.join(protocol::owner_filename(lease2.token()))).unwrap(),
        Some(lease2.token()),
    )
    .unwrap();
    assert_eq!(rec2.owner.host.as_deref(), Some("clone-02.test"));
    assert_eq!(
        rec2.owner.machine_id.as_deref(),
        Some("06358b6c00942a1718357409d607daa1")
    );
    assert!(retire_lock(&lock, lease2.token(), None, None, &fs, &clock).unwrap());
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
    let held = protocol::held_dir(&lock);

    let tok_t1 = plant_lock(&lock, &live.build_owner_identity());
    let mut state = AcquireState::new(lock.clone(), &opts_fast(500), &clock);
    state.token = String::from("20261219T143012Z-999999-zzzzzzzzzzzzzzzzzzzz");
    state.rename_attempted = true;
    state.stage_dir = Some(lock.join("stage-gone"));
    state.unsettled_tokens.push(tok_t1.clone());

    // Exhaust `ROLLBACK_ATTEMPTS` (3) on `state.token` with EIO so `rollback_token(state.token)`
    // returns `(false, Some(note))`, then let `find_unsettled_token` + `rollback_token(T1)` run.
    let eio_calls = AtomicUsize::new(0);
    let held_c = held.clone();
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
        if p == held_c && eio_calls.fetch_add(1, Ordering::AcqRel) < ROLLBACK_ATTEMPTS {
            return Some(Err(err_eio()));
        }
        None
    }));
    let mut err = LockError::io(err_eio());
    rollback_failed_acquire(&state, Some(&mut err), &fs, &clock);
    // Unsettled token `T1` must have been rolled back off disk despite `state.token`'s EIO note!
    assert!(!held.exists(), "unsettled token T1 must not be stranded");
    assert!(
        err.to_string().contains(&state.token),
        "expected primary rollback note preserved in error: {err}"
    );

    // Case 2: when `state.token` returns `(false, None)` and `T1` rollback itself fails, `T1`'s
    // recovery note must also be appended to `err` (not dropped).
    let tok_t2 = plant_lock(&lock, &live.build_owner_identity());
    let mut state2 = AcquireState::new(lock.clone(), &opts_fast(500), &clock);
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
    make_container(lock_path);
    let held = protocol::held_dir(lock_path);
    std::fs::create_dir(&held).unwrap();
    let record = held.join(protocol::owner_filename(RECORD_TOKEN));
    std::fs::write(&record, raw).unwrap();
    record
}

/// The record of a dead owner on this machine, with one member replaced.
fn dead_record(member: &str, value: &str) -> String {
    let fields = [
        ("xflock", "\"f02\""),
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
        ("xflock", "\"F02\""),
        ("xflock", "\"v2\""),
        ("xflock", "\"xflock/f02\""),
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
            dead_record("xflock", "\"f01\""),
            "unsupported lock format: f01",
        ),
        (
            dead_record("xflock", "\"f03\""),
            "unsupported lock format: f03",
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
        let insp = inspect_lock_path(&lock, false, &[], f64::INFINITY, &fs, &clock).unwrap();
        assert_eq!(insp.kind, InspectionKind::Unexpected, "{shown}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw, "{shown}");

        let receipt = lock.join(format!("retire-{RECORD_TOKEN}.json"));
        std::fs::write(&receipt, &raw).unwrap();
        let later = Some(RealFs.lstat(&receipt).unwrap().mtime_s + 10_000.0);
        let none = HashSet::new();
        let pruned = prune_expired_sidecars(&lock, later, &none, None, &fs, &clock);
        assert!(!pruned && receipt.is_file(), "{shown}");

        // Who knows the token can release the lock all the same.
        assert!(release_xflock_with_ops(&lock, RECORD_TOKEN, &fs, &clock).unwrap());
        assert!(!protocol::held_dir(&lock).exists(), "{shown}");
    }
}

#[test]
fn written_record_has_exactly_the_schema_members() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("schema.lock");
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    let raw = std::fs::read(protocol::held_dir(&lock).join(protocol::owner_filename(held.token())))
        .unwrap();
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
    assert_eq!(record["xflock"], "f02");
    assert_eq!(record["token"], held.token());
    assert_eq!(record["pid"], std::process::id());
    assert!(held.release().unwrap());
}

#[test]
fn owner_file_without_a_generated_token_is_unexpected() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    make_container(&lock);
    let held = protocol::held_dir(&lock);
    std::fs::create_dir(&held).unwrap();
    let entry = held.join("owner-abc_DEF-123.json");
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
}

#[test]
fn unusable_lock_names_are_rejected_before_any_file_system_call() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let too_long = "x".repeat(129);
    let names: [std::ffi::OsString; 16] = [
        &too_long,
        "my index.lock",
        "host:port.lock",
        "\u{e9}.lock",
        "index.lock\n",
        ".",
        "..",
        "...",
        ".foo.",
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
        ".locktmp",
        "foo.locktmp",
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

    let dot_lock = dir.path().join(".app.lock");
    let held = acquire_xflock(&dot_lock, &opts_fast(0)).unwrap();
    assert!(dot_lock.join(".xflock-f02").is_file());
    assert!(
        protocol::held_dir(&dot_lock)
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
    assert!(!protocol::held_dir(&dot_lock).exists());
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
    plant_lock(&lock, &dead);
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    assert!(held.release().unwrap());

    // A live PID without a recorded start time is never reclaimed.
    let alive = OwnerIdentity { start: None, ..own };
    let token = plant_lock(&lock, &alive);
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
    let arm: [fn(&mut FaultHooks, PathBuf); 2] = [
        |hooks, held_c| {
            hooks.rename = Some(Box::new(move |stage, dst, _| {
                if dst == held_c {
                    std::fs::remove_dir_all(stage).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
        },
        |hooks, _| {
            hooks.mkdir = Some(Box::new(|path, _, _| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with("stage-").then(|| Err(err_enoent()))
            }));
        },
    ];
    for arm in arm {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("x.lock");
        make_container(&lock);
        let fs = FaultFs::new(PlatformOs::Linux);
        {
            let mut hooks = fs.hooks.lock().unwrap();
            arm(&mut hooks, protocol::held_dir(&lock));
            hooks.stat = Some(Box::new(move |_| Some(Err(err_eio()))));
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
        protocol::held_dir(&lock)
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
    fail_calls(
        &fs,
        Call::Rename,
        &protocol::held_dir(&lock),
        |_| true,
        err_enospc,
    );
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
                let held = protocol::held_dir(lock);
                std::fs::remove_dir_all(&held).unwrap();
                std::fs::write(&held, b"").unwrap();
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
            |_, lock| std::fs::write(protocol::held_dir(lock).join("foreign"), b"").unwrap(),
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
            owner_file = protocol::held_dir(&lock).join(protocol::owner_filename(held.token()));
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
            std::fs::remove_dir_all(&lock).unwrap();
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
    plant_lock(&lock, &live.build_owner_identity());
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
    assert!(lock.is_dir());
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
        // The write of the owner record finds that another process has put a symlink in its way.
        fs.hooks.lock().unwrap().write_exclusive = Some(Box::new(move |record, _, _, _, _| {
            if !record
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("owner-"))
            {
                return None;
            }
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
        assert!(!protocol::held_dir(&lock).exists());
    }
}

#[test]
fn foreign_entries_leftover_marks_handle_released() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let held_path = protocol::held_dir(&lock);
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &RealLiveness, &clock).unwrap();
    let owner_file = held_path.join(protocol::owner_filename(held.token()));
    let record = std::fs::read(&owner_file).unwrap();
    let foreign = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];
    for name in foreign.iter().rev() {
        std::fs::write(held_path.join(name), b"").unwrap();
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
        (false, |e| e.starts_with("write:") && e.contains("owner-")),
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
    make_container(&lock);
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
        protocol::held_dir(&lock)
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
    make_container(&smb_lock);
    std::fs::create_dir(protocol::held_dir(&smb_lock)).unwrap();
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
    let _churn_tok = plant_lock(&churn_lock, &live.build_owner_identity());
    let fs_churn = FaultFs::nfs();
    fs_churn.hooks.lock().unwrap().read_regular = Some(Box::new(|_, _, _| Some(Err(err_estale()))));
    let info_churn = inspect_xflock_with_ops(&churn_lock, &fs_churn, &live, &clock).unwrap();
    assert_eq!(info_churn.status, LockStatus::Contended);
    assert_eq!(info_churn.holder_state, None);
    assert!(protocol::held_dir(&churn_lock).is_dir());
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
    let d9_held = protocol::held_dir(&d9_lock);
    let d9_tok = plant_lock(&d9_lock, &live.make_dead_owner());
    let d9_owner_file = d9_held.join(protocol::owner_filename(&d9_tok));
    let fs_d9 = FaultFs::new(PlatformOs::Linux);
    let live_d9 = FakeLiveness::new();
    let probe_count = Arc::new(AtomicUsize::new(0));
    let probe_count_hook = Arc::clone(&probe_count);
    live_d9.set_probe(move |_, _, _| {
        probe_count_hook.fetch_add(1, Ordering::AcqRel);
        Some(false)
    });
    let probe_count_lstat = Arc::clone(&probe_count);
    let d9_held_c = d9_held;
    let d9_owner_c = d9_owner_file;
    fs_d9.hooks.lock().unwrap().lstat = Some(Box::new(move |at, _| {
        if probe_count_lstat.load(Ordering::Acquire) > 0 && (at == d9_owner_c || at == d9_held_c) {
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

// ---- v0.3 `f02` Container, Option 3B Linux SMB, Sticky Parent, `xf-72ji`, and `xf-t0vl` Tests ----

#[test]
fn f02_sticky_parent_ownership_refusal_xf_pub_08() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("sticky.lock");
    make_container(&lock);

    let fs = FaultFs::new(PlatformOs::Linux);
    *fs.euid_override.lock().unwrap() = Some(1000);
    let parent = dir.path().to_path_buf();
    let lock_c = lock.clone();
    fs.hooks.lock().unwrap().stat = Some(Box::new(move |p| {
        if p == parent {
            return Some(Ok(StatInfo {
                is_dir: true,
                is_file: false,
                is_symlink_or_reparse: false,
                size: 0,
                mtime_s: 0.0,
                ctime_s: 0.0,
                mode: 0o041_777,
                uid: 0,
            }));
        }
        None
    }));
    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
        if p == lock_c {
            let mut st = real.lstat(p).ok()?;
            st.uid = 2000;
            return Some(Ok(st));
        }
        None
    }));

    let err = acquire_xflock_with_ops(
        &lock,
        &opts_fast(0),
        &fs,
        &FakeLiveness::new(),
        &FakeClock::new(),
    )
    .unwrap_err();
    assert!(
        matches!(&err, LockError::Io { source, .. } if source.kind() == ErrorKind::PermissionDenied),
        "{err:?}"
    );
    let msg = err.to_string();
    assert!(msg.contains("sticky world-writable"), "{msg}");
    assert!(
        !msg.contains("same user"),
        "sticky ownership error must not append CROSS_USER_HINT: {msg}"
    );
}

#[test]
fn f02_linux_smb_option_3b_zero_listdir_across_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("smb_3b.lock");
    let fs = FaultFs::linux_smb();
    let live = FakeLiveness::new();
    let clock = FakeClock::new();

    // Fresh container init, acquire, post-commit prune (skipped on SMB), inspect (unlisted), release.
    let held = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
    assert!(lock.join(MARKER_FILE_NAME).is_file());
    let info = inspect_xflock_with_ops(&lock, &fs, &live, &clock).unwrap();
    assert_eq!(info.status, LockStatus::Unlisted);
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert!(!protocol::held_dir(&lock).exists());
    // Zero listdir or scan events on the container or held dir!
    assert!(!fs.events().iter().any(|e| {
        (e.starts_with("listdir:") || e.starts_with("scan:"))
            && e.contains(&lock.display().to_string())
    }));
}

#[test]
fn f02_persisted_retire_attempt_id_recovers_after_lost_reply_retry() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("xf72ji.lock");
    let fs = FaultFs::nfs();
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();

    // First release: rename actually runs on disk, but reports EIO AND receipt reads fail with EIO
    // so the first release call returns Err(Io), leaving the persisted attempt_id on `XfLock`.
    let container = lock.clone();
    let first_rename = AtomicBool::new(false);
    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
        if !first_rename.swap(true, Ordering::AcqRel) {
            real.rename(src, dst).unwrap();
            return Some(Err(err_eio()));
        }
        None
    }));
    fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
        if p.parent() == Some(container.as_path()) {
            return Some(Err(err_eio()));
        }
        None
    }));
    assert!(held.release_with_ops(&fs, &live, &clock).is_err());
    assert!(!held.is_released());

    // Second release (network healed): reuses the persisted attempt_id, finds the receipt on disk,
    // finalizes `<lock>/held`, unlinks the receipt, and returns Ok(true) instead of Ok(false)!
    *fs.hooks.lock().unwrap() = FaultHooks::default();
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert!(held.is_released());
    assert_dir_empty(dir.path());
}

#[test]
fn f02_linux_nfsv4_eremoteio_retries_retire_rename_past_local_cap() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("xft0vl.lock");
    let fs = FaultFs::nfs();
    let live = FakeLiveness::new();
    let clock = Arc::new(FakeClock::new());
    let tok = plant_lock(&lock, &live.build_owner_identity());

    // Slow RPC advances clock by 5.0 s (> 1.0 s local cap) and returns EREMOTEIO twice before succeeding.
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_r = Arc::clone(&calls);
    let clock_r = Arc::clone(&clock);
    fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
        let n = calls_r.fetch_add(1, Ordering::AcqRel);
        if n < 2 {
            clock_r.advance(5.0);
            return Some(Err(err_eremoteio()));
        }
        None
    }));
    assert!(retire_lock(&lock, &tok, None, None, &fs, clock.as_ref()).unwrap());
    assert_eq!(calls.load(Ordering::Acquire), 3);
    assert_dir_empty(dir.path());

    // With an explicit expired retry_deadline, EREMOTEIO stops immediately instead of retrying.
    let tok2 = plant_lock(&lock, &live.build_owner_identity());
    let deadline_calls = Arc::new(AtomicUsize::new(0));
    let deadline_calls_hook = Arc::clone(&deadline_calls);
    let deadline_clock = Arc::new(FakeClock::new());
    let deadline_clock_hook = Arc::clone(&deadline_clock);
    fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
        deadline_calls_hook.fetch_add(1, Ordering::AcqRel);
        deadline_clock_hook.advance(5.0);
        Some(Err(err_eremoteio()))
    }));
    let dl = deadline_clock.monotonic_s() + 1.0;
    assert!(retire_lock(&lock, &tok2, Some(dl), None, &fs, deadline_clock.as_ref()).is_err());
    assert_eq!(deadline_calls.load(Ordering::Acquire), 1);
}

#[test]
fn f02_release_succeeds_even_if_marker_removed() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("nomarker.lock");
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    std::fs::remove_file(protocol::marker_file(&lock)).unwrap();
    assert!(held.release().unwrap());
    assert!(!protocol::held_dir(&lock).exists());
}

#[test]
fn f02_clean_xflock_refuses_non_empty_and_legacy_f01_and_cleans_idle() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("clean_me.lock");

    // Absent -> Ok(false).
    assert!(!clean_xflock(&lock).unwrap());

    // Held -> InvalidContainer(NotEmpty) and marker stays untouched.
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    let err = clean_xflock(&lock).unwrap_err();
    assert!(
        matches!(
            &err,
            LockError::InvalidContainer {
                reason: ContainerInvalidReason::NotEmpty,
                entries,
                ..
            } if entries == &["held"]
        ),
        "{err:?}"
    );
    assert!(protocol::marker_file(&lock).is_file());
    assert!(held.release().unwrap());

    // Foreign file alongside marker -> InvalidContainer(NotEmpty) and marker stays untouched.
    std::fs::write(lock.join(".DS_Store"), b"junk").unwrap();
    assert!(matches!(
        clean_xflock(&lock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotEmpty,
            ..
        })
    ));
    assert!(protocol::marker_file(&lock).is_file());
    std::fs::remove_file(lock.join(".DS_Store")).unwrap();

    // Idle -> Ok(true) and directory gone.
    assert!(clean_xflock(&lock).unwrap());
    assert!(!lock.exists());
}

#[test]
fn f02_container_init_races_anomalies_and_clean_edges() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();

    // 1. Legacy f01 container (`owner-<tok>.json` directly under `<lock>/`) refused by
    //    acquire, inspect, and clean with `LegacyF01Lock` + `record_token`.
    let f01 = dir.path().join("legacy_f01.lock");
    std::fs::create_dir(&f01).unwrap();
    let f01_tok = "20261229T000000Z-000001-legacyf01tok";
    std::fs::write(f01.join(protocol::owner_filename(f01_tok)), b"{}\n").unwrap();
    assert!(matches!(
        acquire_xflock_with_ops(&f01, &opts_fast(0), &fs, &live, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::LegacyF01Lock,
            record_token: Some(ref t),
            ..
        }) if t == f01_tok
    ));
    let f01_info = inspect_xflock_with_ops(&f01, &fs, &live, &clock).unwrap();
    assert_eq!(f01_info.status, LockStatus::Invalid);
    assert_eq!(
        f01_info.invalid_reason,
        Some(LockInvalidReason::LegacyF01Lock)
    );
    assert_eq!(f01_info.record_token.as_deref(), Some(f01_tok));
    assert!(matches!(
        clean_xflock_with_ops(&f01, &fs, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::LegacyF01Lock,
            record_token: Some(ref t),
            ..
        }) if t == f01_tok
    ));

    // 2. Non-empty foreign directory (>10 entries truncation) refused by acquire, inspect, and clean.
    let foreign = dir.path().join("foreign_dir.lock");
    std::fs::create_dir(&foreign).unwrap();
    for i in 0..12 {
        std::fs::write(foreign.join(format!("item-{i:02}.txt")), b"x").unwrap();
    }
    let acq_err = acquire_xflock_with_ops(&foreign, &opts_fast(0), &fs, &live, &clock).unwrap_err();
    assert!(matches!(
        acq_err,
        LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        }
    ));
    assert!(acq_err.to_string().contains("(+2 more)"));
    let foreign_info = inspect_xflock_with_ops(&foreign, &fs, &live, &clock).unwrap();
    assert_eq!(foreign_info.status, LockStatus::Invalid);
    assert_eq!(
        foreign_info.invalid_reason,
        Some(LockInvalidReason::NotALock)
    );
    assert!(matches!(
        clean_xflock_with_ops(&foreign, &fs, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        })
    ));

    // 3. Unmarked empty dir inspects as Unlocked, refused by clean_xflock as NotALock,
    //    and initializes cleanly on acquire (even alongside a concurrent 0-byte `.init-*`).
    let unmarked = dir.path().join("unmarked.lock");
    std::fs::create_dir(&unmarked).unwrap();
    assert_eq!(
        inspect_xflock_with_ops(&unmarked, &fs, &live, &clock)
            .unwrap()
            .status,
        LockStatus::Unlocked
    );
    assert!(matches!(
        clean_xflock_with_ops(&unmarked, &fs, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        })
    ));
    // Non-empty `.init-*` is treated as foreign and refused.
    let bad_init = unmarked.join(".init-20261229T000000Z-000001-nonempty1");
    std::fs::write(&bad_init, b"junk").unwrap();
    assert!(matches!(
        acquire_xflock_with_ops(&unmarked, &opts_fast(0), &fs, &live, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        })
    ));
    assert_eq!(
        inspect_xflock_with_ops(&unmarked, &fs, &live, &clock)
            .unwrap()
            .status,
        LockStatus::Invalid
    );
    std::fs::remove_file(&bad_init).unwrap();

    // 0-byte `.init-*` allows racing peer to complete init, and inspects as Unlocked.
    let peer_init = unmarked.join(".init-20261229T000000Z-000001-peerinit1");
    std::fs::write(&peer_init, b"").unwrap();
    assert_eq!(
        inspect_xflock_with_ops(&unmarked, &fs, &live, &clock)
            .unwrap()
            .status,
        LockStatus::Unlocked
    );
    let lease = acquire_xflock_with_ops(&unmarked, &opts_fast(500), &fs, &live, &clock).unwrap();
    assert!(protocol::marker_file(&unmarked).is_file());
    assert!(lease.release_with_ops(&fs, &live, &clock).unwrap());

    // 4. Non-regular `.xflock-f02` (directory) and non-directory `<lock>/held` (file) + file `<lock>`.
    let dir_marker = dir.path().join("dir_marker.lock");
    std::fs::create_dir_all(protocol::marker_file(&dir_marker)).unwrap();
    assert!(matches!(
        acquire_xflock_with_ops(&dir_marker, &opts_fast(0), &fs, &live, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        })
    ));
    let dm_info = inspect_xflock_with_ops(&dir_marker, &fs, &live, &clock).unwrap();
    assert_eq!(dm_info.status, LockStatus::Invalid);
    assert_eq!(dm_info.invalid_reason, Some(LockInvalidReason::NotALock));

    let file_held = dir.path().join("file_held.lock");
    make_container(&file_held);
    std::fs::write(protocol::held_dir(&file_held), b"not-a-dir").unwrap();
    let fh_info = inspect_xflock_with_ops(&file_held, &fs, &live, &clock).unwrap();
    assert_eq!(fh_info.status, LockStatus::Invalid);
    assert_eq!(fh_info.invalid_reason, Some(LockInvalidReason::NotALock));
    assert_eq!(fh_info.foreign_entries, vec!["held"]);

    let file_lock = dir.path().join("file_lock.lock");
    std::fs::write(&file_lock, b"x").unwrap();
    assert!(matches!(
        clean_xflock_with_ops(&file_lock, &fs, &clock),
        Err(LockError::NotADirectory { .. })
    ));
    assert!(matches!(
        inspect_xflock_with_ops(&file_lock, &fs, &live, &clock),
        Err(LockError::NotADirectory { .. })
    ));

    // 5. Symlink checks on Unix: symlink `.xflock-f02`, symlink `<lock>/held`, symlink `<lock>`.
    #[cfg(unix)]
    {
        let decoy = dir.path().join("decoy");
        std::fs::write(&decoy, b"").unwrap();
        let sym_marker = dir.path().join("sym_marker.lock");
        std::fs::create_dir(&sym_marker).unwrap();
        std::os::unix::fs::symlink(&decoy, protocol::marker_file(&sym_marker)).unwrap();
        assert!(matches!(
            acquire_xflock_with_ops(&sym_marker, &opts_fast(0), &fs, &live, &clock),
            Err(LockError::InvalidContainer {
                reason: ContainerInvalidReason::NotALock,
                ..
            })
        ));
        assert_eq!(
            inspect_xflock_with_ops(&sym_marker, &fs, &live, &clock)
                .unwrap()
                .status,
            LockStatus::Invalid
        );

        let sym_held = dir.path().join("sym_held.lock");
        make_container(&sym_held);
        std::os::unix::fs::symlink(&decoy, protocol::held_dir(&sym_held)).unwrap();
        let sh_info = inspect_xflock_with_ops(&sym_held, &fs, &live, &clock).unwrap();
        assert_eq!(sh_info.status, LockStatus::Invalid);
        assert_eq!(sh_info.foreign_entries, vec!["held"]);

        let sym_lock = dir.path().join("sym_lock.lock");
        std::os::unix::fs::symlink(&dir_marker, &sym_lock).unwrap();
        assert!(matches!(
            inspect_xflock_with_ops(&sym_lock, &fs, &live, &clock),
            Err(LockError::NotADirectory { .. })
        ));
        assert!(matches!(
            clean_xflock_with_ops(&sym_lock, &fs, &clock),
            Err(LockError::NotADirectory { .. })
        ));
    }

    // 6. clean_xflock edges: >10 leftovers truncation, EACCES hint, vanished marker race, ENOENT unlink/rmdir races.
    let clean_many = dir.path().join("clean_many.lock");
    make_container(&clean_many);
    for i in 0..12 {
        std::fs::write(clean_many.join(format!("extra-{i:02}")), b"").unwrap();
    }
    let many_err = clean_xflock_with_ops(&clean_many, &fs, &clock).unwrap_err();
    assert!(matches!(
        many_err,
        LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotEmpty,
            ..
        }
    ));
    assert!(many_err.to_string().contains("(+2 more)"));

    let clean_perm = dir.path().join("clean_perm.lock");
    make_container(&clean_perm);
    let marker_perm = protocol::marker_file(&clean_perm);
    fs.hooks.lock().unwrap().unlink = Some(Box::new(move |p, _| {
        if p == marker_perm {
            return Some(Err(io::Error::from(ErrorKind::PermissionDenied)));
        }
        None
    }));
    let perm_err = clean_xflock_with_ops(&clean_perm, &fs, &clock).unwrap_err();
    assert!(
        perm_err.to_string().contains("cannot clean lock"),
        "{perm_err}"
    );
    *fs.hooks.lock().unwrap() = FaultHooks::default();

    let clean_vanished = clean_perm.clone();
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
        if p == clean_vanished {
            return Some(Ok(vec![String::from("stray")]));
        }
        None
    }));
    assert!(matches!(
        clean_xflock_with_ops(&clean_perm, &fs, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        })
    ));
    *fs.hooks.lock().unwrap() = FaultHooks::default();

    let clean_race_m = protocol::marker_file(&clean_perm);
    let clean_race_d = clean_perm.clone();
    fs.hooks.lock().unwrap().unlink = Some(Box::new(move |p, _| {
        if p == clean_race_m {
            return Some(Err(io::Error::from(ErrorKind::NotFound)));
        }
        None
    }));
    fs.hooks.lock().unwrap().rmdir = Some(Box::new(move |p, _| {
        if p == clean_race_d {
            return Some(Err(io::Error::from(ErrorKind::NotFound)));
        }
        None
    }));
    assert!(clean_xflock_with_ops(&clean_perm, &fs, &clock).unwrap());
    *fs.hooks.lock().unwrap() = FaultHooks::default();

    // 7. Concurrent init races: listdir ENOENT retry, peer creating marker during init,
    //    and Windows AlreadyExists on .init -> .xflock-f02 rename.
    let init_race = dir.path().join("init_race.lock");
    std::fs::create_dir(&init_race).unwrap();
    let ir_path = init_race.clone();
    let ir_calls = Arc::new(AtomicUsize::new(0));
    let ir_calls_h = Arc::clone(&ir_calls);
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
        if p == ir_path {
            let n = ir_calls_h.fetch_add(1, Ordering::AcqRel);
            if n == 0 {
                return Some(Err(io::Error::from(ErrorKind::NotFound)));
            }
            if n == 1 {
                std::fs::write(protocol::marker_file(&ir_path), b"").unwrap();
            }
        }
        None
    }));
    let ir_held = acquire_xflock_with_ops(&init_race, &opts_fast(500), &fs, &live, &clock).unwrap();
    assert!(ir_held.release_with_ops(&fs, &live, &clock).unwrap());
    *fs.hooks.lock().unwrap() = FaultHooks::default();

    let win_fs = FaultFs::new(PlatformOs::Win32);
    let win_lock = dir.path().join("win_init.lock");
    std::fs::create_dir(&win_lock).unwrap();
    let win_marker = protocol::marker_file(&win_lock);
    let win_injected = AtomicBool::new(false);
    win_fs.hooks.lock().unwrap().rename = Some(Box::new(move |_src, dst, _real| {
        if dst == win_marker && !win_injected.swap(true, Ordering::AcqRel) {
            std::fs::write(dst, b"").unwrap();
            return Some(Err(io::Error::from(ErrorKind::AlreadyExists)));
        }
        None
    }));
    let win_held =
        acquire_xflock_with_ops(&win_lock, &opts_fast(500), &win_fs, &live, &clock).unwrap();
    assert!(win_held.release_with_ops(&win_fs, &live, &clock).unwrap());

    // 8. Linux SMB: unmarked container inspects as Unlisted; lstat ENOTDIR on marker retries;
    //    fast-init handles AlreadyExists + vanishing marker.
    let smb_fs = FaultFs::linux_smb();
    let smb_unmarked = dir.path().join("smb_unmarked.lock");
    std::fs::create_dir(&smb_unmarked).unwrap();
    assert_eq!(
        inspect_xflock_with_ops(&smb_unmarked, &smb_fs, &live, &clock)
            .unwrap()
            .status,
        LockStatus::Unlisted
    );
    let smb_fast = dir.path().join("smb_fast.lock");
    make_container(&smb_fast);
    let smb_marker = protocol::marker_file(&smb_fast);
    let smb_lstats = Arc::new(AtomicUsize::new(0));
    let smb_lstats_h = Arc::clone(&smb_lstats);
    smb_fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
        if p == smb_marker && smb_lstats_h.fetch_add(1, Ordering::AcqRel) == 0 {
            return Some(Err(err_enotdir()));
        }
        None
    }));
    let sh = acquire_xflock_with_ops(&smb_fast, &opts_fast(500), &smb_fs, &live, &clock).unwrap();
    assert!(smb_lstats.load(Ordering::Acquire) >= 2);
    assert!(sh.release_with_ops(&smb_fs, &live, &clock).unwrap());
}

#[test]
fn f02_inspect_xflock_churn_estale_and_owner_edge_cases() {
    let dir = tempfile::tempdir().unwrap();
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();

    // 1. Absent lock with missing parent vs existing parent.
    let absent_deep = dir.path().join("no_such_parent").join("x.lock");
    let deep_info = inspect_xflock_with_ops(&absent_deep, &fs, &live, &clock).unwrap();
    assert_eq!(deep_info.status, LockStatus::Unlocked);
    assert!(deep_info.detail.as_deref().unwrap_or("").contains("parent"));

    // 2. Marked container with ESTALE churn on `<lock>`, `.xflock-f02`, `held`, and `listdir(held)`.
    let churn = dir.path().join("churn.lock");
    make_container(&churn);
    let churn_held = protocol::held_dir(&churn);
    std::fs::create_dir(&churn_held).unwrap();
    for target in [
        churn.clone(),
        protocol::marker_file(&churn),
        churn_held.clone(),
    ] {
        let t = target.clone();
        fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
            if p == t {
                return Some(Err(err_estale()));
            }
            None
        }));
        assert_eq!(
            inspect_xflock_with_ops(&churn, &fs, &live, &clock)
                .unwrap()
                .status,
            LockStatus::Contended
        );
        *fs.hooks.lock().unwrap() = FaultHooks::default();
    }
    let ch_gone = churn_held.clone();
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
        if p == ch_gone {
            return Some(Err(io::Error::from(ErrorKind::NotFound)));
        }
        None
    }));
    assert_eq!(
        inspect_xflock_with_ops(&churn, &fs, &live, &clock)
            .unwrap()
            .status,
        LockStatus::Unlocked
    );
    let ch_stale = churn_held.clone();
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
        if p == ch_stale {
            return Some(Err(err_estale()));
        }
        None
    }));
    assert_eq!(
        inspect_xflock_with_ops(&churn, &fs, &live, &clock)
            .unwrap()
            .status,
        LockStatus::Contended
    );
    *fs.hooks.lock().unwrap() = FaultHooks::default();

    // 3. `held/` containing foreign entries only, multiple owners, legacy f01 record inside held,
    //    malformed JSON, mismatched token, and remote unknown / dead owners.
    let edge = dir.path().join("edge.lock");
    make_container(&edge);
    let edge_held = protocol::held_dir(&edge);
    std::fs::create_dir(&edge_held).unwrap();
    // Empty `held/` -> Empty (mid-release / mid-commit).
    assert_eq!(
        inspect_xflock_with_ops(&edge, &fs, &live, &clock)
            .unwrap()
            .status,
        LockStatus::Empty
    );

    // Foreign-only entries inside `held/` (>64 to exercise truncation note).
    for i in 0..68 {
        std::fs::write(edge_held.join(format!("junk-{i:02}")), b"x").unwrap();
    }
    let foreign_only_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(foreign_only_info.status, LockStatus::Invalid);
    assert_eq!(
        foreign_only_info.invalid_reason,
        Some(LockInvalidReason::NotALock)
    );
    assert!(
        foreign_only_info
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("showing")
    );

    // Multiple owner files -> MultipleOwners.
    let t1 = "20261229T000000Z-000001-multi000001";
    let t2 = "20261229T000000Z-000002-multi000002";
    std::fs::write(edge_held.join(protocol::owner_filename(t1)), b"{}\n").unwrap();
    std::fs::write(edge_held.join(protocol::owner_filename(t2)), b"{}\n").unwrap();
    let m_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(m_info.status, LockStatus::Invalid);
    assert_eq!(
        m_info.invalid_reason,
        Some(LockInvalidReason::MultipleOwners)
    );

    // Clean held, then test legacy f01 record inside `held/` -> UnsupportedFormat.
    std::fs::remove_dir_all(&edge_held).unwrap();
    std::fs::create_dir(&edge_held).unwrap();
    let f01_body = format!(
        r#"{{"xflock":"f01","token":"{t1}","host":"h","pid":1,"machine_id":null,"boot_id":null,"pidns":null,"timens":null,"start":null}}"#
    );
    std::fs::write(edge_held.join(protocol::owner_filename(t1)), f01_body).unwrap();
    let uf_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(uf_info.status, LockStatus::Invalid);
    assert_eq!(
        uf_info.invalid_reason,
        Some(LockInvalidReason::UnsupportedFormat)
    );

    // Malformed JSON -> UnreadableRecord.
    std::fs::write(edge_held.join(protocol::owner_filename(t1)), b"not-json").unwrap();
    let mal_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(mal_info.status, LockStatus::Invalid);
    assert_eq!(
        mal_info.invalid_reason,
        Some(LockInvalidReason::UnreadableRecord)
    );

    // Non-regular owner entry (directory) -> UnreadableRecord.
    std::fs::remove_file(edge_held.join(protocol::owner_filename(t1))).unwrap();
    std::fs::create_dir(edge_held.join(protocol::owner_filename(t1))).unwrap();
    let nr_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(nr_info.status, LockStatus::Invalid);
    assert_eq!(
        nr_info.invalid_reason,
        Some(LockInvalidReason::UnreadableRecord)
    );
    std::fs::remove_dir(edge_held.join(protocol::owner_filename(t1))).unwrap();

    // Dead owner -> Locked with LockOwnerLiveness::Dead.
    let dead_tok = plant_lock(&edge, &live.make_dead_owner());
    let d_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(d_info.status, LockStatus::Locked);
    assert_eq!(d_info.holder_state, Some(LockOwnerLiveness::Dead));
    assert_eq!(d_info.token(), Some(dead_tok.as_str()));

    // Valid owner + foreign sibling -> Invalid(ForeignEntries) with owner still parsed.
    std::fs::write(edge_held.join(".DS_Store"), b"junk").unwrap();
    let foreign_owner_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(foreign_owner_info.status, LockStatus::Invalid);
    assert_eq!(
        foreign_owner_info.invalid_reason,
        Some(LockInvalidReason::ForeignEntries)
    );
    assert_eq!(foreign_owner_info.foreign_entries, vec![".DS_Store"]);

    // Unknown remote owner -> Locked with LockOwnerLiveness::Unknown.
    std::fs::remove_dir_all(&edge_held).unwrap();
    let mut remote_owner = live.build_owner_identity();
    remote_owner.host = Some(String::from("other-host.example"));
    let _rem_tok = plant_lock(&edge, &remote_owner);
    let r_info = inspect_xflock_with_ops(&edge, &fs, &live, &clock).unwrap();
    assert_eq!(r_info.status, LockStatus::Locked);
    assert_eq!(r_info.holder_state, Some(LockOwnerLiveness::Unknown));
}

#[test]
fn h1_estale_and_m1_windows_prune_anchor_recover_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let live = FakeLiveness::new();
    let clock = FakeClock::new();

    // 1. ESTALE on lstat(<lock>) and lstat(<lock>/.xflock-f02) during acquire recovers.
    let lock = dir.path().join("h1_estale.lock");
    make_container(&lock);
    for target in [lock.clone(), protocol::marker_file(&lock)] {
        let fs = FaultFs::new(PlatformOs::Linux);
        let injected = Arc::new(AtomicBool::new(false));
        let t = target.clone();
        let inj = Arc::clone(&injected);
        fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
            if p == t && !inj.swap(true, Ordering::AcqRel) {
                return Some(Err(err_estale()));
            }
            None
        }));
        let h = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
        assert!(injected.load(Ordering::Acquire));
        assert!(h.release_with_ops(&fs, &live, &clock).unwrap());
    }

    // 2. ESTALE on write_exclusive_file(.init-*) recovers cleanly.
    let init_lock = dir.path().join("h1_init.lock");
    let init_fs = FaultFs::new(PlatformOs::Linux);
    let init_injected = Arc::new(AtomicBool::new(false));
    let i_flag = Arc::clone(&init_injected);
    init_fs.hooks.lock().unwrap().write_exclusive = Some(Box::new(move |p, _, _, _, _| {
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".init-"))
            && !i_flag.swap(true, Ordering::AcqRel)
        {
            return Some(Err(err_estale()));
        }
        None
    }));
    let ih = acquire_xflock_with_ops(&init_lock, &opts_fast(500), &init_fs, &live, &clock).unwrap();
    assert!(init_injected.load(Ordering::Acquire));
    assert!(ih.release_with_ops(&init_fs, &live, &clock).unwrap());

    // 3. M1: Windows maybe_prune_expired_sidecars ignores client-clock owner mtime (+2h ahead)
    //    and lazily probes the filesystem clock instead of pruning a fresh peer stage.
    let win_lock = dir.path().join("m1_win_prune.lock");
    make_container(&win_lock);
    let peer_tok = "20261229T000000Z-000000-peerstage123456";
    let peer_stage = win_lock.join(format!("stage-{peer_tok}"));
    std::fs::create_dir(&peer_stage).unwrap();
    std::fs::write(peer_stage.join(protocol::owner_filename(peer_tok)), b"{}").unwrap();
    let win_fs = FaultFs::new(PlatformOs::Win32);
    let fake_future_mtime = 4_000_000_000.0;
    win_fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, inner| {
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("owner-"))
        {
            let mut st = inner.lstat(p).ok()?;
            st.mtime_s = fake_future_mtime;
            return Some(Ok(st));
        }
        None
    }));
    // Clear throttle and run acquire with timeout > 0 so maybe_prune_expired_sidecars runs.
    LAST_PRUNE_MONO.get().map.lock().unwrap().clear();
    let wh = acquire_xflock_with_ops(&win_lock, &opts_fast(500), &win_fs, &live, &clock).unwrap();
    assert!(
        peer_stage.exists(),
        "Windows client-clock owner mtime must not prematurely prune a fresh peer stage"
    );
    assert!(wh.release_with_ops(&win_fs, &live, &clock).unwrap());
}

#[test]
fn f02_review_fixes_a3_s1_a10_s2_s6_and_second_listdir_race() {
    struct UnknownMountFs(FaultFs);
    impl FsOps for UnknownMountFs {
        fn platform_os(&self) -> PlatformOs {
            self.0.platform_os()
        }
        fn lstat(&self, p: &Path) -> io::Result<StatInfo> {
            self.0.lstat(p)
        }
        fn stat(&self, p: &Path) -> io::Result<StatInfo> {
            self.0.stat(p)
        }
        fn mkdir(&self, p: &Path, m: u32) -> io::Result<()> {
            self.0.mkdir(p, m)
        }
        fn mkdir_all(&self, p: &Path) -> io::Result<()> {
            self.0.mkdir_all(p)
        }
        fn rmdir(&self, p: &Path) -> io::Result<()> {
            self.0.rmdir(p)
        }
        fn unlink(&self, p: &Path) -> io::Result<()> {
            self.0.unlink(p)
        }
        fn rename(&self, s: &Path, d: &Path) -> io::Result<()> {
            self.0.rename(s, d)
        }
        fn rename_file_for_retire(&self, s: &Path, d: &Path) -> io::Result<()> {
            self.0.rename_file_for_retire(s, d)
        }
        fn listdir(&self, p: &Path) -> io::Result<Vec<String>> {
            panic!("listdir({p:?}) must not be called on unknown Linux mount");
        }
        fn scan_dir_names(&self, p: &Path, _m: usize) -> io::Result<Vec<String>> {
            panic!("scan_dir_names({p:?}) must not be called on unknown Linux mount");
        }
        fn write_exclusive_file(&self, p: &Path, d: &[u8], m: u32, f: bool) -> io::Result<()> {
            self.0.write_exclusive_file(p, d, m, f)
        }
        fn fsync_dir_if_supported(&self, p: &Path) -> io::Result<bool> {
            self.0.fsync_dir_if_supported(p)
        }
        fn read_regular_file(&self, p: &Path, m: usize) -> io::Result<ReadRegularResult> {
            self.0.read_regular_file(p, m)
        }
        fn utime_now(&self, p: &Path, f: bool) -> io::Result<()> {
            self.0.utime_now(p, f)
        }
        fn is_verified_local_filesystem(&self, _p: &Path) -> bool {
            false
        }
        fn is_linux_smb_filesystem(&self, _p: &Path) -> bool {
            false
        }
        fn may_look_into(&self, _p: &Path) -> bool {
            false
        }
        fn is_linux_fuse_mount(&self, _p: &Path) -> bool {
            false
        }
        fn may_write_dir(&self, p: &Path) -> bool {
            self.0.may_write_dir(p)
        }
        fn current_euid(&self) -> Option<u32> {
            self.0.current_euid()
        }
        fn realpath(&self, p: &Path) -> PathBuf {
            self.0.realpath(p)
        }
        fn fill_random_bytes(&self, b: &mut [u8]) -> io::Result<()> {
            self.0.fill_random_bytes(b)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let live = FakeLiveness::new();
    let clock = FakeClock::new();

    // 1. A3: unknown Linux mount (!may_look_into && !is_linux_smb) refuses pre-existing unmarked
    //    dir with EIO without listing or creating `.xflock-f02`, while allowing newly created dir.
    let unk = UnknownMountFs(FaultFs::new(PlatformOs::Linux));
    let preexisting = dir.path().join("unk_pre");
    std::fs::create_dir(&preexisting).unwrap();
    std::fs::write(preexisting.join("keep.txt"), b"ok").unwrap();
    let err_unk =
        acquire_xflock_with_ops(&preexisting, &opts_fast(0), &unk, &live, &clock).unwrap_err();
    assert!(matches!(err_unk, LockError::Io { .. }), "{err_unk:?}");
    assert!(!protocol::marker_file(&preexisting).exists());

    let fresh_unk = dir.path().join("unk_fresh.lock");
    let uh = acquire_xflock_with_ops(&fresh_unk, &opts_fast(0), &unk, &live, &clock).unwrap();
    assert!(protocol::marker_file(&fresh_unk).is_file());
    assert!(uh.release_with_ops(&unk, &live, &clock).unwrap());

    // 2. S1: Confirmed Linux SMB checks legacy `.locktmp` sidecars via `lstat` only, skipping
    //    legitimate f02 containers named `.<name>.locktmp`.
    let smb_fs = FaultFs::linux_smb();
    std::fs::create_dir(dir.path().join(".smbapp.lock.locktmp")).unwrap();
    let smb_app = dir.path().join("smbapp.lock");
    let err_s1 =
        acquire_xflock_with_ops(&smb_app, &opts_fast(0), &smb_fs, &live, &clock).unwrap_err();
    assert!(
        matches!(
            err_s1,
            LockError::InvalidContainer {
                reason: ContainerInvalidReason::LegacyF01Lock,
                ..
            }
        ),
        "{err_s1:?}"
    );
    assert!(!smb_app.exists());

    std::fs::create_dir(dir.path().join(".smbdot.lock.locktmp")).unwrap();
    let smb_dot = dir.path().join(".smbdot.lock");
    let err_s1_dot =
        acquire_xflock_with_ops(&smb_dot, &opts_fast(0), &smb_fs, &live, &clock).unwrap_err();
    assert!(matches!(
        err_s1_dot,
        LockError::InvalidContainer {
            reason: ContainerInvalidReason::LegacyF01Lock,
            ..
        }
    ));

    let f02_locktmp = dir.path().join(".smbjob.locktmp");
    make_container(&f02_locktmp);
    let smb_job = dir.path().join("smbjob");
    let jh = acquire_xflock_with_ops(&smb_job, &opts_fast(0), &smb_fs, &live, &clock).unwrap();
    assert!(jh.release_with_ops(&smb_fs, &live, &clock).unwrap());

    // 3. A10: non-empty `.xflock-f02` rejected by acquire, inspect, and clean (bytes preserved).
    let fs = FaultFs::new(PlatformOs::Linux);
    let nem = dir.path().join("nonempty_marker.lock");
    std::fs::create_dir(&nem).unwrap();
    std::fs::write(protocol::marker_file(&nem), b"bytes").unwrap();
    assert!(matches!(
        acquire_xflock_with_ops(&nem, &opts_fast(0), &fs, &live, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        })
    ));
    let nem_info = inspect_xflock_with_ops(&nem, &fs, &live, &clock).unwrap();
    assert_eq!(nem_info.status, LockStatus::Invalid);
    assert_eq!(nem_info.invalid_reason, Some(LockInvalidReason::NotALock));
    assert!(matches!(
        clean_xflock_with_ops(&nem, &fs, &clock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotALock,
            ..
        })
    ));
    assert_eq!(
        std::fs::read(protocol::marker_file(&nem)).unwrap(),
        b"bytes"
    );

    // 4. S2: clean_xflock restores `.xflock-f02` and maps ENOTEMPTY -> InvalidContainer(NotEmpty).
    let cln_race = dir.path().join("clean_race.lock");
    make_container(&cln_race);
    let cr_clone = cln_race.clone();
    fs.hooks.lock().unwrap().rmdir = Some(Box::new(move |p, inner| {
        if p == cr_clone {
            std::fs::write(cr_clone.join("raced"), b"x").unwrap();
            return Some(inner.rmdir(p));
        }
        None
    }));
    let err_s2 = clean_xflock_with_ops(&cln_race, &fs, &clock).unwrap_err();
    assert!(
        matches!(
            err_s2,
            LockError::InvalidContainer {
                reason: ContainerInvalidReason::NotEmpty,
                ref entries,
                ..
            } if entries.iter().any(|e| e == "raced")
        ),
        "{err_s2:?}"
    );
    assert_eq!(
        std::fs::metadata(protocol::marker_file(&cln_race))
            .unwrap()
            .len(),
        0
    );
    *fs.hooks.lock().unwrap() = FaultHooks::default();

    // 5. S6: release_xflock on legacy f01 `<lock>/owner-<tok>.json` returns InvalidContainer(LegacyF01Lock).
    let f01_rel = dir.path().join("legacy_release.lock");
    std::fs::create_dir(&f01_rel).unwrap();
    let tok = "20261229T000000Z-000001-legacyrel0001";
    std::fs::write(
        f01_rel.join(protocol::owner_filename(tok)),
        b"{\"xflock\":\"f01\"}\n",
    )
    .unwrap();
    let err_s6 = release_xflock_with_ops(&f01_rel, tok, &fs, &clock).unwrap_err();
    assert!(
        matches!(
            err_s6,
            LockError::InvalidContainer {
                reason: ContainerInvalidReason::LegacyF01Lock,
                record_token: Some(ref rt),
                ..
            } if rt == tok
        ),
        "{err_s6:?}"
    );
    assert!(
        !release_xflock_with_ops(
            &f01_rel,
            "20261229T000000Z-000002-othertok00001",
            &fs,
            &clock
        )
        .unwrap()
    );

    // 6. S8: entry arriving between 1st and 2nd listdir unlinks `.init-*` and fails fast.
    for (label, planted, expected_reason) in [
        ("foreign", "notes.txt", ContainerInvalidReason::NotALock),
        (
            "legacy",
            "owner-20261229T000000Z-000003-secondlist001.json",
            ContainerInvalidReason::LegacyF01Lock,
        ),
    ] {
        let lp = dir.path().join(format!("second_list_{label}.lock"));
        std::fs::create_dir(&lp).unwrap();
        let lp_c = lp.clone();
        let planted_s = planted.to_owned();
        let count = Arc::new(AtomicUsize::new(0));
        let count_c = Arc::clone(&count);
        fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, inner| {
            if p == lp_c && count_c.fetch_add(1, Ordering::AcqRel) == 1 {
                std::fs::write(lp_c.join(&planted_s), b"x").unwrap();
                return Some(inner.listdir(p));
            }
            None
        }));
        let err = acquire_xflock_with_ops(&lp, &opts_fast(0), &fs, &live, &clock).unwrap_err();
        *fs.hooks.lock().unwrap() = FaultHooks::default();
        assert!(
            matches!(err, LockError::InvalidContainer { reason, .. } if reason == expected_reason),
            "{label}: {err:?}"
        );
        let remaining: Vec<String> = std::fs::read_dir(&lp)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec![planted.to_owned()]);
    }
}

#[test]
fn v03_ergonomics_fault_injection_smb_assert_owned_holder_owner_and_private_probe() {
    let dir = tempfile::tempdir().unwrap();
    let live = FakeLiveness::new();
    let clock = FakeClock::new();

    // 1. Simulated Linux SMB: assert_owned obeys XF-INS-05 (zero opens/listdirs on owner/held),
    //    recovers from transient ENOTDIR, and reports LockError::Timeout with holder_owner=None.
    let smb_lock = dir.path().join("smb_ergo.lock");
    let smb_fs = FaultFs::linux_smb();
    let smb_lease =
        acquire_xflock_with_ops(&smb_lock, &opts_fast(500), &smb_fs, &live, &clock).unwrap();

    let owner_path =
        protocol::held_dir(&smb_lock).join(protocol::owner_filename(smb_lease.token()));
    let enotdir_once = Arc::new(AtomicBool::new(false));
    let e_flag = Arc::clone(&enotdir_once);
    let op_clone = owner_path.clone();
    smb_fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
        if p == op_clone && !e_flag.swap(true, Ordering::AcqRel) {
            return Some(Err(io::Error::new(
                ErrorKind::NotADirectory,
                "cifs actimeo ENOTDIR",
            )));
        }
        None
    }));
    smb_lease
        .assert_owned_with_ops(&smb_fs, &live, &clock)
        .expect("SMB assert_owned recovers from transient ENOTDIR");
    assert!(enotdir_once.load(Ordering::Acquire));
    assert!(
        !smb_fs
            .events()
            .iter()
            .any(|e| e.contains("read_regular:") && e.contains("owner-")),
        "SMB assert_owned must never open owner file (XF-INS-05)"
    );
    smb_fs.hooks.lock().unwrap().lstat = None;

    // Timeout on Linux SMB has holder_owner == None (unlisted).
    let smb_err = acquire_xflock_with_ops(&smb_lock, &opts_fast(0), &smb_fs, &live, &clock)
        .expect_err("expected SMB timeout");
    assert!(
        matches!(
            smb_err,
            LockError::Timeout {
                holder_owner: None,
                holder_state: LockHolderState::Contended,
                ..
            }
        ),
        "got {smb_err:?}"
    );

    // 2. ESTALE on utime_now -> LockError::Lost; EIO -> LockError::Io.
    smb_fs.hooks.lock().unwrap().utime = Some(Box::new(|_, _, _| Some(Err(err_estale()))));
    let lost_err = smb_lease
        .assert_owned_with_ops(&smb_fs, &live, &clock)
        .expect_err("ESTALE must be Lost");
    assert!(
        matches!(lost_err, LockError::Lost { .. }),
        "got {lost_err:?}"
    );

    smb_fs.hooks.lock().unwrap().utime = Some(Box::new(|_, _, _| Some(Err(err_eio()))));
    let io_err = smb_lease
        .assert_owned_with_ops(&smb_fs, &live, &clock)
        .expect_err("EIO must be Io");
    assert!(matches!(io_err, LockError::Io { .. }), "got {io_err:?}");

    // A4: unsupported utime (EINVAL/EOPNOTSUPP) fails closed on non-local (remote/SMB) mounts
    // and succeeds ONLY on verified local filesystems.
    smb_fs.hooks.lock().unwrap().utime = Some(Box::new(|_, _, _| Some(Err(err_einval()))));
    let eop_remote = smb_lease
        .assert_owned_with_ops(&smb_fs, &live, &clock)
        .expect_err("unsupported utime on remote mount must fail closed");
    assert!(
        matches!(eop_remote, LockError::Io { .. }),
        "got {eop_remote:?}"
    );
    smb_fs.verified_local.store(true, Ordering::Release);
    smb_lease
        .assert_owned_with_ops(&smb_fs, &live, &clock)
        .expect("unsupported utime allowed on verified local FS");
    smb_fs.verified_local.store(false, Ordering::Release);
    smb_fs.hooks.lock().unwrap().utime = None;
    assert!(smb_lease.release_with_ops(&smb_fs, &live, &clock).unwrap());

    // 3. Corrupt owner record -> LockError::Timeout with holder_owner == None.
    let bad_lock = dir.path().join("corrupt_ergo.lock");
    make_container(&bad_lock);
    let bad_held = protocol::held_dir(&bad_lock);
    std::fs::create_dir(&bad_held).unwrap();
    std::fs::write(
        bad_held.join(protocol::owner_filename(
            "20261229T000000Z-000000-corrupt1234567",
        )),
        b"not-json",
    )
    .unwrap();
    let plain_fs = FaultFs::new(PlatformOs::Linux);
    let corrupt_err = acquire_xflock_with_ops(&bad_lock, &opts_fast(0), &plain_fs, &live, &clock)
        .expect_err("expected corrupt timeout");
    assert!(
        matches!(
            corrupt_err,
            LockError::Timeout {
                holder_owner: None,
                holder_state: LockHolderState::Invalid,
                ..
            }
        ),
        "got {corrupt_err:?}"
    );

    // 4. private=true pruning probes server clock via ephemeral `retire-*` file with mode 0o600.
    let priv_lock = dir.path().join("priv_probe.lock");
    make_container(&priv_lock);
    std::fs::write(
        priv_lock.join("retire-20261229T000000Z-000000-oldreceipt1234.json"),
        b"",
    )
    .unwrap();
    let priv_fs = FaultFs::new(PlatformOs::Linux);
    let empty = HashSet::new();
    let _ = prune_expired_sidecars_with_mode(
        &priv_lock,
        None,
        &empty,
        None,
        PRIVATE_OWNER_FILE_MODE,
        &priv_fs,
        &clock,
    );
    assert!(
        priv_fs
            .events()
            .iter()
            .any(|e| e.starts_with("write:") && e.contains("retire-") && e.contains(":600:")),
        "ephemeral probe file during private pruning must use mode 0o600; events={:?}",
        priv_fs.events()
    );

    // 5. assert_owned_with_ops wrong-PID / forked-child check -> LockError::Lost, plus no-timeout formatting.
    let pid_lock = dir.path().join("pid_assert.lock");
    let pid_lease =
        acquire_xflock_with_ops(&pid_lock, &opts_fast(500), &plain_fs, &live, &clock).unwrap();
    assert!(pid_lease.is_acquiring_process_with_ops(&live));
    let other_live = FakeLiveness::new();
    other_live
        .pid
        .store(live.pid.load(Ordering::Acquire) + 1, Ordering::Release);
    assert!(!pid_lease.is_acquiring_process_with_ops(&other_live));
    let pid_err = pid_lease
        .assert_owned_with_ops(&plain_fs, &other_live, &clock)
        .expect_err("wrong PID must be Lost");
    assert!(matches!(pid_err, LockError::Lost { .. }), "got {pid_err:?}");
    assert!(
        pid_lease
            .release_with_ops(&plain_fs, &live, &clock)
            .unwrap()
    );
    let no_timeout_msg = format_timeout_message(
        &pid_lock,
        None,
        &LockInspection::absent(),
        0.0,
        TimeoutVerdict::Contended,
        true,
        None,
        None,
        &live,
    );
    assert!(no_timeout_msg.contains("no timeout"));
}
