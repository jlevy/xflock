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
    LockHolderState, LockOptions, OwnerIdentity, PidIdentityVerdict, PidProbeOutcome,
    PidProbeState, PlatformOs, WithLockError,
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
            machine_id: Mutex::new(Some(String::from("37c7ebc6409b69a8a2a7a1d716905d57"))),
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
        o.start_ticks = Some(1);
        o.create_time = Some(10.0);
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
            host: self.host.lock().unwrap().clone(),
            pid: self.current_pid(),
            machine_id: self.machine_id.lock().unwrap().clone(),
            boot_id: self.boot_id.lock().unwrap().clone(),
            pidns: self.pidns.lock().unwrap().clone(),
            timens: self.timens.lock().unwrap().clone(),
            start_ticks: Some(500),
            create_time: Some(1_700_000_000.0),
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
        } else if owner.host == *self.host.lock().unwrap() {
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
        } else if owner.pid == self.current_pid() || owner.host == *self.host.lock().unwrap() {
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
    sticky_parent: AtomicBool,
    overflow_uid: Mutex<Option<u32>>,
    access_wx_val: AtomicBool,
    xattrs: Mutex<Vec<String>>,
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
            sticky_parent: AtomicBool::new(false),
            overflow_uid: Mutex::new(None),
            access_wx_val: AtomicBool::new(true),
            xattrs: Mutex::new(Vec::new()),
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

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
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
        self.record(format!("listdir:{}", path.display()))?;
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
        self.record(format!("scan:{}", path.display()))?;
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
        self.record(format!("fsync_dir:{}", path.display()))?;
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
        self.record(format!("read_regular:{}", path.display()))?;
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

    fn access_wx(&self, _path: &Path) -> bool {
        self.access_wx_val.load(Ordering::Acquire)
    }

    fn list_xattr_names(&self, _path: &Path) -> Vec<String> {
        self.xattrs.lock().unwrap().clone()
    }

    fn is_verified_local_filesystem(&self, _path: &Path) -> bool {
        self.verified_local.load(Ordering::Acquire)
    }

    fn is_linux_smb_filesystem(&self, _path: &Path) -> bool {
        self.linux_smb.load(Ordering::Acquire)
    }

    fn parent_is_sticky(&self, _lock_path: &Path) -> bool {
        self.sticky_parent.load(Ordering::Acquire)
    }

    fn linux_overflow_uid(&self) -> Option<u32> {
        *self.overflow_uid.lock().unwrap()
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
        io::Error::other(crate::fs::SyntheticEio)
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

fn assert_dir_empty(dir: &Path) {
    let left: Vec<_> = std::fs::read_dir(dir).unwrap().collect();
    assert!(left.is_empty(), "left behind: {left:?}");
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
    std::fs::create_dir_all(lock_path).unwrap();
    let name = lock_path.file_name().unwrap().to_str().unwrap();
    let raw = protocol::serialize_owner_record(name, &tok, owner);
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

/// The first rename onto `lock` runs and then reports `err`. After it, `failures` listings of
/// `lock` fail. Returns how many of them are left.
fn publish_applies_then_reports(
    fs: &FaultFs,
    lock: &Path,
    err: fn() -> io::Error,
    failures: usize,
) -> Arc<AtomicUsize> {
    let left = Arc::new(AtomicUsize::new(0));
    let (path, armed, mut published) = (lock.to_path_buf(), Arc::clone(&left), false);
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
    let (path, armed) = (lock.to_path_buf(), Arc::clone(&left));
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
/// file handle until `.locktmp` changes. SMB serves its attributes, but sends a change by path.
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
    let locktmp = protocol::locktmp_dir(lock);
    hooks.utime = Some(Box::new(move |path, _, _| {
        let mut stage = cached.lock().unwrap();
        if path == locktmp {
            *stage = None;
        }
        (is_stage(path) && stage.is_some()).then_some(Ok(()))
    }));
}

/// Windows denies `call` on a lock while its deletion is pending.
fn windows_delete_pending_is_retried_boundedly(lock: &Path, call: Call) {
    let live = FakeLiveness::new();
    let token = plant_lock(lock, &live.build_owner_identity());
    let inspect = |fs: &FaultFs, clock: &FakeClock, raise| {
        inspect_lock_path(lock, raise, None, None, fs, clock)
    };

    // A short denial hides neither the holder nor, after the deletion, that the lock is gone.
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    fail_calls(&fs, call, lock, |nth| nth < 2, err_eacces);
    assert_eq!(
        inspect(&fs, &clock, true).unwrap().token(),
        Some(token.as_str())
    );
    assert_eq!(clock.sleeps().len(), 2, "{call:?}");

    // A lasting one ends after a fixed number of calls, and does not say that the lock is free.
    let calls = fail_calls(&fs, call, lock, |_| true, err_eacces);
    let clock = FakeClock::new();
    let seen = inspect(&fs, &clock, false).unwrap();
    assert_eq!(seen.kind, InspectionKind::IoError, "{call:?}");
    assert_eq!(calls.load(Ordering::Acquire), WIN_DELETE_PENDING_RETRIES);
    assert_eq!(clock.sleeps().len(), WIN_DELETE_PENDING_RETRIES - 1);
    let err = inspect(&fs, &clock, true).unwrap_err();
    assert!(is_permission_error(&err), "{call:?}: {err}");

    // Elsewhere a denial does not end by itself.
    let (fs, clock) = (FaultFs::new(PlatformOs::Linux), FakeClock::new());
    let calls = fail_calls(&fs, call, lock, |_| true, err_eacces);
    let seen = inspect(&fs, &clock, false).unwrap();
    assert_eq!(seen.kind, InspectionKind::IoError, "{call:?}");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(clock.sleeps().is_empty(), "{call:?}");

    // The deletion ends between two of the calls.
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    let gone = lock.to_path_buf();
    let deletes = move |nth| {
        if nth == 1 {
            std::fs::remove_dir_all(&gone).unwrap();
        }
        nth < 2
    };
    fail_calls(&fs, call, lock, deletes, err_eacces);
    let seen = inspect(&fs, &clock, true).unwrap();
    assert_eq!(seen.kind, InspectionKind::Absent, "{call:?}");
}

/// Windows refuses to publish over a lock whose deletion is pending, although it shows no lock.
fn windows_publish_waits_until_a_pending_delete_ends(lock: &Path) {
    let live = FakeLiveness::new();
    let (fs, clock) = (FaultFs::windows(), FakeClock::new());
    fail_calls(&fs, Call::Rename, lock, |nth| nth < 3, err_eacces);
    let held = acquire_xflock_with_ops(lock, &opts_fast(5_000), &fs, &live, &clock).unwrap();
    assert!(clock.total_slept() < 1.0, "{:?}", clock.sleeps());
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());

    let clock = FakeClock::new();
    let calls = fail_calls(&fs, Call::Rename, lock, |_| true, err_eacces);
    let failure = acquire_xflock_with_ops(lock, &opts_fast(200), &fs, &live, &clock).unwrap_err();
    assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
    assert!(clock.total_slept() < 0.3, "{:?}", clock.sleeps());
    assert!(calls.load(Ordering::Acquire) < 50, "{calls:?}");
    assert_dir_empty(lock.parent().unwrap());
}

/// A successor replaces the lock directory during a call that `inject` makes answer wrongly. The
/// old holder then finds its lock lost, and does not touch the one of the successor.
fn release_leaves_a_successor_that_came_meanwhile(
    lock: &Path,
    inject: impl FnOnce(&FaultFs, Box<dyn Fn() + Send>),
) {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let ready = lock.with_file_name("ready");
    let successor = plant_lock(lock, &live.build_owner_identity());
    std::fs::rename(lock, &ready).unwrap();
    let old = plant_lock(lock, &live.build_owner_identity());
    let fs = FaultFs::new(PlatformOs::Linux);
    let path = lock.to_path_buf();
    let successor_comes = move || {
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::rename(&ready, &path).unwrap();
    };
    inject(&fs, Box::new(successor_comes));
    assert!(!retire_lock(lock, &old, None, &fs, &clock).unwrap());
    let seen = inspect_lock_path(lock, true, None, None, &fs, &clock).unwrap();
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
    let old = plant_lock(lock, &live.build_owner_identity());
    std::fs::remove_dir_all(lock).unwrap();
    let path = lock.to_path_buf();
    let listed = vec![protocol::owner_filename(&old)];
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |at, _| {
        (at == path).then(|| Ok(listed.clone()))
    }));
    let reads = fail_calls(&fs, Call::Read, lock, |_| true, err);

    std::fs::create_dir(lock).unwrap();
    let seen = inspect_lock_path(lock, raise, None, None, &fs, &clock).unwrap();
    assert_eq!(seen.kind, InspectionKind::Absent);
    assert!(!lock.exists());

    let successor = plant_lock(lock, &live.build_owner_identity());
    reads.store(0, Ordering::Release);
    match inspect_lock_path(lock, raise, None, None, &fs, &clock) {
        Ok(seen) => assert_eq!(seen.kind, InspectionKind::IoError, "{}", seen.detail),
        Err(error) => assert!(raise && is_estale_error(&error), "{error}"),
    }
    assert!(reads.load(Ordering::Acquire) <= INSPECT_TRANSITION_RETRIES);
    assert!(retire_lock(lock, &old, None, &fs, &clock).is_err());
    assert_eq!(
        RealFs.listdir(lock).unwrap(),
        [protocol::owner_filename(&successor)]
    );
    std::fs::remove_dir_all(lock).unwrap();
}

/// How a release gets rid of the record: into `.locktmp`, or in place because the disk is full.
const RELEASE_ROUTES: [fn(&FaultFs, &Path); 2] = [
    |_, _| {},
    |fs, lock| {
        let locktmp = protocol::locktmp_dir(lock);
        fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |at, _, _| {
            (at == locktmp).then(|| Err(err_enospc()))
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
            let record = lock.join(protocol::owner_filename(&token));
            route(&fs, lock);
            let calls = fail_nth(&fs, nth);
            match retire_lock(lock, &token, None, &fs, &clock) {
                Ok(released) => assert!(released, "call {nth}: said to be lost"),
                Err(error) => {
                    failed += 1;
                    assert!(record.is_file(), "call {nth}: {error}");
                    assert!(retire_lock(lock, &token, None, &fs, &clock).unwrap());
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

/// Just before the `nth` call of a release, another process moves the lock away and puts its own
/// one, or a file, in its place. The release leaves that alone, and tells truly whether it has
/// released its own record. Returns whether the release made that many calls.
fn release_leaves_what_replaces_its_lock(
    lock: &Path,
    route: fn(&FaultFs, &Path),
    by_file: bool,
    nth: usize,
) -> bool {
    let (live, clock) = (FakeLiveness::new(), FakeClock::new());
    let (theirs, moved) = (lock.with_file_name("theirs"), lock.with_file_name("moved"));
    let their_token = plant_lock(lock, &live.build_owner_identity());
    let their_record = protocol::owner_filename(&their_token);
    std::fs::rename(lock, &theirs).unwrap();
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
        let (calls, lock) = (Arc::clone(&calls), lock.to_path_buf());
        let (theirs, moved) = (theirs.clone(), moved.clone());
        let replaced_before = Arc::clone(&replaced_before);
        move |call, _: &Path| {
            if calls.fetch_add(1, Ordering::AcqRel) == nth {
                let _ = std::fs::rename(&lock, &moved);
                std::fs::rename(&theirs, &lock).unwrap();
                *replaced_before.lock().unwrap() = call;
            }
            None
        }
    };
    before_each_call(&fs, replace);

    let result = retire_lock(lock, &token, None, &fs, &clock);
    let replaced = calls.load(Ordering::Acquire) > nth;
    if replaced {
        assert_eq!(content(lock).unwrap(), expected, "call {nth}: {result:?}");
        let still_there = moved.join(protocol::owner_filename(&token)).exists();
        match result {
            Ok(released) => assert_eq!(released, !still_there, "call {nth}"),
            Err(error) => {
                assert!(by_file && still_there, "call {nth}: {error}");
                // After the last look at the lock, moving or removing the record fails by itself.
                let call = *replaced_before.lock().unwrap();
                assert!(
                    matches!(error, LockError::NotADirectory { .. })
                        || ["mkdir", "rename", "unlink"].contains(&call),
                    "{call}: {error:?}"
                );
            }
        }
    }
    for path in [lock, &theirs, &moved] {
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
        let (seen, locktmp) = (Arc::clone(&calls), protocol::locktmp_dir(lock));
        before_each_call(&fs, move |_, at| {
            let entry = at.strip_prefix(&locktmp).ok()?.components().next()?;
            let stage = locktmp.join(entry);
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
            assert!(retire_lock(lock, &holder, None, &fs, &clock).unwrap());
        } else {
            check(nth, &fs, &clock, result);
        }
        assert_dir_empty(lock.parent().unwrap());
        if calls.load(Ordering::Acquire) <= nth {
            assert!(nth > 4, "{nth}");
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
        let path = lock.to_path_buf();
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
        let seen = inspect_lock_path(lock, true, None, None, &fs, &clock).unwrap();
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
        let _ = std::fs::remove_dir_all(protocol::locktmp_dir(lock));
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
    assert_eq!(left.load(Ordering::Acquire), 0);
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
    assert_eq!(left.load(Ordering::Acquire), 0);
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
            // A stale handle says that the lock which it was of is gone.
            for call in [Call::Lstat, Call::Listdir] {
                plant_lock(&lock, &live.build_owner_identity());
                let fs = FaultFs::nfs();
                fail_calls(&fs, call, &lock, |_| true, err_estale);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{call:?}: {failure:?}");
                };
                assert_eq!(
                    *holder_state,
                    LockHolderState::Contended,
                    "{call:?}: {failure}"
                );
                std::fs::remove_dir_all(&lock).unwrap();
            }
            // Unexpected foreign dir -> invalid
            fs.hooks.lock().unwrap().rename = None;
            std::fs::create_dir(&lock).unwrap();
            std::fs::write(lock.join("stranger.txt"), "hi").unwrap();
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
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let lock_c = lock.clone();
            let removed = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if !removed.swap(true, Ordering::AcqRel) && p.starts_with(&lock_c) {
                    let _ = std::fs::remove_dir_all(&lock_c);
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Absent);
            let _ = tok;

            for (call, err) in [
                (Call::Listdir, err_eio as fn() -> io::Error),
                (Call::Listdir, err_eacces),
                (Call::Read, err_eio),
                (Call::Read, err_estale),
                (Call::Read, err_enoent),
            ] {
                release_leaves_a_successor_that_came_meanwhile(&lock, |fs, successor_comes| {
                    let comes = move |nth| {
                        if nth == 0 {
                            successor_comes();
                        }
                        nth == 0
                    };
                    fail_calls(fs, call, &lock, comes, err);
                });
            }
            for read in [
                ReadRegularResult::Invalid,
                ReadRegularResult::Oversized,
                ReadRegularResult::Ok(b"{".to_vec()),
            ] {
                release_leaves_a_successor_that_came_meanwhile(&lock, |fs, successor_comes| {
                    let mut read = Some(read);
                    fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                        let read = read.take()?;
                        successor_comes();
                        Some(Ok(read))
                    }));
                });
            }
        }),
        ("in-flight-inspection-transition-and-mismatches", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            // Owner vanishes between listdir and read -> re-lists as empty, never unexpected.
            let lock_c = lock.clone();
            let tok_file = lock.join(protocol::owner_filename(&tok));
            let vanished = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if p == tok_file && !vanished.swap(true, Ordering::AcqRel) {
                    let _ = std::fs::remove_file(&tok_file);
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Empty);
            // Token mismatch -> unexpected.
            let other_tok = "20261219T143012Z-000001-mismatch0001";
            let raw = protocol::serialize_owner_record(
                "target.lock",
                other_tok,
                &live.build_owner_identity(),
            );
            std::fs::write(lock_c.join(protocol::owner_filename(&tok)), raw).unwrap();
            fs.hooks.lock().unwrap().read_regular = None;
            let insp2 = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp2.kind, InspectionKind::Unexpected);
            // Two entries -> unexpected, and nothing is removed.
            let second = lock.join("owner-20261219T143012Z-000001-second000001.json");
            std::fs::write(&second, "{}").unwrap();
            let failure =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            let LockError::Timeout { holder_state, .. } = &failure else {
                panic!("{failure:?}");
            };
            assert_eq!(*holder_state, LockHolderState::Invalid, "{failure}");
            assert_eq!(RealFs.listdir(&lock).unwrap().len(), 2);
            std::fs::remove_dir_all(&lock).unwrap();

            // A holder releases its own record beside another entry, and only its own.
            for (theirs, released) in [(true, Some(false)), (false, None)] {
                let token = plant_lock(&lock, &live.build_owner_identity());
                let record = lock.join(protocol::owner_filename(&token));
                if !theirs {
                    std::fs::rename(&record, lock.join("foreign")).unwrap();
                }
                std::fs::write(lock.join("stranger.txt"), "hi").unwrap();
                let old = new_lock_token(&fs, &clock).unwrap();
                let result = retire_lock(&lock, &old, None, &fs, &clock);
                assert_eq!(result.as_ref().ok().copied(), released, "{result:?}");
                assert_eq!(RealFs.listdir(&lock).unwrap().len(), 2);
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
                fail_calls(&fs, call, &lock, |_| true, err);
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
        // ==================== LINUX SMB ====================
        ("smb-transient-eio-retried-only-on-smb", |lock| {
            // On SMB: transient EIO on retire rename is retried and succeeds.
            let fs_smb = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let count = AtomicUsize::new(0);
            fs_smb.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if count.fetch_add(1, Ordering::AcqRel) < 2 {
                    return Some(Err(err_eio()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, &fs_smb, &clock).unwrap());

            // On local FS: EIO propagates immediately without retry.
            let fs_local = FaultFs::new(PlatformOs::Linux);
            let tok2 = plant_lock(&lock, &live.build_owner_identity());
            fs_local.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eio()))));
            assert!(retire_lock(&lock, &tok2, None, &fs_local, &clock).is_err());
            std::fs::remove_dir_all(&lock).unwrap();
            std::fs::remove_dir_all(protocol::locktmp_dir(&lock)).unwrap_or_default();

            for call in [Call::Lstat, Call::Listdir, Call::Read, Call::Unlink] {
                let failed =
                    release_meets_one_failure_at_each_call(&lock, FaultFs::linux_smb, |fs, nth| {
                        fail_calls(fs, call, &lock, move |n| n == nth, err_eio)
                    });
                assert_eq!(failed, 0, "{call:?}");
            }

            // In place: an unlink that ran and says once or always that it did not, and one that
            // never runs.
            let full_disk = RELEASE_ROUTES[1];
            for (ran, lasting) in [(true, false), (true, true), (false, true)] {
                let fs = FaultFs::linux_smb();
                let clock = FakeClock::new();
                let token = plant_lock(&lock, &live.build_owner_identity());
                let record = lock.join(protocol::owner_filename(&token));
                full_disk(&fs, &lock);
                let (path, mut failed) = (record.clone(), false);
                fs.hooks.lock().unwrap().unlink = Some(Box::new(move |at, real| {
                    if at != path || (failed && !lasting) {
                        return None;
                    }
                    failed = true;
                    if ran {
                        let _ = real.unlink(at);
                    }
                    Some(Err(err_eio()))
                }));
                let released = retire_lock(&lock, &token, None, &fs, &clock);
                assert!(clock.total_slept() < 1.5, "{:?}", clock.sleeps());
                if ran {
                    assert!(matches!(released, Ok(true)), "{released:?}");
                } else {
                    let error = released.unwrap_err();
                    let LockError::Io { source, .. } = &error else {
                        panic!("{error:?}");
                    };
                    assert!(crate::fs::is_eio_error(source), "{error}");
                    assert!(record.is_file());
                    std::fs::remove_dir_all(&lock).unwrap();
                }
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("smb-synthetic-inode-silly-rename-and-enotdir", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            std::fs::write(lock.join(".__smb0001"), b"ephemeral").unwrap();
            let ino_counter = AtomicUsize::new(100);
            let lock_c = lock.clone();
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == lock_c {
                    let mut st = real.lstat(p).ok()?;
                    st.ino = ino_counter.fetch_add(1, Ordering::AcqRel) as u64;
                    return Some(Ok(st));
                }
                None
            }));
            let insp = inspect_lock_path(&lock, true, Some(&tok), None, &fs, &clock).unwrap();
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
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // The same for a release, and it waits a moment for a file that the server still has.
            for (gone_after, removals) in [(3, 4), (usize::MAX, 6)] {
                let fs = FaultFs::linux_smb();
                let token = plant_lock(&lock, &live.build_owner_identity());
                let silly = lock.join(".__smb0001");
                std::fs::write(&silly, b"ephemeral").unwrap();
                let locktmp = protocol::locktmp_dir(&lock);
                fail_calls(&fs, Call::Rename, &locktmp, |nth| nth == 0, err_enotdir);
                let (seen, path) = (Arc::new(AtomicUsize::new(0)), lock.clone());
                let tried = Arc::clone(&seen);
                fs.hooks.lock().unwrap().rmdir = Some(Box::new(move |at, _| {
                    if at == path && seen.fetch_add(1, Ordering::AcqRel) == gone_after {
                        std::fs::remove_file(&silly).unwrap();
                    }
                    // macOS takes `.__smb*` for its own `._*` metadata and removes it with the
                    // directory, so do not leave the refusal to the real call.
                    (at == path && silly.exists())
                        .then(|| Err(io::Error::from(ErrorKind::DirectoryNotEmpty)))
                }));
                assert!(retire_lock(&lock, &token, None, &fs, &clock).unwrap());
                assert_eq!(tried.load(Ordering::Acquire), removals);
                assert!(!lock.join(protocol::owner_filename(&token)).exists());
                assert_eq!(lock.exists(), gone_after == usize::MAX);
                let _ = std::fs::remove_dir_all(&lock);
                assert_dir_empty(lock.parent().unwrap());
            }

            // No time is left to wait.
            let token = plant_lock(&lock, &live.build_owner_identity());
            std::fs::write(lock.join(".__smb0001"), b"ephemeral").unwrap();
            let (fs, clock) = (FaultFs::linux_smb(), FakeClock::new());
            let tried = fail_calls(&fs, Call::Rmdir, &lock, |_| true, err_enotempty);
            assert!(retire_lock(&lock, &token, Some(clock.monotonic_s()), &fs, &clock).unwrap());
            assert_ne!(tried.load(Ordering::Acquire), 0);
            assert!(clock.sleeps().is_empty(), "{:?}", clock.sleeps());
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
            let st = crate::fs::lstat_dir_or_recheck_smb(&fs, &clock, &lock).unwrap();
            assert!(st.is_dir);
        }),
        ("smb-cached-non-dir-acquire", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&lock, &live.build_owner_identity());
            let lock_c = lock.clone();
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
        ("smb-acquire-waits-out-refused-publish", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let calls = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if calls.fetch_add(1, Ordering::AcqRel) < 3 {
                    return Some(Err(err_eacces()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(3000), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("smb-leaked-handle-eio-release", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let unlink_owner_called = Arc::new(AtomicBool::new(false));
            let unlink_owner_flag = Arc::clone(&unlink_owner_called);
            let owner_name = protocol::owner_filename(&tok);
            let owner_path = lock.join(&owner_name);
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
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            assert!(clock.total_slept() > 1.0);
            assert!(!unlink_owner_called.load(Ordering::Acquire));
            assert!(
                !fs.events()
                    .iter()
                    .any(|e| e == &format!("unlink:{}", lock.join(&owner_name).display()))
            );
        }),
        ("smb-waiter-deferred-single-record-read", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let reads = AtomicUsize::new(0);
            let owner_path = lock.join(protocol::owner_filename(&tok));
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, max, real| {
                if p == owner_path {
                    reads.fetch_add(1, Ordering::AcqRel);
                }
                Some(real.read_regular_file(p, max))
            }));
            let opts = LockOptions::new()
                .timeout(Duration::from_secs(3))
                .poll_interval(Duration::from_millis(200))
                .fsync(false);
            let _ = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap_err();
            let read_events = fs
                .events()
                .iter()
                .filter(|e| e.starts_with("read_regular:"))
                .count();
            // Deferred for 2s, then remembered and read strictly once!
            assert_eq!(read_events, 1);
        }),
        ("smb-short-timeout-reclaims-dead-immediately", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&lock, &live.make_dead_owner());
            let opts = LockOptions::new()
                .timeout(Duration::from_millis(200))
                .poll_interval(Duration::from_millis(10))
                .fsync(false);
            let lease = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap();
            assert!(clock.total_slept() < 0.5);
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("smb-read-delay-ends-at-deadline", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let opts = LockOptions::new()
                .timeout(Duration::from_millis(2500))
                .poll_interval(Duration::from_millis(500))
                .fsync(false);
            let err = acquire_xflock_with_ops(&lock, &opts, &fs, &live, &clock).unwrap_err();
            match err {
                LockError::Timeout {
                    holder_token,
                    holder_state,
                    ..
                } => {
                    assert_eq!(holder_token.as_deref(), Some(tok.as_str()));
                    assert_eq!(holder_state, LockHolderState::Running);
                }
                other => panic!("expected Timeout, got {other:?}"),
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
                assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            },
        ),
        ("smb-phantom-locktmp-replaced", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let locktmp = protocol::locktmp_dir(&lock);
            std::fs::create_dir(&locktmp).unwrap();
            let lt_c1 = locktmp.clone();
            let lt_c2 = locktmp.clone();
            let lt_c3 = locktmp.clone();
            let ph1 = Arc::new(AtomicBool::new(true));
            let ph2 = Arc::clone(&ph1);
            let ph3 = Arc::clone(&ph1);
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(lt_c1.as_path()) && ph1.load(Ordering::Acquire) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                if p == lt_c2 && ph2.load(Ordering::Acquire) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lt_c3
                    && src
                        .file_name()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .starts_with(".locktmp-")
                {
                    ph3.store(false, Ordering::Release);
                    let _ = real.rmdir(dst);
                    return Some(real.rename(src, dst));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(5000), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("smb-repeated-try-locks-read-once", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&lock, &live.build_owner_identity());
            for _ in 0..4 {
                assert!(acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).is_err());
            }
            let read_count = fs
                .events()
                .iter()
                .filter(|e| e.starts_with("read_regular:"))
                .count();
            // First try-lock reads and remembers; subsequent polls reuse cached record.
            assert!(read_count <= 2, "expected bounded reads, got {read_count}");
        }),
        ("smb-refused-reclaim-does-not-reopen-record", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.make_dead_owner());
            let owner_name = protocol::owner_filename(&tok);
            let eios = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, _, _| {
                if src.file_name().and_then(|n| n.to_str()) == Some(owner_name.as_str())
                    && eios.fetch_add(1, Ordering::AcqRel) < 4
                {
                    return Some(Err(err_eio()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            let owner_reads = fs
                .events()
                .iter()
                .filter(|e| e.starts_with("read_regular:") && e.contains("owner-"))
                .count();
            assert_eq!(owner_reads, 1);
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("smb-failed-acquire-cleanup-shares-single-limit", |lock| {
            let fs = FaultFs::linux_smb();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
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
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let once = AtomicBool::new(false);
            let lock_c = lock.clone();
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == lock_c && !once.swap(true, Ordering::AcqRel) {
                    let mut st = real.lstat(p).ok()?;
                    st.is_dir = false;
                    st.is_file = true;
                    return Some(Ok(st));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
        }),
        ("smb-applied-publish-eio-rolls-back", |lock| {
            for err in [err_eio, err_enotdir] {
                let fs = FaultFs::linux_smb();
                assert_applied_publish_is_rolled_back_at_timeout(&fs, &lock, err);
                let fs = FaultFs::linux_smb();
                assert_applied_publish_is_rolled_back_on_interrupt(&fs, &lock, err);
            }
        }),
        // ==================== NFS CACHE ====================
        ("lost-nfs3-commit-rename-with-inspect-estale-eio", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
            let lock_c2 = lock.clone();
            let committed = Arc::new(AtomicBool::new(false));
            let committed2 = Arc::clone(&committed);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !committed.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let estale_once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if committed2.load(Ordering::Acquire)
                    && p.starts_with(&lock_c2)
                    && !estale_once.swap(true, Ordering::AcqRel)
                {
                    return Some(Err(err_estale()));
                }
                None
            }));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::Io { .. }));
            // Outer rollback reconciles the committed orphan lock so nothing is stranded!
            assert!(!lock.exists());
        }),
        ("lost-rename-owner-read-estale-eio-reconciles", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
            let lock_c2 = lock.clone();
            let committed = Arc::new(AtomicBool::new(false));
            let committed2 = Arc::clone(&committed);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !committed.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let fail_reads = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                if committed2.load(Ordering::Acquire)
                    && p.starts_with(&lock_c2)
                    && fail_reads.fetch_add(1, Ordering::AcqRel) < 1
                {
                    return Some(Err(err_eio()));
                }
                None
            }));
            // Fails commit inspection on EIO, then outer rollback cleans up committed lock!
            let res = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock);
            assert!(res.is_err());
            assert!(!lock.exists());
        }),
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
                    let tok = plant_lock(&lock, &live.build_owner_identity());
                    let once = AtomicBool::new(false);
                    fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                        if !once.swap(true, Ordering::AcqRel) {
                            real.rename(src, dst).unwrap();
                            return Some(Err(mk_err()));
                        }
                        None
                    }));
                    assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
                    assert!(!lock.exists());
                }
            },
        ),
        ("estale-locktmp-lstat-retry", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let locktmp = protocol::locktmp_dir(&lock);
            std::fs::create_dir(&locktmp).unwrap();
            let once = AtomicBool::new(false);
            let lt_c = locktmp.clone();
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == lt_c && !once.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_estale()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        (
            "inspect-stale-readdir-estale-recovery-and-live-raise",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                // Empty dir whose stale READDIR returns a vanished owner that raises ESTALE -> recovers as Absent!
                std::fs::create_dir(&lock).unwrap();
                let lock_c = lock.clone();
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
                let insp = inspect_lock_path(&lock, true, None, None, &fs, &clock).unwrap();
                assert_eq!(insp.kind, InspectionKind::Absent);
                // Live non-empty dir with ESTALE on owner -> raises ESTALE when raise_on_error=true!
                let _tok = plant_lock(&lock, &live.build_owner_identity());
                fs.hooks.lock().unwrap().listdir = None;
                let err = inspect_lock_path(&lock, true, None, None, &fs, &clock).unwrap_err();
                assert!(is_estale_error(&err));
            },
        ),
        ("nfs-negative-dentry-revalidation-ensure-locktmp", |lock| {
            let fs = FaultFs::nfs();
            let clock = FakeClock::new();
            let locktmp = protocol::locktmp_dir(&lock);
            std::fs::create_dir(&locktmp).unwrap();
            let lt_c = locktmp.clone();
            let seen_parent_list = Arc::new(AtomicBool::new(false));
            let seen2 = Arc::clone(&seen_parent_list);
            let parent = lock.parent().unwrap().to_path_buf();
            fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, real| {
                if p == parent {
                    seen_parent_list.store(true, Ordering::Release);
                }
                Some(real.listdir(p))
            }));
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == lt_c && !seen2.load(Ordering::Acquire) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert_eq!(
                ensure_locktmp_dir(&lock, None, &fs, &clock).unwrap(),
                locktmp
            );
        }),
        ("estale-locktmp-dentry", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let locktmp = protocol::locktmp_dir(&lock);
            std::fs::create_dir(&locktmp).unwrap();
            let lt_c = locktmp.clone();
            // Persistent ESTALE on .locktmp during release falls back to direct unlink!
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == lt_c {
                    return Some(Err(err_estale()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            assert!(!lock.exists());
        }),
        ("acquire-recovers-from-stale-cached-locktmp", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let refreshed = Arc::new(AtomicBool::new(false));
            let ref2 = Arc::clone(&refreshed);
            let lt = protocol::locktmp_dir(&lock);
            let lt_c = lt.clone();
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                if p == lt_c {
                    refreshed.store(true, Ordering::Release);
                }
                Some(Ok(()))
            }));
            let lt_c2 = lt.clone();
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(lt_c2.as_path()) && !ref2.load(Ordering::Acquire) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("release-recovers-from-stale-cached-locktmp", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let refreshed = Arc::new(AtomicBool::new(false));
            let ref2 = Arc::clone(&refreshed);
            let lt = protocol::locktmp_dir(&lock);
            fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                if p == lt {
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
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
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
                plant_lock(&lock, &live.make_dead_owner());
                let fresh = Arc::new(AtomicBool::new(false));
                let (parent, path) = (lock.parent().unwrap().to_path_buf(), lock.clone());
                let mut hooks = fs.hooks.lock().unwrap();
                show(&mut hooks, Arc::clone(&fresh), lock.clone());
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
                let clock = FakeClock::new();
                let locktmp = protocol::locktmp_dir(&lock);
                std::fs::create_dir(&locktmp).unwrap();
                let parent = lock.parent().unwrap().to_path_buf();
                let touched = Arc::new(AtomicBool::new(false));
                let touched2 = Arc::clone(&touched);
                fs.hooks.lock().unwrap().utime = Some(Box::new(move |p, _, _| {
                    if p == parent {
                        touched.store(true, Ordering::Release);
                    }
                    Some(Ok(()))
                }));
                let lt_c = locktmp.clone();
                fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                    if p == lt_c && !touched2.load(Ordering::Acquire) {
                        return Some(Err(err_enoent()));
                    }
                    None
                }));
                assert_eq!(
                    ensure_locktmp_dir(&lock, None, &fs, &clock).unwrap(),
                    locktmp
                );
            },
        ),
        // ==================== POSIX COMPAT ====================
        ("posix-eacces-eperm-cross-user-hint", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(200), &fs, &live, &clock).unwrap_err();
            assert!(err.to_string().contains("same user"), "got: {err}");
        }),
        ("contender-fails-fast-on-other-users-lock", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&lock, &live.build_owner_identity());
            let lock_c = lock.clone();
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                let mut st = real.lstat(p).ok()?;
                if p == lock_c {
                    st.uid = Some(9999);
                } else {
                    st.uid = Some(1000);
                }
                Some(Ok(st))
            }));
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap_err();
            assert!(matches!(err, LockError::Io { .. }));
            assert!(err.to_string().contains("uid 9999"));
            assert!(!protocol::locktmp_dir(&lock).exists());
        }),
        (
            "waiter-fails-fast-when-shutting-out-other-user-holder",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let _tok = plant_lock(&lock, &live.build_owner_identity());
                let lock_c = lock.clone();
                let lt_c = protocol::locktmp_dir(&lock);
                fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                    let mut st = real.lstat(p).ok()?;
                    if p == lock_c {
                        st.uid = Some(9999);
                        st.gid = Some(9999);
                    } else if p == lt_c {
                        st.uid = Some(1000);
                        st.gid = Some(1000);
                        st.mode = 0o700;
                    } else {
                        st.uid = Some(1000);
                    }
                    Some(Ok(st))
                }));
                let err = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock)
                    .unwrap_err();
                assert!(err.to_string().contains("could not release it"));
                // With POSIX ACL xattr present, waiter is NOT blocked.
                fs.xattrs
                    .lock()
                    .unwrap()
                    .push(String::from("system.posix_acl_access"));
                let err2 =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                assert!(matches!(err2, LockError::Timeout { .. }));
            },
        ),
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
        ("root-holder-not-shut-out-of-waiter-locktmp", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let _tok = plant_lock(&lock, &live.build_owner_identity());
            let lock_c = lock.clone();
            let lt_c = protocol::locktmp_dir(&lock);
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                let mut st = real.lstat(p).ok()?;
                if p == lock_c {
                    st.uid = Some(0);
                    st.gid = Some(0);
                } else if p == lt_c {
                    st.uid = Some(1000);
                    st.gid = Some(1000);
                    st.mode = 0o700;
                } else {
                    st.uid = Some(1000);
                }
                Some(Ok(st))
            }));
            let err =
                acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
            // Proceeds to timeout (NOT permission shutout).
            assert!(matches!(err, LockError::Timeout { .. }));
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
                let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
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
            // Advance past 75s refresh interval -> touches stage_dir.
            clock.advance(80.0);
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            assert!(
                fs.events()
                    .iter()
                    .any(|e| e.starts_with(&format!("utime:{}", sd.display())))
            );
            // Remove stage_dir mid-wait -> next refresh abandons and restages!
            std::fs::remove_dir_all(&sd).unwrap();
            clock.advance(80.0);
            assert!(!ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            assert!(ensure_fresh_stage(&mut state, &fs, &live, &clock).unwrap());
            let _ = std::fs::remove_dir_all(protocol::locktmp_dir(&lock_c));
        }),
        ("interrupted-stage-prune-detaches-first", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lt = protocol::locktmp_dir(&lock);
            let tok = "20200101T000000Z-000000-expired0001";
            let stage = lt.join(format!("stage-{tok}"));
            std::fs::create_dir_all(&stage).unwrap();
            std::fs::write(
                stage.join(protocol::owner_filename(tok)),
                protocol::serialize_owner_record("target.lock", tok, &live.build_owner_identity()),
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
                    300.0,
                    Some(clock.wall_time_s() + 1000.0),
                    &empty,
                    None,
                    &fs,
                    &clock,
                )
            }));
            assert!(res.is_err());
            // Paused acquirer trying to publish original stage-<tok> fails ENOENT, never publishes empty dir!
            assert!(RealFs.rename(&stage, &lock).is_err());
            assert!(!lock.exists());
        }),
        ("detach-first-clean-dir-stage-pruning", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lt = protocol::locktmp_dir(&lock);
            let tok = "20200101T000000Z-000000-detach0001";
            let stage = lt.join(format!("stage-{tok}"));
            std::fs::create_dir_all(&stage).unwrap();
            std::fs::write(
                stage.join(protocol::owner_filename(tok)),
                protocol::serialize_owner_record("target.lock", tok, &live.build_owner_identity()),
            )
            .unwrap();
            let empty = HashSet::new();
            assert!(prune_expired_sidecars(
                &lock,
                300.0,
                Some(clock.wall_time_s() + 1000.0),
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
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // Backdated mtime but fresh ctime on POSIX is NOT prematurely pruned!
            let st_fresh_ctime = StatInfo {
                is_dir: false,
                is_file: true,
                is_symlink_or_reparse: false,
                dev: 1,
                ino: 2,
                size: 100,
                mtime_s: 100.0,
                ctime_s: 990.0,
                uid: Some(1000),
                gid: Some(1000),
                mode: 0o664,
            };
            assert!(retire_receipt_age_s(&st_fresh_ctime, 1000.0, PlatformOs::Linux) < 300.0);
            assert!(retire_receipt_age_s(&st_fresh_ctime, 1000.0, PlatformOs::Win32) > 300.0);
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
            assert!(!protocol::locktmp_dir(&lock).exists());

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
            let lock_c = lock.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_enoent()));
                }
                None
            }));
            let lease = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
            assert!(lock.join(protocol::owner_filename(lease.token())).is_file());
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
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
                    .any(|e| e.starts_with(&format!("utime:{}", lock.display())))
            );
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            // Panic immediately after commit rolls back the committed lock!
            let fs2 = FaultFs::new(PlatformOs::Linux);
            let lock_c = lock.clone();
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
            assert!(!lock.exists());
        }),
        ("post-commit-interrupt", |lock| {
            // Post-commit interrupt releases our token; pre-commit interrupt preserves existing holder.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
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
            assert!(!lock.exists());

            // Pre-commit interrupt preserves existing holder!
            let holder_tok = plant_lock(&lock, &live.build_owner_identity());
            let fs2 = FaultFs::new(PlatformOs::Linux);
            fs2.hooks.lock().unwrap().rename =
                Some(Box::new(|_, _, _| panic!("pre-commit interrupt")));
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
                }))
                .is_err()
            );
            assert!(lock.join(protocol::owner_filename(&holder_tok)).is_file());
        }),
        ("ambiguous-post-rename-eio-reconciles", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                    return Some(Err(err_eio()));
                }
                None
            }));
            assert!(acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).is_err());
            assert!(!lock.exists());

            // Pre-rename EIO preserves existing holder!
            let holder_tok = plant_lock(&lock, &live.build_owner_identity());
            let fs2 = FaultFs::new(PlatformOs::Linux);
            fs2.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eio()))));
            assert!(acquire_xflock_with_ops(&lock, &opts_fast(0), &fs2, &live, &clock).is_err());
            assert!(lock.join(protocol::owner_filename(&holder_tok)).is_file());
            std::fs::remove_dir_all(&lock).unwrap();

            // The stage still looks staged after the rename that ran: even its timestamps change by
            // the old name. That proves nothing, so the lock is rolled back all the same.
            for err in [err_eio, err_etimedout] {
                let fs = FaultFs::nfs();
                show_stage_from_client_cache(&fs, &lock, true);
                fs.hooks.lock().unwrap().utime = Some(Box::new(|_, _, _| Some(Ok(()))));
                publish_applies_then_reports(&fs, &lock, err, 0);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                assert!(matches!(failure, LockError::Io { .. }), "{failure:?}");
                assert!(!failure.to_string().contains(MAY_HOLD_NOTE), "{failure}");
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("locktmp-concurrent-rmdir-race", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lt = protocol::locktmp_dir(&lock);
            let lt_c = lt.clone();
            let n = AtomicUsize::new(0);
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(lt_c.as_path()) {
                    match n.fetch_add(1, Ordering::AcqRel) {
                        0 => return Some(Err(err_enoent())),
                        1 => return Some(Err(err_einval())),
                        2 => return Some(Err(err_estale())),
                        _ => {}
                    }
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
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
                let lock_c = lock.clone();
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
                match acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock) {
                    Ok(lease) => {
                        assert!(commit_on_disk);
                        assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
                        std::mem::forget(lease);
                    }
                    Err(_) => {
                        assert!(!lock.exists(), "orphan lock left behind");
                    }
                }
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
            let lt = protocol::locktmp_dir(&lock);
            let lt_c = lt.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(lt_c.as_path()) && !once.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_eexist()));
                }
                None
            }));
            let lease =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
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
                        let seen = inspect_lock_path(&lock, true, None, None, fs, clock).unwrap();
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
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);

            let fs2 = FaultFs::new(PlatformOs::Linux);
            let lease2 =
                acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock).unwrap();
            assert!(!fs2.events().iter().any(|e| e.starts_with("fsync_dir:")));
            assert!(retire_lock(&lock, lease2.token(), None, &fs2, &clock).unwrap());
            std::mem::forget(lease2);
        }),
        ("failed-acquire-unreconciled-names-token", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                    real.rename(src, dst).unwrap();
                }
                Some(Err(err_eio()))
            }));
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
                let lt = protocol::locktmp_dir(&lock);
                std::fs::create_dir_all(&lt).unwrap();
                fs2.hooks.lock().unwrap().scan_dir =
                    Some(Box::new(|_, _, _| panic!("interrupt in prune")));
                assert!(
                    catch_unwind(AssertUnwindSafe(|| {
                        acquire_xflock_with_ops(&lock, &opts_fast(500), &fs2, &live, &clock)
                    }))
                    .is_err()
                );
                assert!(!lock.exists());
            },
        ),
        (
            "empty-lock-recovery-platform-agnostic-and-win-delete-pending",
            |lock| {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                std::fs::create_dir(&lock).unwrap();
                let lock_c = lock.clone();
                // Windows rename onto existing empty dir fails EEXIST -> rmdir clears it even at timeout=0!
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, dst, _| {
                    if dst == lock_c && dst.exists() {
                        return Some(Err(err_eexist()));
                    }
                    None
                }));
                let lease =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
                assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
                std::mem::forget(lease);

                // An empty <lock> that cannot be removed is a lock that is changing hands.
                std::fs::create_dir(&lock).unwrap();
                let fs = FaultFs::windows();
                fail_calls(&fs, Call::Rename, &lock, |_| true, err_eexist);
                fail_calls(&fs, Call::Rmdir, &lock, |_| true, err_ebusy);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                let LockError::Timeout { holder_state, .. } = &failure else {
                    panic!("{failure:?}");
                };
                assert_eq!(*holder_state, LockHolderState::Contended, "{failure}");
                std::fs::remove_dir(&lock).unwrap();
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

            // Contrast: persistent EACCES onto absent fails fast with cross-user hint.
            let fs2 = FaultFs::new(PlatformOs::Linux);
            let clock2 = FakeClock::new();
            fs2.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let err2 =
                acquire_xflock_with_ops(&lock, &opts_fast(1000), &fs2, &live, &clock2).unwrap_err();
            assert!(matches!(err2, LockError::Io { .. }));
            assert!(err2.to_string().contains("same user"));
        }),
        ("failed-empty-dir-rmdir-sleeps-with-jitter", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            std::fs::create_dir(&lock).unwrap();
            let lock_c = lock.clone();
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
                let lock_c = lock.clone();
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
                assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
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
                assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
                std::mem::forget(lease);
            },
        ),
        ("acquire-lost-reply-never-leaves-orphan-lock", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
            let lock_c2 = lock.clone();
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
                    assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
                    std::mem::forget(lease);
                }
                Err(_) => assert!(!lock.exists()),
            }
        }),
        ("staging-failure-honors-timeout-and-names-cause", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lt = protocol::locktmp_dir(&lock);
            let lt_c = lt.clone();
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p.parent() == Some(lt_c.as_path()) {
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
                let lock_c = lock.clone();
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if dst == lock_c && !once.swap(true, Ordering::AcqRel) {
                        real.rename(src, dst).unwrap();
                        return Some(Err(err_enotdir()));
                    }
                    None
                }));
                assert!(matches!(
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock),
                    Err(LockError::NotADirectory { .. })
                ));
                // Committed lock was rolled back cleanly!
                assert!(!lock.exists());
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
            let locktmp = protocol::locktmp_dir(&lock);
            for refused_is_locktmp in [false, true] {
                for refusal in [err_estale, err_eio, err_eperm] {
                    let make_fs = || {
                        let fs = FaultFs::nfs();
                        show_stage_from_client_cache(&fs, &lock, true);
                        let locktmp = locktmp.clone();
                        fs.hooks.lock().unwrap().utime = Some(Box::new(move |path, _, _| {
                            if (path == locktmp) == refused_is_locktmp {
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
        ("applied-publish-refused-unreadable-names-token", |lock| {
            for err in [err_enotempty, err_eacces] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let left = publish_applies_then_reports(&fs, &lock, err, usize::MAX);
                let failure =
                    acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap_err();
                left.store(0, Ordering::Release);
                assert!(matches!(failure, LockError::Timeout { .. }), "{failure:?}");
                let names = RealFs.listdir(&lock).unwrap();
                let token = protocol::match_owner_file(&names[0]).unwrap();
                assert_eq!(names.len(), 1);
                let message = failure.to_string();
                assert!(message.contains(MAY_HOLD_NOTE), "{message}");
                assert!(message.contains(token), "{message}");
                assert!(release_xflock_with_ops(&lock, token, &fs, &clock).unwrap());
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
                let token = plant_lock(&lock, &live.build_owner_identity());
                let record = lock.join(protocol::owner_filename(&token));
                if holder == "invalid" {
                    std::fs::write(&record, "{").unwrap();
                }
                if holder == "unreadable" {
                    let path = lock.clone();
                    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |listed, _| {
                        (listed == path).then(|| Err(err_eacces()))
                    }));
                }
                let state = || {
                    let modified = std::fs::metadata(&lock).unwrap().modified().unwrap();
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
                let listing = format!("listdir:{}", lock.display());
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
            fs.sticky_parent.store(true, Ordering::Release);
            let lock_c = lock.clone();
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                let mut st = real.lstat(p).ok()?;
                st.uid = Some(if p == lock_c { 9999 } else { 1000 });
                st.gid = Some(1000);
                st.mode = (st.mode & !0o777) | 0o775;
                Some(Ok(st))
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
                    assert!(message.contains("permission denied"));
                    assert!(message.contains("release_xflock("));
                }
                other => panic!("expected Timeout(Dead), got {other:?}"),
            }
        }),
        ("aba-two-waiters-reclaim", |lock| {
            // Waiter 2 begins retiring `dead_tok`; while Waiter 2 pauses at `rename(owner, retire)`,
            // Waiter 1 reclaims `dead_tok` and installs successor `S`. Waiter 2 resumes, hits ENOENT,
            // re-inspects, returns false, and never evicts successor `S`.
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let dead_tok = plant_lock(&lock, &live.make_dead_owner());
            let dead_owner_path = lock.join(protocol::owner_filename(&dead_tok));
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
            assert!(!retire_lock(&lock, &dead_tok, None, &fs, &clock).unwrap());
            assert!(intercepted.load(Ordering::Acquire));
            let succ_tok = succ_slot.lock().unwrap().clone();
            assert_ne!(succ_tok, "");
            assert!(lock.join(protocol::owner_filename(&succ_tok)).is_file());
            fs.hooks.lock().unwrap().rename = None;
            assert!(retire_lock(&lock, &succ_tok, None, &fs, &clock).unwrap());
        }),
        ("linux-hidepid2-and-ntp-btime-immune", |_| {
            // hidepid=2: /proc/<pid>/stat unavailable -> kill(pid, 0) Alive without start_ticks -> Unverified (never Dead).
            let v1 = protocol::evaluate_pid_probe(
                PlatformOs::Linux,
                PidProbeOutcome {
                    state: PidProbeState::Alive,
                    actual_create_time: None,
                    actual_start_ticks: None,
                },
                Some(1_700_000_000.0),
                Some(500),
            );
            assert_eq!(v1, PidIdentityVerdict::Unverified);
            // NTP btime jump forward: start_ticks still matches -> Verified!
            let v2 = protocol::evaluate_pid_probe(
                PlatformOs::Linux,
                PidProbeOutcome {
                    state: PidProbeState::Alive,
                    actual_create_time: Some(1_700_003_600.0),
                    actual_start_ticks: Some(500),
                },
                Some(1_700_000_000.0),
                Some(500),
            );
            assert_eq!(v2, PidIdentityVerdict::Verified);
        }),
        ("reclaim-denial-distinguishes-own-vs-other-uid", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.make_dead_owner());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let mut insp = inspect_lock_path(&lock, true, Some(&tok), None, &fs, &clock).unwrap();
            insp.uid = Some(1000);
            // Same UID -> Failed (transient)
            assert_eq!(
                reclaim_dead_lock(
                    &lock,
                    &insp,
                    Some(1000),
                    Some(clock.monotonic_s()),
                    &fs,
                    &clock
                ),
                ReclaimOutcome::Failed
            );
            // Different UID -> Denied (cross-user)
            insp.uid = Some(2000);
            assert_eq!(
                reclaim_dead_lock(
                    &lock,
                    &insp,
                    Some(1000),
                    Some(clock.monotonic_s()),
                    &fs,
                    &clock
                ),
                ReclaimOutcome::Denied
            );
        }),
        ("sticky-parent-cross-user-reclaim-denied", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            fs.sticky_parent.store(true, Ordering::Release);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.make_dead_owner());
            let mut insp = inspect_lock_path(&lock, true, Some(&tok), None, &fs, &clock).unwrap();
            insp.uid = Some(2000);
            assert_eq!(
                reclaim_dead_lock(&lock, &insp, Some(1000), None, &fs, &clock),
                ReclaimOutcome::Denied
            );
            assert!(lock.join(protocol::owner_filename(&tok)).is_file());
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
                    host: &owner.host,
                    machine_id: owner.machine_id.as_deref(),
                    pidns: owner.pidns.as_deref(),
                    boot_id: owner.boot_id.as_deref(),
                    timens: Some(protocol::TIMENS_UNSUPPORTED),
                },
                None,
            );
            assert_eq!(d_ok.action, LivenessAction::NeedPidProbe);
            // EACCES -> timens == None -> fails closed to Unknown!
            let d_err = protocol::evaluate_liveness_scope(
                &owner,
                &LocalLivenessScope {
                    platform: PlatformOs::Linux,
                    host: &owner.host,
                    machine_id: owner.machine_id.as_deref(),
                    pidns: owner.pidns.as_deref(),
                    boot_id: owner.boot_id.as_deref(),
                    timens: None,
                },
                None,
            );
            assert_eq!(d_err.action, LivenessAction::Unknown);
        }),
        ("win-wait-for-single-object-still-active-259", |_| {
            // WAIT_OBJECT_0 proves exit -> Dead even when exit code would be STILL_ACTIVE (259).
            let dead = protocol::evaluate_pid_probe(
                PlatformOs::Win32,
                PidProbeOutcome {
                    state: PidProbeState::Dead,
                    actual_create_time: None,
                    actual_start_ticks: None,
                },
                Some(1_700_000_000.0),
                None,
            );
            assert_eq!(dead, PidIdentityVerdict::Dead);
            // SYNCHRONIZE denied fallback -> Alive with no create_time -> Unverified (never Dead).
            let unv = protocol::evaluate_pid_probe(
                PlatformOs::Win32,
                PidProbeOutcome {
                    state: PidProbeState::Alive,
                    actual_create_time: None,
                    actual_start_ticks: None,
                },
                Some(1_700_000_000.0),
                None,
            );
            assert_eq!(unv, PidIdentityVerdict::Unverified);
        }),
        ("sticky-parent-overflowuid", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            fs.sticky_parent.store(true, Ordering::Release);
            *fs.overflow_uid.lock().unwrap() = Some(65534);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.make_dead_owner());
            let mut insp = inspect_lock_path(&lock, true, Some(&tok), None, &fs, &clock).unwrap();
            insp.uid = Some(65534);
            assert_eq!(
                reclaim_dead_lock(&lock, &insp, Some(65534), None, &fs, &clock),
                ReclaimOutcome::Denied
            );
        }),
        // ==================== RELEASE / RETIRE ====================
        ("release-unreadable-lock-or-owner-raises-oserror", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).is_err());
            fs.hooks.lock().unwrap().read_regular = None;
            fs.hooks.lock().unwrap().listdir = Some(Box::new(|_, _| Some(Err(err_eacces()))));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).is_err());
        }),
        (
            "displaced-release-symlink-touch-and-stale-fd-order",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let succ_tok = plant_lock(&lock, &live.build_owner_identity());
                let old_tok = "20261219T143012Z-000001-displaced001";
                assert!(!retire_lock(&lock, old_tok, None, &fs, &clock).unwrap());
                assert!(lock.join(protocol::owner_filename(&succ_tok)).is_file());
                // touch_dir_nofollow refuses symlinks.
                let fake_link = lock.with_file_name("link_dir");
                fs.hooks.lock().unwrap().lstat = Some(Box::new(|_, _| {
                    Some(Ok(StatInfo {
                        is_dir: false,
                        is_file: false,
                        is_symlink_or_reparse: true,
                        dev: 1,
                        ino: 1,
                        size: 0,
                        mtime_s: 0.0,
                        ctime_s: 0.0,
                        uid: None,
                        gid: None,
                        mode: 0,
                    }))
                }));
                assert!(!touch_dir_nofollow(&fs, &fake_link));
            },
        ),
        ("operator-release-unwritable-parent-or-erofs", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(|_, _, _| Some(Err(err_erofs()))));
            assert!(release_xflock_with_ops(&lock, &tok, &fs, &clock).is_err());
            assert!(lock.join(protocol::owner_filename(&tok)).is_file());
        }),
        (
            "delayed-self-release-subprocess-preserves-successor",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok1 = plant_lock(&lock, &live.build_owner_identity());
                let lock_c = lock.clone();
                let live_owner = live.build_owner_identity();
                let succ_tok_slot = Arc::new(Mutex::new(String::new()));
                let succ_slot2 = Arc::clone(&succ_tok_slot);
                let once = AtomicBool::new(false);
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    if !once.swap(true, Ordering::AcqRel) {
                        // Another process reclaims tok1 and publishes successor S right before our rename!
                        std::fs::remove_dir_all(&lock_c).unwrap();
                        let s = plant_lock(&lock_c, &live_owner);
                        *succ_slot2.lock().unwrap() = s;
                        return Some(real.rename(src, dst));
                    }
                    None
                }));
                assert!(!retire_lock(&lock, &tok1, None, &fs, &clock).unwrap());
                let s = succ_tok_slot.lock().unwrap().clone();
                assert!(lock.join(protocol::owner_filename(&s)).is_file());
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
            "release-live-path-lstat-eio-propagates-and-retries",
            |lock| {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let once = AtomicBool::new(false);
                let lock_c = lock.clone();
                fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                    if p == lock_c && !once.swap(true, Ordering::AcqRel) {
                        return Some(Err(err_eio()));
                    }
                    None
                }));
                assert!(retire_lock(&lock, &tok, None, &fs, &clock).is_err());
                assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());

                let local = || FaultFs::new(PlatformOs::Linux);
                for call in [Call::Lstat, Call::Listdir, Call::Read, Call::Unlink] {
                    let failed = release_meets_one_failure_at_each_call(&lock, local, |fs, nth| {
                        fail_calls(fs, call, &lock, move |n| n == nth, err_eio)
                    });
                    assert_ne!(failed, 0, "{call:?}");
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
        ("release-vanished-locktmp-recovery-and-exhaustion", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let once = AtomicBool::new(false);
            fs.hooks.lock().unwrap().rename = Some(Box::new(move |_, _, _| {
                if !once.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());

            // Persistent exhaustion raises OSError and leaves lock intact.
            let tok2 = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_enoent()))));
            let err =
                retire_lock(&lock, &tok2, Some(clock.monotonic_s()), &fs, &clock).unwrap_err();
            assert!(err.to_string().contains("vanished during release"));
            assert!(lock.join(protocol::owner_filename(&tok2)).is_file());
        }),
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
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            assert!(!lock.exists());
            assert!(!protocol::locktmp_dir(&lock).exists());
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
                assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            }
        }),
        ("persistent-release-denial-raises-with-hint", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let err = release_checked_with_ops(&lock, &tok, None, &fs, &clock).unwrap_err();
            assert!(err.to_string().contains("same user"), "got: {err}");
            assert!(lock.join(protocol::owner_filename(&tok)).is_file());
        }),
        ("delayed-operator-stale-name-preserves-successor", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let succ_tok = plant_lock(&lock, &live.build_owner_identity());
            let stale_tok = "20261219T143012Z-000001-staledead01";
            assert!(!release_xflock_with_ops(&lock, stale_tok, &fs, &clock).unwrap());
            assert!(lock.join(protocol::owner_filename(&succ_tok)).is_file());
        }),
        (
            "release-ordering-zero-open-dir-fds-and-nfs-silly-rename",
            |lock| {
                let fs = FaultFs::nfs();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let lt = protocol::locktmp_dir(&lock);
                std::fs::create_dir_all(&lt).unwrap();
                let silly = lt.join(".nfs0000000001");
                std::fs::write(&silly, b"silly").unwrap();
                assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
                let ev = fs.events();
                let idx_rmdir_lock = ev
                    .iter()
                    .position(|e| e == &format!("rmdir:{}", lock.display()))
                    .unwrap();
                let idx_unlink_retire = ev
                    .iter()
                    .position(|e| e.starts_with("unlink:") && e.contains("retire-"))
                    .unwrap();
                let idx_rmdir_lt = ev
                    .iter()
                    .rposition(|e| e == &format!("rmdir:{}", lt.display()))
                    .unwrap();
                assert!(idx_rmdir_lock < idx_unlink_retire && idx_unlink_retire < idx_rmdir_lt);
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
            assert!(retire_lock(&lock, &tok, Some(long_deadline), &fs, &clock).is_err());
            assert!(clock.total_slept() <= 1.2, "slept {}", clock.total_slept());
        }),
        ("release-successor-before-rmdir-returns-true", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let lock_c = lock.clone();
            let live_owner = live.build_owner_identity();
            fs.hooks.lock().unwrap().rmdir = Some(Box::new(move |p, _| {
                if p == lock_c {
                    // Successor acquires right before rmdir!
                    let _ = plant_lock(&lock_c, &live_owner);
                    return Some(Err(err_enotempty()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
        }),
        ("release-full-disk-direct-unlink-fallback", |lock| {
            for mk_err in [err_enospc, err_edquot, err_eacces, err_eperm] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let lt = protocol::locktmp_dir(&lock);
                fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                    if p == lt {
                        return Some(Err(mk_err()));
                    }
                    None
                }));
                assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
                assert!(!lock.exists());
            }

            // `.locktmp` is there, but another user owns it: nothing can be moved into it.
            for denied in [err_eacces, err_eperm] {
                let fs = FaultFs::new(PlatformOs::Linux);
                let (live, clock) = (FakeLiveness::new(), FakeClock::new());
                let token = plant_lock(&lock, &live.build_owner_identity());
                let locktmp = protocol::locktmp_dir(&lock);
                let theirs = locktmp.join("stage-20261219T143012Z-000001-theirs000001");
                std::fs::create_dir_all(&theirs).unwrap();
                fs.access_wx_val.store(false, Ordering::Release);
                fail_calls(&fs, Call::Rename, &locktmp, |_| true, denied);
                assert!(retire_lock(&lock, &token, None, &fs, &clock).unwrap());
                assert!(!lock.exists());
                assert!(theirs.is_dir());
                std::fs::remove_dir_all(&locktmp).unwrap();
            }
        }),
        ("release-rename-enospc-fallback-and-body-note", |lock| {
            let fs = FaultFs::new(PlatformOs::Linux);
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            std::fs::create_dir_all(protocol::locktmp_dir(&lock)).unwrap();
            fs.hooks.lock().unwrap().rename = Some(Box::new(|_, _, _| Some(Err(err_enospc()))));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            assert!(!lock.exists());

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
            let _ = std::fs::remove_dir_all(protocol::locktmp_dir(&lock));

            // The disk is full only after the rename was refused once, or ran without saying so
            // while the client still shows the record.
            for ran in [false, true] {
                let fs = FaultFs::nfs();
                let clock = FakeClock::new();
                let token = plant_lock(&lock, &live.build_owner_identity());
                let locktmp = protocol::locktmp_dir(&lock);
                let (renamed, path) = (Arc::new(AtomicBool::new(false)), lock.clone());
                let (full, stale) = (Arc::clone(&renamed), Arc::clone(&renamed));
                let record = std::fs::read(lock.join(protocol::owner_filename(&token))).unwrap();
                let listed = vec![protocol::owner_filename(&token)];
                let mut hooks = fs.hooks.lock().unwrap();
                hooks.rename = Some(Box::new(move |from, to, real| {
                    if ran {
                        real.rename(from, to).unwrap();
                    }
                    renamed.store(true, Ordering::Release);
                    Some(Err(err_ebusy()))
                }));
                hooks.mkdir = Some(Box::new(move |at, _, _| {
                    (at == locktmp && full.load(Ordering::Acquire)).then(|| Err(err_enospc()))
                }));
                if ran {
                    let (again, lock) = (Arc::clone(&stale), lock.clone());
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
                let released = retire_lock(&lock, &token, None, &fs, &clock);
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
            let lock_c = lock.clone();
            // Simulate remount changing (st_dev, st_ino).
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
                if p == lock_c {
                    let mut st = real.lstat(p).ok()?;
                    st.dev += 42;
                    st.ino += 9999;
                    return Some(Ok(st));
                }
                None
            }));
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("with-block-wrong-loss-retryable-by-token", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let lock_c = lock.clone();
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
            assert!(!lock.exists());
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
                let lt = protocol::locktmp_dir(&lock);
                let mut first_read = first_read;
                fs.hooks.lock().unwrap().rename = Some(Box::new(move |src, dst, real| {
                    real.rename(src, dst).unwrap();
                    Some(Err(reported()))
                }));
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |p, _, _| {
                    if p.starts_with(&lt) {
                        return first_read.take().map(|make| Err(make()));
                    }
                    None
                }));
                let released = retire_lock(&lock, &tok, None, &fs, &clock);
                assert!(
                    matches!(released, Ok(true)),
                    "{:?}: {released:?}",
                    reported()
                );
                assert_eq!(count_events(&fs, "rename:"), 1, "{:?}", reported());
                assert_dir_empty(lock.parent().unwrap());
            }
        }),
        ("full-disk-release-survives-one-wrong-enoent", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let lt = protocol::locktmp_dir(&lock);
            fs.hooks.lock().unwrap().mkdir = Some(Box::new(move |p, _, _| {
                if p == lt {
                    return Some(Err(err_enospc()));
                }
                None
            }));
            let once_unlink = AtomicBool::new(false);
            fs.hooks.lock().unwrap().unlink = Some(Box::new(move |_, _| {
                if !once_unlink.swap(true, Ordering::AcqRel) {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            assert!(!lock.exists());
        }),
        ("release-survives-two-wrong-enoent-answers", |lock| {
            let fs = FaultFs::nfs();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok = plant_lock(&lock, &live.build_owner_identity());
            let misses = AtomicUsize::new(0);
            let lock_c = lock.clone();
            fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, _| {
                if p == lock_c && misses.fetch_add(1, Ordering::AcqRel) < 2 {
                    return Some(Err(err_enoent()));
                }
                None
            }));
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            assert!(!lock.exists());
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
            assert!(retire_lock(&lock, &tok, None, &fs, &clock).unwrap());
            assert!(!lock.exists());
        }),
        ("release-survives-one-wrong-lstat-or-listdir", |lock| {
            for call in [Call::Lstat, Call::Listdir, Call::Read] {
                let failed =
                    release_meets_one_failure_at_each_call(&lock, FaultFs::nfs, |fs, nth| {
                        fail_calls(fs, call, &lock, move |n| n == nth, err_enoent)
                    });
                assert_eq!(failed, 0, "{call:?}");
            }
            let failed = release_meets_one_failure_at_each_call(&lock, FaultFs::nfs, |fs, nth| {
                let calls = Arc::new(AtomicUsize::new(0));
                let (seen, path) = (Arc::clone(&calls), lock.clone());
                fs.hooks.lock().unwrap().listdir = Some(Box::new(move |at, _| {
                    (at == path && seen.fetch_add(1, Ordering::AcqRel) == nth)
                        .then(|| Ok(Vec::new()))
                }));
                calls
            });
            assert_eq!(failed, 0);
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
            let insp_ok = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp_ok.kind, InspectionKind::Valid);
            assert_eq!(insp_ok.token(), Some(tok.as_str()));
            // 2. Non-permission transient OSError during owner read when lock concurrently
            // vanishes re-lstats cleanly as Absent (not false Invalid/Unexpected).
            let lock_vanish = lock.clone();
            fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                let _ = std::fs::remove_dir_all(&lock_vanish);
                Some(Err(io::Error::other("transient race")))
            }));
            let insp_gone = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp_gone.kind, InspectionKind::Absent);
            fs.hooks.lock().unwrap().read_regular = None;
            // 3. Oversized (>64 KiB) owner file fails closed as Unexpected.
            let tok2 = plant_lock(&lock, &live.build_owner_identity());
            std::fs::write(
                lock.join(protocol::owner_filename(&tok2)),
                vec![b' '; 65_537],
            )
            .unwrap();
            let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Unexpected);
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
            assert!(retire_lock(&lock, lease.token(), None, &fs, &clock).unwrap());
            std::mem::forget(lease);
        }),
        ("win-retry-reclaim-monotonicity-and-concurrency", |lock| {
            // History 1: Transient EACCES during retirement retry while successor S replaces lock
            // -> retry re-inspects, returns false, and never evicts successor S.
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let tok1 = plant_lock(&lock, &live.make_dead_owner());
            let once = AtomicBool::new(false);
            let lock_c = lock.clone();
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
            assert!(!retire_lock(&lock, &tok1, None, &fs, &clock).unwrap());
            let succ = succ_slot.lock().unwrap().clone();
            assert!(lock.join(protocol::owner_filename(&succ)).is_file());
            fs.hooks.lock().unwrap().rename = None;
            assert!(retire_lock(&lock, &succ, None, &fs, &clock).unwrap());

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
            assert!(!lock.exists());
            std::mem::forget(lease);
        }),
        ("win-path-alias-retirement-excludes-successor", |lock| {
            let fs = FaultFs::windows();
            let live = FakeLiveness::new();
            let clock = FakeClock::new();
            let succ = plant_lock(&lock, &live.build_owner_identity());
            assert!(
                !retire_lock(
                    &lock,
                    "20261219T143012Z-000001-oldtoken001",
                    None,
                    &fs,
                    &clock
                )
                .unwrap()
            );
            assert!(lock.join(protocol::owner_filename(&succ)).is_file());
        }),
        (
            "win-inspect-transient-permission-error-on-owner-record",
            |lock| {
                let fs = FaultFs::windows();
                let live = FakeLiveness::new();
                let clock = FakeClock::new();
                let tok = plant_lock(&lock, &live.build_owner_identity());
                let n = AtomicUsize::new(0);
                fs.hooks.lock().unwrap().read_regular = Some(Box::new(move |_, _, _| {
                    if n.fetch_add(1, Ordering::AcqRel) < 2 {
                        return Some(Err(err_eacces()));
                    }
                    None
                }));
                let insp = inspect_lock_path(&lock, true, Some(&tok), None, &fs, &clock).unwrap();
                assert_eq!(insp.kind, InspectionKind::Valid);
                assert_eq!(insp.token(), Some(tok.as_str()));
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
            let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp.kind, InspectionKind::Unexpected);

            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Ok(ReadRegularResult::Oversized))));
            let insp2 = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
            assert_eq!(insp2.kind, InspectionKind::Unexpected);

            fs.hooks.lock().unwrap().read_regular =
                Some(Box::new(|_, _, _| Some(Err(err_eacces()))));
            let insp3 = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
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
            host: &owner.host,
            machine_id: owner.machine_id.as_deref(),
            pidns: None,
            boot_id: owner.boot_id.as_deref(),
            timens: None,
        },
        Some(1_600_000_000.0),
    );
    assert_eq!(decision.action, LivenessAction::Unknown);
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
            host: &owner.host,
            machine_id: owner.machine_id.as_deref(),
            pidns: Some("pid:[4026539999]"),
            boot_id: Some("550e8400-e29b-41d4-a716-446655440000"),
            timens: None,
        },
        Some(1_600_000_000.0),
    );
    assert_eq!(decision.action, LivenessAction::Unknown);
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
            host: &owner.host,
            machine_id: owner.machine_id.as_deref(),
            pidns: Some(protocol::INITIAL_PIDNS),
            boot_id: Some("550e8400-e29b-41d4-a716-446655440000"),
            timens: None,
        },
        Some(1_600_000_000.0),
    );
    assert_eq!(decision.action, LivenessAction::NeedEarlierBootCheck);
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
    assert!(lock.join(protocol::owner_filename(lease.token())).is_file());

    // Restore parent's fork_generation -> parent releases cleanly.
    live.fork_gen.fetch_sub(1, Ordering::AcqRel);
    assert!(lease.release_with_ops(&fs, &live, &clock).unwrap());
    assert!(!lock.exists());
    std::mem::forget(lease);
}

#[test]
fn native_timeout_zero_no_disk_probe_and_acl_xattrs() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("audit_a.lock");
    let _tok = plant_lock(&lock, &live.build_owner_identity());
    assert!(acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).is_err());
    // Zero probe_fs_now retire-* probes on timeout=0!
    assert!(!fs.events().iter().any(|e| e.contains("retire-")));

    // ACL xattr allows cross-user waiting on .locktmp.
    let lt = protocol::locktmp_dir(&lock);
    std::fs::create_dir_all(&lt).unwrap();
    let mut insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
    insp.uid = Some(2000);
    insp.gid = Some(2000);
    let lt_c = lt.clone();
    fs.hooks.lock().unwrap().lstat = Some(Box::new(move |p, real| {
        let mut st = real.lstat(p).ok()?;
        if p == lt_c {
            st.uid = Some(1000);
            st.gid = Some(1000);
            st.mode = 0o700;
        }
        Some(Ok(st))
    }));
    assert!(locktmp_shuts_out_holder(&lock, &insp, &fs));
    fs.xattrs
        .lock()
        .unwrap()
        .push(String::from("system.nfs4_acl"));
    assert!(!locktmp_shuts_out_holder(&lock, &insp, &fs));
}

#[test]
fn native_prune_expired_sidecars_caps_work_and_drains() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("cap.lock");
    let lt = protocol::locktmp_dir(&lock);
    std::fs::create_dir_all(&lt).unwrap();
    for i in 0..80 {
        let f = lt.join(format!("retire-20200101T000000Z-000000-cap{i:04}.json"));
        std::fs::write(&f, b"").unwrap();
    }
    let future = clock.wall_time_s() + 10_000.0;
    let empty = HashSet::new();
    assert!(prune_expired_sidecars(
        &lock,
        300.0,
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    let remaining1 = std::fs::read_dir(&lt).unwrap().count();
    assert_eq!(remaining1, 16, "first pass must cap at 64 pruned entries");
    assert!(prune_expired_sidecars(
        &lock,
        300.0,
        Some(future),
        &empty,
        Some(64),
        &fs,
        &clock
    ));
    assert!(
        !lt.exists(),
        "second pass drains remaining 16 and removes empty .locktmp"
    );
}

/// A huge `.locktmp/` of names that xflock ignores does not slow down every acquire.
#[test]
fn native_prune_reads_a_bounded_number_of_names() {
    let limit = MAX_PRUNE_CANDIDATES_PER_ACQUIRE * MAX_PRUNE_SCAN_MULTIPLIER;
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let lt = protocol::locktmp_dir(&lock);
    std::fs::create_dir(&lt).unwrap();
    for i in 0..2 * limit {
        std::fs::write(lt.join(format!(".nfs{i:08x}")), b"").unwrap();
    }
    let reads = Arc::new(AtomicUsize::new(0));
    let (counter, scanned) = (Arc::clone(&reads), lt.clone());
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
    assert_eq!(std::fs::read_dir(&lt).unwrap().count(), 2 * limit);
}

#[test]
fn native_prune_keeps_sidecars_until_their_retention_ends() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let locktmp = protocol::locktmp_dir(&lock);
    let owner = live.build_owner_identity();
    // The stage of a slow acquirer, a stage that is being cleaned up, and a retire receipt.
    let tokens = [1, 2, 3].map(|n| format!("20261219T143012Z-000001-sidecar{n:05}"));
    let stage = locktmp.join(format!("stage-{}", tokens[0]));
    let clean = locktmp.join(format!("clean-{}", tokens[1]));
    let retire = locktmp.join(format!("retire-{}.json", tokens[2]));
    for (sidecar, token) in [(&stage, &tokens[0]), (&clean, &tokens[1])] {
        std::fs::create_dir_all(sidecar).unwrap();
        let record = protocol::serialize_owner_record("x.lock", token, &owner);
        std::fs::write(sidecar.join(protocol::owner_filename(token)), record).unwrap();
    }
    std::fs::write(&retire, b"").unwrap();
    let written = RealFs.lstat(&retire).unwrap().mtime_s;

    let prune = |now: f64| {
        let excluded = HashSet::new();
        prune_expired_sidecars(&lock, 300.0, Some(now), &excluded, None, &fs, &clock)
    };
    assert!(!prune(written + 299.0));
    assert!(stage.is_dir() && clean.is_dir() && retire.is_file());
    assert!(prune(written + 301.0));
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
    assert!(lock.join(protocol::owner_filename(&token)).is_file());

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
    let lt = protocol::locktmp_dir(&lock);
    std::fs::create_dir_all(&lt).unwrap();
    let expired_retire = lt.join("retire-20200101T000000Z-000000-q15exp01.json");
    std::fs::write(&expired_retire, b"").unwrap();

    // 1. timeout=0 skips sidecar pruning completely.
    let lease0 = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    assert!(expired_retire.is_file());
    assert!(retire_lock(&lock, lease0.token(), None, &fs, &clock).unwrap());
    std::mem::forget(lease0);

    // 2. timeout > 0 throttles pruning per retention_s / 4.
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

    // 3. Streaming scan advances past >64 unprunable foreign entries without starving expired sidecar!
    for i in 0..80 {
        std::fs::write(lt.join(format!("foreign-{i:04}.tmp")), b"keep").unwrap();
    }
    let future = clock.wall_time_s() + 10_000.0;
    let empty = HashSet::new();
    assert!(prune_expired_sidecars(
        &lock,
        300.0,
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
    // successive fast acquisitions remain monotonically ordered and open once the interval elapses.
    let lock_real = dir.path().join("q15_real_clock.lock");
    let lt_real = protocol::locktmp_dir(&lock_real);
    std::fs::create_dir_all(&lt_real).unwrap();
    // Keep `lt_real` non-empty so `prune_expired_sidecars` does not rmdir it after call #1.
    std::fs::write(lt_real.join("keep.tmp"), b"keep").unwrap();
    let real_clock_1 = RealClock::new();
    let mut real_state = AcquireState::new(lock_real.clone(), &opts_fast(500), &real_clock_1);
    real_state.retention_s = 0.08; // throttle interval = 0.02s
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

    // After the 20ms interval elapses, a fresh `RealClock::new()` reopens the throttle.
    std::thread::sleep(Duration::from_millis(30));
    let real_clock_3 = RealClock::new();
    let _ = maybe_prune_expired_sidecars(&real_state, &fs, &real_clock_3);
    let scans_3 = fs
        .events()
        .iter()
        .filter(|e| e.starts_with("scan:"))
        .count();
    assert_eq!(scans_3, scans_1 + 1);
}

#[test]
fn native_process_identity_cached_and_ticks_skip_btime() {
    // On Linux, comparing start_ticks never needs create_time (skips /proc/stat btime read).
    assert!(!protocol::need_create_time_for_probe(
        PlatformOs::Linux,
        Some(12345),
        Some(1_700_000_000.0),
    ));
    assert!(protocol::need_create_time_for_probe(
        PlatformOs::Linux,
        None,
        Some(1_700_000_000.0),
    ));
    assert!(protocol::need_create_time_for_probe(
        PlatformOs::Darwin,
        None,
        Some(1_700_000_000.0),
    ));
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
        &std::fs::read(lock.join(protocol::owner_filename(lease1.token()))).unwrap(),
        Some(lease1.token()),
    )
    .unwrap();
    assert_eq!(rec1.owner.host, "worker-01.test");
    assert!(retire_lock(&lock, lease1.token(), None, &fs, &clock).unwrap());
    std::mem::forget(lease1);

    // Simulate VM snapshot restore rotating hostname and machine_id without clearing cache!
    *live.host.lock().unwrap() = String::from("clone-02.test");
    *live.machine_id.lock().unwrap() = Some(String::from("187a414fec730e88463cc477533e4a54"));

    let lease2 = acquire_xflock_with_ops(&lock, &opts_fast(500), &fs, &live, &clock).unwrap();
    let rec2 = protocol::parse_owner_record(
        &std::fs::read(lock.join(protocol::owner_filename(lease2.token()))).unwrap(),
        Some(lease2.token()),
    )
    .unwrap();
    assert_eq!(rec2.owner.host, "clone-02.test");
    assert_eq!(
        rec2.owner.machine_id.as_deref(),
        Some("187a414fec730e88463cc477533e4a54")
    );
    assert!(retire_lock(&lock, lease2.token(), None, &fs, &clock).unwrap());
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

    let tok_t1 = plant_lock(&lock, &live.build_owner_identity());
    let mut state = AcquireState::new(lock.clone(), &opts_fast(500), &clock);
    state.token = String::from("20261219T143012Z-999999-zzzzzzzzzzzzzzzzzzzz");
    state.rename_attempted = true;
    state.stage_stat = Some(fs.lstat(&lock).unwrap());
    state.unsettled_tokens.push(tok_t1.clone());

    // Exhaust `RECONCILE_ATTEMPTS` (3) on `state.token` with EIO so `rollback_token(state.token)`
    // returns `(false, Some(note))`, then let `find_unsettled_token` + `rollback_token(T1)` run.
    let eio_calls = AtomicUsize::new(0);
    let lock_c = lock.clone();
    fs.hooks.lock().unwrap().listdir = Some(Box::new(move |p, _| {
        if p == lock_c && eio_calls.fetch_add(1, Ordering::AcqRel) < RECONCILE_ATTEMPTS {
            return Some(Err(err_eio()));
        }
        None
    }));
    let mut err = LockError::io(err_eio());
    rollback_failed_acquire(&state, Some(&mut err), &fs, &clock);
    // Unsettled token `T1` must have been rolled back off disk despite `state.token`'s EIO note!
    assert!(!lock.exists(), "unsettled token T1 must not be stranded");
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
    state2.stage_stat = Some(fs.lstat(&lock).unwrap());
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

    let fs = FaultFs::new(PlatformOs::Linux);
    fs.linux_smb.store(true, Ordering::Release);
    remember_smb_record(one, "t", b"record", &fs);
    assert_eq!(
        get_remembered_smb_record(one, "t").as_deref(),
        Some(&b"record"[..])
    );
    assert_eq!(get_remembered_smb_record(other, "t"), None);
    forget_smb_record(other, "t");
    assert!(get_remembered_smb_record(one, "t").is_some());
    forget_smb_record(one, "t");
    assert_eq!(get_remembered_smb_record(one, "t"), None);
}

// ---- Owner Records and Lock Names ----

const RECORD_TOKEN: &str = "20261219T143012Z-000001-record000001";

/// Put `raw` where the owner record of [`RECORD_TOKEN`] belongs, and return its path.
fn plant_record(lock_path: &Path, raw: &str) -> PathBuf {
    std::fs::create_dir(lock_path).unwrap();
    let record = lock_path.join(protocol::owner_filename(RECORD_TOKEN));
    std::fs::write(&record, raw).unwrap();
    record
}

/// Each record names a dead owner, but not in a form that proves it. So nobody may reclaim,
/// release, or prune it, and the timeout says what is wrong.
#[test]
fn malformed_owner_records_are_kept_and_reported() {
    let record = |format: &str, token: &str, owner: &str| {
        format!(r#"{{"format":"{format}","token":"{token}","owner":{owner}}}"#)
    };
    let good = "xflock/v1.0";
    let dead = r#"{"host":"worker-01.test","pid":99999}"#;
    let with_owner = |owner: &str| record(good, RECORD_TOKEN, owner);
    let digits = "9".repeat(5000);
    let nested = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    let bad_format = "unsupported lock format";
    let bad_owner = "invalid owner in owner-";
    let bad_json = "invalid owner-";
    let cases = [
        (record("xflock/v2.0", RECORD_TOKEN, dead), bad_format),
        (
            record(&format!("xflock/v{digits}.0"), RECORD_TOKEN, dead),
            bad_format,
        ),
        (
            record(&format!("xflock/v1.{digits}"), RECORD_TOKEN, dead),
            bad_format,
        ),
        (record(good, "abc_DEF-123", dead), "invalid token in owner-"),
        (
            with_owner(dead).replacen('{', &format!(r#"{{"x":{nested},"#), 1),
            bad_json,
        ),
        (nested, bad_json),
        (
            format!(r#"{{"format":"{good}","token":"{RECORD_TOKEN}","pid":99999,"host":"h"}}"#),
            bad_owner,
        ),
        (with_owner(r#""not an object""#), bad_owner),
        (with_owner(r#"{"host":"worker-01.test"}"#), bad_owner),
        (with_owner(r#"{"pid":99999}"#), bad_owner),
        (with_owner(r#"{"host":"","pid":99999}"#), bad_owner),
        (with_owner(r#"{"host":123,"pid":99999}"#), bad_owner),
        (
            with_owner(r#"{"host":"worker-01.test","pid":true}"#),
            bad_owner,
        ),
        (with_owner(&dead.replace("99999", &digits)), bad_owner),
        (
            with_owner(&dead.replace(
                "99999",
                &format!("99999,\"create_time\":1{}", "0".repeat(400)),
            )),
            bad_owner,
        ),
        (
            with_owner(&dead.replace("99999", r#"99999,"create_time":"1.0""#)),
            bad_owner,
        ),
        (
            with_owner(&dead.replace("99999", r#"99999,"start_ticks":-1"#)),
            bad_owner,
        ),
        (
            with_owner(&dead.replace("99999", r#"99999,"machine_id":123"#)),
            bad_owner,
        ),
    ];
    // The same record in good form is reclaimed.
    let cases = cases.into_iter().map(|(raw, detail)| (raw, Some(detail)));
    for (raw, detail) in cases.chain([(with_owner(dead), None)]) {
        let shown = &raw[..raw.len().min(120)];
        let fs = FaultFs::new(PlatformOs::Linux);
        let live = FakeLiveness::new();
        let clock = FakeClock::new();
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("x.lock");
        let path = plant_record(&lock, &raw);
        let acquired = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock);
        let Some(detail) = detail else {
            assert!(acquired.is_ok(), "{acquired:?}");
            continue;
        };
        let err = acquired.unwrap_err();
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
        let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
        assert_eq!(insp.kind, InspectionKind::Unexpected, "{shown}");
        assert!(insp.detail.len() < 200, "{shown}: {}", insp.detail);
        let released = release_xflock_with_ops(&lock, RECORD_TOKEN, &fs, &clock);
        assert!(released.is_err(), "{shown}: {released:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw, "{shown}");

        let locktmp = protocol::locktmp_dir(&lock);
        std::fs::create_dir_all(&locktmp).unwrap();
        let receipt = locktmp.join(format!("retire-{RECORD_TOKEN}.json"));
        std::fs::write(&receipt, &raw).unwrap();
        let later = Some(RealFs.lstat(&receipt).unwrap().mtime_s + 10_000.0);
        let none = HashSet::new();
        let pruned = prune_expired_sidecars(&lock, 300.0, later, &none, None, &fs, &clock);
        assert!(!pruned && receipt.is_file(), "{shown}");
    }
}

#[test]
fn minimal_and_newer_v1_records_are_valid() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let minimal = r#"{"host":"remote.example","pid":4242}"#;
    let raw = format!(r#"{{"format":"xflock/v1.0","token":"{RECORD_TOKEN}","owner":{minimal}}}"#);
    plant_record(&lock, &raw);
    let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
    assert_eq!(insp.kind, InspectionKind::Valid);
    let expected = OwnerIdentity {
        host: String::from("remote.example"),
        pid: 4242,
        machine_id: None,
        boot_id: None,
        pidns: None,
        timens: None,
        start_ticks: None,
        create_time: None,
    };
    assert_eq!(insp.owner(), Some(&expected));
    assert!(release_xflock_with_ops(&lock, RECORD_TOKEN, &fs, &clock).unwrap());

    // A dead owner that a later 1.x wrote, with members that this version does not know.
    let owner = r#"{"host":"worker-01.test","pid":99999,"container_name":"w","flag":true}"#;
    let raw = format!(
        r#"{{"format":"xflock/v1.1","token":"{RECORD_TOKEN}","meta":{{"tier":2}},"owner":{owner}}}"#
    );
    plant_record(&lock, &raw);
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
    assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
    assert_dir_empty(dir.path());
}

#[test]
fn written_record_has_exactly_the_schema_members() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("schema.lock");
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    let raw = std::fs::read(lock.join(protocol::owner_filename(held.token()))).unwrap();
    let record: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let members = |value: &serde_json::Value| -> BTreeSet<String> {
        value.as_object().unwrap().keys().cloned().collect()
    };
    let expected = |names: &[&str]| names.iter().map(ToString::to_string).collect();
    assert_eq!(
        members(&record),
        expected(&["format", "lock_name", "token", "owner"])
    );
    assert_eq!(
        members(&record["owner"]),
        expected(&[
            "pid",
            "host",
            "machine_id",
            "boot_id",
            "pidns",
            "timens",
            "create_time",
            "start_ticks",
        ])
    );
    assert_eq!(record["format"], "xflock/v1.0");
    assert_eq!(record["lock_name"], "schema.lock");
    assert_eq!(record["token"], held.token());
    assert_eq!(record["owner"]["pid"], std::process::id());
    assert!(held.release().unwrap());
}

#[test]
fn recorded_lock_name_never_rejects_a_record() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let names = [
        "",
        r#""lock_name":"","#,
        r#""lock_name":"a\u0000b.lock","#,
        r#""lock_name":"a/b.lock","#,
        r#""lock_name":"a\\b.lock","#,
        r#""lock_name":"..","#,
        r#""lock_name":".x.lock.locktmp","#,
        r#""lock_name":"trailing ","#,
        r#""lock_name":"nul.lock","#,
        r#""lock_name":"\ud800","#,
        r#""lock_name":17,"#,
    ];
    for name in names {
        let owner = r#"{"host":"worker-01.test","pid":99999}"#;
        let raw =
            format!(r#"{{"format":"xflock/v1.0",{name}"token":"{RECORD_TOKEN}","owner":{owner}}}"#);
        plant_record(&lock, &raw);
        let insp = inspect_lock_path(&lock, false, None, None, &fs, &clock).unwrap();
        assert_eq!(insp.kind, InspectionKind::Valid, "{name}");
        let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &live, &clock).unwrap();
        assert!(held.release_with_ops(&fs, &live, &clock).unwrap());
        assert_dir_empty(dir.path());
    }
}

#[test]
fn owner_file_without_a_generated_token_is_unexpected() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    std::fs::create_dir(&lock).unwrap();
    let entry = lock.join("owner-abc_DEF-123.json");
    let owner = FakeLiveness::new().make_dead_owner();
    let raw = protocol::serialize_owner_record("x.lock", "abc_DEF-123", &owner);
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
    assert!(!protocol::locktmp_dir(&lock).exists());
}

#[test]
fn unusable_lock_names_are_rejected_before_any_file_system_call() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let live = FakeLiveness::new();
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let too_long = "x".repeat(129);
    let names: [std::ffi::OsString; 10] = [
        &too_long,
        "my index.lock",
        "host:port.lock",
        "\u{e9}.lock",
        "index.lock\n",
        ".a.lock.locktmp",
        "-x.lock",
        "trailing.",
        "NUL",
        "con.lock",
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

    for name in [&"x".repeat(128), "_My-app_2..lock", "COM0.lock"] {
        let held = acquire_xflock(dir.path().join(name), &opts_fast(0)).unwrap();
        assert!(held.release().unwrap(), "{name}");
    }
    assert_dir_empty(dir.path());
}

/// Windows has only an estimate of the boot time, which a clock step changes too.
#[cfg(windows)]
#[test]
fn windows_reclaims_a_dead_owner_recorded_under_another_boot_estimate() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let own = RealLiveness.build_owner_identity();
    assert!(own.machine_id.is_some());
    let dead = OwnerIdentity {
        boot_id: Some(String::from("boot:1")),
        pid: 2_147_483_647,
        create_time: Some(100.0),
        ..own.clone()
    };
    plant_lock(&lock, &dead);
    let held = acquire_xflock(&lock, &opts_fast(0)).unwrap();
    assert!(held.release().unwrap());

    // A live PID without a recorded creation time is never reclaimed.
    let alive = OwnerIdentity {
        boot_id: Some(String::from("boot:1")),
        create_time: None,
        ..own
    };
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
    let arm: [fn(&mut FaultHooks); 2] = [
        |hooks| hooks.rename = Some(Box::new(|_, _, _| Some(Err(err_enoent())))),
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
    assert!(lock.join(protocol::owner_filename(held.token())).is_file());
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
    fail_renames(&fs);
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
            |_, lock| std::fs::write(protocol::locktmp_dir(lock), b"").unwrap(),
            "NotADirectory",
            true,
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
            |_, lock| std::fs::write(lock.join("foreign"), b"").unwrap(),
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
                let _ = std::fs::remove_file(protocol::locktmp_dir(&lock));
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
            owner_file = lock.join(protocol::owner_filename(held.token()));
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

/// Windows gives no ID for a lock that it does not let us open, and that can last as long as the
/// record cannot be read. The lock is still there, and a release must not say that it was lost.
#[test]
fn an_unknown_file_id_does_not_make_a_lock_look_replaced() {
    for unknown_after_read in [true, false] {
        let fs = FaultFs::new(PlatformOs::Linux);
        let (live, clock) = (FakeLiveness::new(), FakeClock::new());
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("x.lock");
        let token = plant_lock(&lock, &live.build_owner_identity());
        let after_read = Arc::new(AtomicBool::new(false));
        let (read, listed, path) = (after_read.clone(), after_read.clone(), lock.clone());
        let mut hooks = fs.hooks.lock().unwrap();
        hooks.listdir = Some(Box::new(move |_, _| {
            listed.store(false, Ordering::Release);
            None
        }));
        hooks.read_regular = Some(Box::new(move |_, _, _| {
            read.store(true, Ordering::Release);
            Some(Err(err_eio()))
        }));
        hooks.lstat = Some(Box::new(move |at, real| {
            let mut st = real.lstat(at).ok().filter(|_| at == path)?;
            let unknown = after_read.load(Ordering::Acquire) == unknown_after_read;
            (st.dev, st.ino) = if unknown { (0, 0) } else { (7, 7) };
            Some(Ok(st))
        }));
        drop(hooks);
        let released = retire_lock(&lock, &token, None, &fs, &clock);
        assert!(
            matches!(released, Err(LockError::Io { .. })),
            "{released:?}"
        );
        assert!(lock.join(protocol::owner_filename(&token)).is_file());
    }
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
        assert!(!lock.exists());
    }
}

#[test]
fn foreign_entries_leftover_marks_handle_released() {
    let fs = FaultFs::new(PlatformOs::Linux);
    let clock = FakeClock::new();
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("x.lock");
    let held = acquire_xflock_with_ops(&lock, &opts_fast(0), &fs, &RealLiveness, &clock).unwrap();
    let owner_file = lock.join(protocol::owner_filename(held.token()));
    let record = std::fs::read(&owner_file).unwrap();
    let foreign = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];
    for name in foreign.iter().rev() {
        std::fs::write(lock.join(name), b"").unwrap();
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
    inner.sticky_parent.store(true, Ordering::Release);
    inner.access_wx_val.store(false, Ordering::Release);
    *inner.overflow_uid.lock().unwrap() = Some(7);
    inner.xattrs.lock().unwrap().push(String::from("user.x"));
    assert_eq!(fs.platform_os(), PlatformOs::Win32);
    assert!(!fs.is_verified_local_filesystem(dir.path()));
    assert!(fs.is_linux_smb_filesystem(dir.path()));
    assert!(fs.parent_is_sticky(dir.path()));
    assert!(!fs.access_wx(dir.path()));
    assert_eq!(fs.linux_overflow_uid(), Some(7));
    assert_eq!(fs.list_xattr_names(dir.path()), ["user.x"]);
    assert_eq!(fs.realpath(&at("a")), inner.realpath(&at("a")));
}

#[test]
fn native_eintr_calls_are_reissued() {
    // For each case: whether release makes the interrupted call, and which call that is.
    let cases: [(bool, fn(&str) -> bool); 10] = [
        (false, |e| e.starts_with("mkdir:") && e.contains("stage-")),
        (false, |e| e.starts_with("write:")),
        (false, |e| e.starts_with("fsync_dir:")),
        (false, |e| e.starts_with("rename:") && e.ends_with("x.lock")),
        (true, |e| e.starts_with("lstat:") && e.ends_with("x.lock")),
        (true, |e| e.starts_with("read_regular:")),
        (true, |e| e.starts_with("utime:") && e.contains("owner-")),
        (true, |e| e.starts_with("retire_rename:")),
        (true, |e| e.starts_with("rmdir:") && e.ends_with("x.lock")),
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
        let stage = protocol::locktmp_dir(&lock).join(format!("stage-{}", held.token()));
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
    assert!(lock.join(protocol::owner_filename(held.token())).is_file());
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
