// Port of Python: python/src/xflock/_liveness.py

//! Layer 2 (scoped process liveness, Rule 6): async-signal-safe `pthread_atfork` fork
//! generation counter, fork-safe reentrant synchronization primitives, live host and
//! machine-ID reads, authentic boot-ID and Linux namespace probes, per-fork immutable
//! identity cache, and Rule 6 owner liveness evaluation.
//!
//! Imports only [`crate::protocol`] and [`crate::fs`].

use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread::{self, ThreadId};

use crate::fs::{FsOps, RealFs};
use crate::protocol::{
    self, EarlierBootVerdict, LivenessAction, LocalLivenessScope, OwnerIdentity,
    PidIdentityVerdict, PidProbeOutcome, PidProbeState, PlatformOs,
};

// ---- Async-Signal-Safe Fork Generation Tracking ----

static FORK_GEN: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
extern "C" fn on_fork_child() {
    // Strictly async-signal-safe: single atomic increment, zero locks, zero allocations.
    FORK_GEN.fetch_add(1, Ordering::Release);
}

/// Register the fork handler before the first use of the generation.
///
/// This takes no lock, since a child that is forked while another thread is in here would
/// inherit that lock and wait for it forever. So racing first calls may register the handler
/// more than once. That is harmless: generations are only compared for equality.
pub(crate) fn ensure_atfork_registered() {
    #[cfg(unix)]
    {
        static REGISTERED: AtomicBool = AtomicBool::new(false);
        if !REGISTERED.load(Ordering::Acquire) {
            #[expect(
                unsafe_code,
                reason = "Registering async-signal-safe pthread_atfork child handler"
            )]
            // SAFETY: `on_fork_child` only calls `AtomicU64::fetch_add` (async-signal-safe).
            let _ = unsafe { libc::pthread_atfork(None, None, Some(on_fork_child)) };
            // Only now, so that no thread goes on before a handler is registered.
            REGISTERED.store(true, Ordering::Release);
        }
    }
}

/// Return the current process's monotonic fork generation counter.
pub(crate) fn current_fork_generation() -> u64 {
    ensure_atfork_registered();
    FORK_GEN.load(Ordering::Acquire)
}

#[cfg(test)]
pub(crate) fn bump_fork_generation_for_test() -> u64 {
    ensure_atfork_registered();
    FORK_GEN.fetch_add(1, Ordering::AcqRel) + 1
}

// ---- Fork-Safe and Reentrant Synchronization Primitives ----

/// Same-thread reentrant mutex (mirroring Python's `threading.RLock`), preventing deadlocks
/// on reentrant same-thread calls while serializing concurrent threads.
pub(crate) struct ReentrantLock {
    state: Mutex<(Option<ThreadId>, usize)>,
    cvar: Condvar,
}

impl Default for ReentrantLock {
    fn default() -> Self {
        Self::new()
    }
}

impl ReentrantLock {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new((None, 0)),
            cvar: Condvar::new(),
        }
    }

    pub(crate) fn lock(&self) -> ReentrantLockGuard<'_> {
        let me = thread::current().id();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(owner) = guard.0 {
            if owner == me {
                break;
            }
            guard = self
                .cvar
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        guard.0 = Some(me);
        guard.1 += 1;
        ReentrantLockGuard { lock: self }
    }
}

pub(crate) struct ReentrantLockGuard<'a> {
    lock: &'a ReentrantLock,
}

impl Drop for ReentrantLockGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .lock
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.1 = guard.1.saturating_sub(1);
        if guard.1 == 0 {
            guard.0 = None;
            self.lock.cvar.notify_one();
        }
    }
}

struct ForkSlot<T> {
    fork_gen: u64,
    pid: u32,
    inner: T,
}

/// Process-local global container that lazily allocates a fresh `T::default()` whenever
/// `(fork_gen, pid)` changes — guaranteeing forked children (including native C `fork()`
/// calls that bypass `pthread_atfork`) never deadlock on a mutex held by another parent thread.
pub(crate) struct ForkSafe<T> {
    slot: AtomicPtr<ForkSlot<T>>,
    _marker: std::marker::PhantomData<T>,
}

impl<T: Default + Send + Sync> ForkSafe<T> {
    pub(crate) const fn new() -> Self {
        Self {
            slot: AtomicPtr::new(std::ptr::null_mut()),
            _marker: std::marker::PhantomData,
        }
    }

    pub(crate) fn get(&self) -> &T {
        let cur_gen = current_fork_generation();
        let cur_pid = std::process::id();
        loop {
            let ptr = self.slot.load(Ordering::Acquire);
            if !ptr.is_null() {
                #[expect(
                    unsafe_code,
                    reason = "Reading leaked ForkSlot pointer initialized for process lifetime"
                )]
                // SAFETY: Non-null pointers stored in `self.slot` are allocated via `Box::into_raw`
                // and intentionally never freed (replaced at most once per forked process).
                let slot = unsafe { &*ptr };
                if slot.fork_gen == cur_gen && slot.pid == cur_pid {
                    return &slot.inner;
                }
            }
            let fresh = Box::into_raw(Box::new(ForkSlot {
                fork_gen: cur_gen,
                pid: cur_pid,
                inner: T::default(),
            }));
            if self
                .slot
                .compare_exchange(ptr, fresh, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                #[expect(
                    unsafe_code,
                    reason = "Returning reference to newly published ForkSlot"
                )]
                // SAFETY: `fresh` was just created via `Box::into_raw` and published atomically.
                return unsafe { &(*fresh).inner };
            }
            // Another thread raced us in the same process: reclaim our unused allocation.
            #[expect(
                unsafe_code,
                reason = "Dropping unpublished Box allocation after CAS race loss"
            )]
            // SAFETY: `fresh` was never published to any other thread.
            unsafe {
                drop(Box::from_raw(fresh));
            }
        }
    }
}

// ---- Narrow Liveness Seam for Production & Fault Injection ----

/// Internal process-liveness seam implemented by [`RealLiveness`] and unit-test fakes.
pub(crate) trait LivenessOps: Send + Sync {
    fn current_pid(&self) -> u32;
    fn current_fork_generation(&self) -> u64;
    fn build_owner_identity(&self) -> OwnerIdentity;
    fn probe_owner_liveness(
        &self,
        owner: &OwnerIdentity,
        lock_path: Option<&Path>,
        token: Option<&str>,
    ) -> Option<bool>;
    fn pid_identity(&self, owner: &OwnerIdentity) -> PidIdentityVerdict;
}

/// Production [`LivenessOps`] implementation backed by OS primitives and [`RealFs`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RealLiveness;

// ---- Live Host, Machine, and Boot Identity Primitives ----

/// Read the live kernel hostname (never cached so hostname changes / VM snapshot restores show
/// immediately). Matches `uname().nodename` on POSIX and `ComputerNamePhysicalDnsHostname`
/// (untruncated mixed-case DNS host label, NOT 15-char uppercase `NetBIOS`) on Windows.
pub(crate) fn local_host() -> String {
    #[cfg(unix)]
    {
        let mut uts: libc::utsname = {
            #[expect(
                unsafe_code,
                reason = "Zero-initializing C struct utsname before libc::uname"
            )]
            // SAFETY: `libc::utsname` is a POD C struct.
            unsafe {
                std::mem::zeroed()
            }
        };
        #[expect(unsafe_code, reason = "Querying live POSIX uname(2) nodename")]
        // SAFETY: `uts` is valid mutable memory for `libc::uname`.
        if unsafe { libc::uname(&raw mut uts) } != 0 {
            return String::new();
        }
        #[expect(
            unsafe_code,
            reason = "Reading NUL-terminated nodename from successful uname(2)"
        )]
        // SAFETY: On success `uname(2)` populates `uts.nodename` with a NUL-terminated string.
        let cstr = unsafe { std::ffi::CStr::from_ptr(uts.nodename.as_ptr()) };
        cstr.to_str().unwrap_or("").to_owned()
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{
            ComputerNamePhysicalDnsHostname, GetComputerNameExW,
        };

        let mut size: u32 = 0;
        #[expect(
            unsafe_code,
            reason = "Querying required UTF-16 buffer length for DNS hostname"
        )]
        // SAFETY: NULL buffer with size 0 queries the required length.
        let _ = unsafe {
            GetComputerNameExW(
                ComputerNamePhysicalDnsHostname,
                std::ptr::null_mut(),
                &raw mut size,
            )
        };
        if size == 0 {
            return String::new();
        }
        let mut buf = vec![0u16; size as usize];
        #[expect(
            unsafe_code,
            reason = "Reading live Windows DNS hostname via GetComputerNameExW"
        )]
        // SAFETY: `buf` has capacity `size` UTF-16 code units.
        let ok = unsafe {
            GetComputerNameExW(
                ComputerNamePhysicalDnsHostname,
                buf.as_mut_ptr(),
                &raw mut size,
            )
        };
        if ok == 0 {
            return String::new();
        }
        buf.truncate(size as usize);
        String::from_utf16(&buf).unwrap_or_default()
    }
    #[cfg(not(any(unix, windows)))]
    {
        String::new()
    }
}

#[cfg(windows)]
struct RegKeyGuard(windows_sys::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        #[expect(unsafe_code, reason = "Closing opened Win32 registry key handle")]
        // SAFETY: `self.0` is a valid open HKEY handle.
        let _ = unsafe { windows_sys::Win32::System::Registry::RegCloseKey(self.0) };
    }
}

#[cfg(windows)]
struct ProcHandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for ProcHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[expect(unsafe_code, reason = "Closing owned Win32 process handle")]
            // SAFETY: `self.0` is an open handle from `OpenProcess`.
            let _ = unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// The first of `paths` that holds a valid machine ID.
#[cfg(target_os = "linux")]
fn linux_machine_id_from(paths: &[&Path]) -> Option<Vec<u8>> {
    paths
        .iter()
        .filter_map(|path| std::fs::read(path).ok())
        .find_map(|raw| protocol::normalize_linux_machine_id(&raw))
}

/// A `MachineGuid` that is not Unicode text gives no machine ID.
#[cfg(any(windows, test))]
fn machine_id_from_guid(units: &[u16]) -> Option<Vec<u8>> {
    protocol::normalize_windows_machine_id(&String::from_utf16(units).ok()?)
}

/// Read the raw platform machine identifier live (never cached).
pub(crate) fn platform_machine_id() -> Option<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        linux_machine_id_from(&["/etc/machine-id", "/var/lib/dbus/machine-id"].map(Path::new))
    }
    #[cfg(target_os = "macos")]
    {
        let mut uuid_buf = [0u8; 16];
        let wait = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        #[expect(
            unsafe_code,
            reason = "Querying macOS hardware UUID via libc::gethostuuid"
        )]
        // SAFETY: `uuid_buf` is 16 writable bytes and `wait` is a valid timespec.
        let rc = unsafe { libc::gethostuuid(uuid_buf.as_mut_ptr(), &raw const wait) };
        if rc == 0 {
            protocol::format_macos_machine_id(&uuid_buf)
        } else {
            None
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_SZ, RegOpenKeyExW,
            RegQueryValueExW,
        };

        let subkey: Vec<u16> = std::ffi::OsStr::new("SOFTWARE\\Microsoft\\Cryptography")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let value_name: Vec<u16> = std::ffi::OsStr::new("MachineGuid")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey: HKEY = std::ptr::null_mut();
        #[expect(
            unsafe_code,
            reason = "Opening HKLM\\SOFTWARE\\Microsoft\\Cryptography (64-bit view)"
        )]
        // SAFETY: `subkey` is NUL-terminated UTF-16 and `hkey` receives the opened registry key.
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &raw mut hkey,
            )
        };
        if open_rc != 0 || hkey.is_null() {
            return None;
        }

        let _guard = RegKeyGuard(hkey);

        let mut kind: u32 = 0;
        let mut byte_len: u32 = 0;
        #[expect(
            unsafe_code,
            reason = "Querying MachineGuid byte length from Windows registry"
        )]
        // SAFETY: `hkey` is open and `value_name` is NUL-terminated UTF-16.
        let q1 = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &raw mut kind,
                std::ptr::null_mut(),
                &raw mut byte_len,
            )
        };
        if q1 != 0 || kind != REG_SZ || byte_len == 0 || byte_len > 4096 {
            return None;
        }
        let u16_len = (byte_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        #[expect(
            clippy::cast_possible_truncation,
            reason = "buf length <= 2048 u16s fits in u32"
        )]
        let mut actual_bytes = (buf.len() * 2) as u32;
        #[expect(
            unsafe_code,
            reason = "Reading MachineGuid REG_SZ bytes from Windows registry"
        )]
        // SAFETY: `buf` has `actual_bytes` writable bytes.
        let q2 = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &raw mut kind,
                buf.as_mut_ptr().cast(),
                &raw mut actual_bytes,
            )
        };
        if q2 != 0 || kind != REG_SZ {
            return None;
        }
        buf.truncate((actual_bytes as usize) / 2);
        machine_id_from_guid(&buf)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// Return this machine's keyed `machine_id` (read live, never cached).
pub(crate) fn local_machine_id() -> Option<String> {
    let raw = platform_machine_id()?;
    (!raw.is_empty()).then(|| protocol::hash_machine_id(&raw))
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_boot_id_is_authentic(boot_id_path: &Path, mountinfo_path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(st) = std::fs::symlink_metadata(boot_id_path) else {
        return false;
    };
    if !st.file_type().is_file() {
        return false;
    }
    let Ok(proc_st) = std::fs::metadata("/proc") else {
        return false;
    };
    if st.dev() != proc_st.dev() {
        return false;
    }
    let Ok(raw_mi) = std::fs::read(mountinfo_path) else {
        return false;
    };
    let mi = String::from_utf8_lossy(&raw_mi);
    let Some(posix) = boot_id_path.to_str() else {
        return false;
    };
    !protocol::mountinfo_covers_path(&mi, posix)
}

#[cfg(target_os = "macos")]
fn macos_boottime() -> Option<(i64, i32)> {
    let mut tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut sz = std::mem::size_of::<libc::timeval>();
    #[expect(unsafe_code, reason = "Reading macOS kern.boottime via sysctlbyname")]
    // SAFETY: Name is NUL-terminated ASCII, `tv` is valid writable memory of size `sz`.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&raw mut tv).cast(),
            &raw mut sz,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && sz >= std::mem::size_of::<libc::timeval>() && tv.tv_sec > 0 {
        Some((tv.tv_sec, tv.tv_usec))
    } else {
        None
    }
}

/// Return the current OS boot-session identifier, or `None` if unavailable/inauthentic.
pub(crate) fn local_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let boot_path = Path::new("/proc/sys/kernel/random/boot_id");
        let mi_path = Path::new("/proc/self/mountinfo");
        if !linux_boot_id_is_authentic(boot_path, mi_path) {
            return None;
        }
        let raw = std::fs::read_to_string(boot_path).ok()?;
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
    #[cfg(target_os = "macos")]
    {
        let mut sz: libc::size_t = 0;
        #[expect(
            unsafe_code,
            reason = "Querying kern.bootsessionuuid length via sysctlbyname"
        )]
        // SAFETY: Name is NUL-terminated; NULL oldp queries buffer size.
        let rc1 = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                std::ptr::null_mut(),
                &raw mut sz,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc1 == 0 && sz > 0 && sz <= 256 {
            let mut buf = vec![0u8; sz];
            #[expect(unsafe_code, reason = "Reading kern.bootsessionuuid via sysctlbyname")]
            // SAFETY: `buf` has capacity `sz`.
            let rc2 = unsafe {
                libc::sysctlbyname(
                    c"kern.bootsessionuuid".as_ptr(),
                    buf.as_mut_ptr().cast(),
                    &raw mut sz,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc2 == 0 {
                let slice = &buf[..sz.min(buf.len())];
                let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                let val = String::from_utf8_lossy(&slice[..end]).trim().to_owned();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
        macos_boottime().map(|(sec, _)| format!("{}{sec}", protocol::BOOT_PREFIX))
    }
    #[cfg(windows)]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs_f64();
        #[expect(
            unsafe_code,
            reason = "Querying system uptime via Win32 GetTickCount64"
        )]
        // SAFETY: `GetTickCount64` has no preconditions.
        let ticks_ms = unsafe { GetTickCount64() };
        #[expect(
            clippy::cast_precision_loss,
            reason = "System uptime ms represented as f64 seconds"
        )]
        let uptime_s = (ticks_ms as f64) / 1000.0;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "Boot Unix seconds fit cleanly in i64"
        )]
        let boot_sec = (now - uptime_s).floor() as i64;
        Some(format!("{}{boot_sec}", protocol::BOOT_PREFIX))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// Return this host's current boot time as UTC Unix seconds (read live), or `None`.
pub(crate) fn get_current_boot_time_utc() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/proc/stat").ok()?;
        let btime = protocol::parse_linux_btime(&raw)?;
        #[expect(
            clippy::cast_precision_loss,
            reason = "btime Unix seconds fit cleanly in f64"
        )]
        Some(btime as f64)
    }
    #[cfg(target_os = "macos")]
    {
        let (sec, usec) = macos_boottime()?;
        if (0..1_000_000).contains(&usec) {
            #[expect(
                clippy::cast_precision_loss,
                reason = "Unix seconds fit cleanly in f64"
            )]
            Some((sec as f64) + f64::from(usec) / 1_000_000.0)
        } else {
            None
        }
    }
    #[cfg(windows)]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs_f64();
        #[expect(
            unsafe_code,
            reason = "Querying system uptime via Win32 GetTickCount64"
        )]
        // SAFETY: `GetTickCount64` has no preconditions.
        let ticks_ms = unsafe { GetTickCount64() };
        #[expect(
            clippy::cast_precision_loss,
            reason = "System uptime ms represented as f64 seconds"
        )]
        Some(now - (ticks_ms as f64) / 1000.0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

// ---- Linux Namespaces & Platform PID Probing ----

#[cfg(target_os = "linux")]
pub(crate) fn procfs_is_own_pidns() -> bool {
    let pid = std::process::id();
    let Ok(bytes) = std::fs::read("/proc/self/status") else {
        return false;
    };
    let status = String::from_utf8_lossy(&bytes);
    if let Some(own) = protocol::nstgid_names_only(&status, pid) {
        return own;
    }
    std::fs::read_link("/proc/self")
        .ok()
        .and_then(|p| p.to_str().map(str::to_owned))
        .is_some_and(|target| target == pid.to_string())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn procfs_is_own_pidns() -> bool {
    true
}

pub(crate) fn local_pidns(procfs_known_own: bool) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if !procfs_known_own && !procfs_is_own_pidns() {
            return None;
        }
        let target = std::fs::read_link("/proc/self/ns/pid").ok()?;
        let s = target.to_str()?.to_owned();
        (!s.is_empty()).then_some(s)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = procfs_known_own;
        None
    }
}

/// Return Linux time namespace (`Some("time:[...]")`), `Some("")` (`TIMENS_UNSUPPORTED`)
/// on kernels without time namespaces (`ENOENT`), or `None` on non-Linux / read errors (`EACCES`).
pub(crate) fn local_timens() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        local_timens_at(Path::new("/proc"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn local_timens_at(proc_root: &Path) -> Option<String> {
    for ns_path in ["thread-self/ns/time", "self/ns/time"] {
        match std::fs::read_link(proc_root.join(ns_path)) {
            Ok(target) => {
                let s = target.to_str()?.to_owned();
                return (!s.is_empty()).then_some(s);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(String::from(protocol::TIMENS_UNSUPPORTED))
}

#[cfg(target_os = "linux")]
fn linux_boot_time_s() -> Option<i64> {
    let raw = std::fs::read_to_string("/proc/stat").ok()?;
    protocol::parse_linux_btime(&raw)
}

#[cfg(target_os = "linux")]
fn linux_clk_tck() -> i64 {
    #[expect(unsafe_code, reason = "Reading POSIX _SC_CLK_TCK via libc::sysconf")]
    // SAFETY: `libc::sysconf(_SC_CLK_TCK)` has no preconditions.
    let val = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    #[allow(
        clippy::cast_lossless,
        clippy::unnecessary_cast,
        reason = "libc::c_long is i64 on 64-bit Linux and i32 on 32-bit Linux"
    )]
    if val > 0 { val as i64 } else { 0 }
}

#[cfg(target_os = "linux")]
fn platform_pid_info_at(
    proc_root: &Path,
    pid: u32,
    procfs_known_own: bool,
    need_create_time: bool,
) -> Option<(bool, Option<f64>, Option<u64>)> {
    if !procfs_known_own && !get_local_process_identity().procfs_own {
        return None;
    }
    // An unreadable entry proves nothing: `hidepid` hides live processes of other users.
    let raw = std::fs::read(proc_root.join(format!("{pid}/stat"))).ok()?;
    // The process may have chosen a `comm` that is not UTF-8.
    let raw = String::from_utf8_lossy(&raw);
    if !need_create_time {
        return protocol::parse_linux_proc_stat(&raw, 0, None);
    }
    protocol::parse_linux_proc_stat(&raw, linux_clk_tck(), linux_boot_time_s())
}

/// Query platform process state as `(alive, create_time_s, start_ticks)`, or `None` to fall back.
pub(crate) fn platform_pid_info(
    pid: u32,
    procfs_known_own: bool,
    need_create_time: bool,
) -> Option<(bool, Option<f64>, Option<u64>)> {
    #[cfg(target_os = "linux")]
    {
        platform_pid_info_at(Path::new("/proc"), pid, procfs_known_own, need_create_time)
    }
    #[cfg(target_os = "macos")]
    {
        const MACOS_SZOMB: u32 = 5;
        let _ = (procfs_known_own, need_create_time);

        let pid_i32 = libc::c_int::try_from(pid).ok()?;
        let mut info: libc::proc_bsdinfo = {
            #[expect(unsafe_code, reason = "Zero-initializing C struct proc_bsdinfo")]
            // SAFETY: `libc::proc_bsdinfo` is a POD C struct.
            unsafe {
                std::mem::zeroed()
            }
        };
        let expected_sz = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
        #[expect(
            unsafe_code,
            reason = "Clearing thread-local errno before macOS proc_pidinfo"
        )]
        // SAFETY: `libc::__error()` returns a valid pointer to this thread's `errno`.
        unsafe {
            *libc::__error() = 0;
        }
        #[expect(
            unsafe_code,
            reason = "Querying macOS process state and start time via proc_pidinfo"
        )]
        // SAFETY: `info` is valid mutable memory of size `expected_sz`.
        let ret = unsafe {
            libc::proc_pidinfo(
                pid_i32,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                expected_sz,
            )
        };
        if ret >= expected_sz {
            if info.pbi_status == MACOS_SZOMB {
                return Some((false, None, None));
            }
            let ct = if info.pbi_start_tvsec > 0 && info.pbi_start_tvusec < 1_000_000 {
                #[expect(clippy::cast_precision_loss, reason = "Unix timestamps fit in f64")]
                {
                    Some(
                        (info.pbi_start_tvsec as f64)
                            + (info.pbi_start_tvusec as f64) / 1_000_000.0,
                    )
                }
            } else {
                None
            };
            return Some((true, ct, None));
        }
        if ret <= 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Some((false, None, None));
            }
            if err.raw_os_error() == Some(libc::EPERM) {
                return Some((true, None, None));
            }
        }
        None
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{
            FILETIME, GetLastError, HANDLE, STILL_ACTIVE, WAIT_OBJECT_0,
        };
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, WaitForSingleObject,
        };

        const WIN_FILETIME_TICKS_PER_S: f64 = 10_000_000.0;
        const WIN_EPOCH_OFFSET_S: f64 = 11_644_473_600.0;
        let _ = (procfs_known_own, need_create_time);

        let mut has_sync = true;
        #[expect(
            unsafe_code,
            reason = "Opening Win32 process handle to inspect liveness"
        )]
        // SAFETY: `OpenProcess` is safe for any PID; failure returns NULL.
        let mut handle: HANDLE = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            #[expect(unsafe_code, reason = "Reading GetLastError() after OpenProcess")]
            // SAFETY: `GetLastError` has no preconditions.
            let err = unsafe { GetLastError() };
            #[expect(clippy::cast_possible_wrap, reason = "Win32 error codes fit in i32")]
            let err_i32 = err as i32;
            if err_i32 == crate::fs::WIN_ERROR_ACCESS_DENIED {
                has_sync = false;
                #[expect(unsafe_code, reason = "Retrying OpenProcess without SYNCHRONIZE")]
                // SAFETY: `OpenProcess` is safe for any PID.
                let retry_handle =
                    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                handle = retry_handle;
                if handle.is_null() {
                    #[expect(
                        unsafe_code,
                        reason = "Reading GetLastError() after OpenProcess retry"
                    )]
                    // SAFETY: `GetLastError` has no preconditions.
                    let retry_raw = unsafe { GetLastError() };
                    #[expect(clippy::cast_possible_wrap, reason = "Win32 error codes fit in i32")]
                    let retry_err = retry_raw as i32;
                    if retry_err == crate::fs::WIN_ERROR_ACCESS_DENIED {
                        return Some((true, None, None));
                    }
                    if retry_err == crate::fs::WIN_ERROR_INVALID_PARAMETER {
                        return Some((false, None, None));
                    }
                    return None;
                }
            } else if err_i32 == crate::fs::WIN_ERROR_INVALID_PARAMETER {
                return Some((false, None, None));
            } else {
                return None;
            }
        }

        let guard = ProcHandleGuard(handle);

        // A signaled process handle proves exit even if exit code is literally 259 (STILL_ACTIVE).
        if has_sync {
            #[expect(
                unsafe_code,
                reason = "Non-blocking WaitForSingleObject(handle, 0) exit check"
            )]
            // SAFETY: `guard.0` was opened with PROCESS_SYNCHRONIZE.
            if unsafe { WaitForSingleObject(guard.0, 0) } == WAIT_OBJECT_0 {
                return Some((false, None, None));
            }
        }

        let mut code: u32 = 0;
        #[expect(unsafe_code, reason = "Checking Win32 GetExitCodeProcess")]
        // SAFETY: `guard.0` was opened with PROCESS_QUERY_LIMITED_INFORMATION.
        if unsafe { GetExitCodeProcess(guard.0, &raw mut code) } == 0 {
            return Some((true, None, None));
        }
        #[allow(
            clippy::cast_sign_loss,
            clippy::unnecessary_cast,
            reason = "STILL_ACTIVE is 259"
        )]
        if code != (STILL_ACTIVE as u32) {
            return Some((false, None, None));
        }

        let zero_ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut c_ft, mut e_ft, mut k_ft, mut u_ft) = (zero_ft, zero_ft, zero_ft, zero_ft);
        #[expect(
            unsafe_code,
            reason = "Querying process creation time via Win32 GetProcessTimes"
        )]
        // SAFETY: `guard.0` is open and all four FILETIME out-pointers are valid.
        if unsafe {
            GetProcessTimes(
                guard.0,
                &raw mut c_ft,
                &raw mut e_ft,
                &raw mut k_ft,
                &raw mut u_ft,
            )
        } != 0
        {
            let ticks = (u64::from(c_ft.dwHighDateTime) << 32) | u64::from(c_ft.dwLowDateTime);
            #[expect(
                clippy::cast_precision_loss,
                reason = "FILETIME ticks represented as f64 Unix seconds"
            )]
            let ct = (ticks as f64) / WIN_FILETIME_TICKS_PER_S - WIN_EPOCH_OFFSET_S;
            return Some((true, Some(ct), None));
        }
        Some((true, None, None))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (pid, procfs_known_own, need_create_time);
        None
    }
}

#[cfg(unix)]
fn classify_kill(rc: i32, errno: Option<i32>) -> PidProbeState {
    match (rc, errno) {
        (0, _) | (_, Some(libc::EPERM)) => PidProbeState::Alive,
        (_, Some(libc::ESRCH)) => PidProbeState::Dead,
        _ => PidProbeState::Unknown,
    }
}

#[cfg(unix)]
fn posix_kill_probe(pid: u32) -> PidProbeState {
    let Ok(pid_i32) = libc::pid_t::try_from(pid) else {
        return PidProbeState::Unknown;
    };
    #[expect(unsafe_code, reason = "POSIX kill(pid, 0) existence probe")]
    // SAFETY: Signal 0 only checks process existence and permissions without delivering a signal.
    let rc = unsafe { libc::kill(pid_i32, 0) };
    classify_kill(rc, std::io::Error::last_os_error().raw_os_error())
}

pub(crate) fn pid_identity_live(
    pid: u32,
    expected_create_time: Option<f64>,
    expected_start_ticks: Option<u64>,
) -> PidIdentityVerdict {
    let plat = PlatformOs::current();
    if !protocol::is_valid_pid_for_os(pid, plat) {
        return PidIdentityVerdict::Unknown;
    }
    let need_ct =
        protocol::need_create_time_for_probe(plat, expected_start_ticks, expected_create_time);
    let info = platform_pid_info(pid, false, need_ct);
    pid_identity_from(
        plat,
        expected_create_time,
        expected_start_ticks,
        info,
        || {
            #[cfg(unix)]
            if matches!(plat, PlatformOs::Linux | PlatformOs::Darwin) {
                return posix_kill_probe(pid);
            }
            PidProbeState::Unknown
        },
    )
}

/// Judge a process from its platform `info`. Without it, `kill` says whether the PID exists.
fn pid_identity_from(
    plat: PlatformOs,
    expected_create_time: Option<f64>,
    expected_start_ticks: Option<u64>,
    info: Option<(bool, Option<f64>, Option<u64>)>,
    kill: impl FnOnce() -> PidProbeState,
) -> PidIdentityVerdict {
    let outcome = match info {
        Some((true, ct, ticks)) => PidProbeOutcome {
            state: PidProbeState::Alive,
            actual_create_time: ct,
            actual_start_ticks: ticks,
        },
        Some((false, _, _)) => PidProbeOutcome {
            state: PidProbeState::Dead,
            actual_create_time: None,
            actual_start_ticks: None,
        },
        None => PidProbeOutcome {
            state: kill(),
            actual_create_time: None,
            actual_start_ticks: None,
        },
    };
    protocol::evaluate_pid_probe(plat, outcome, expected_create_time, expected_start_ticks)
}

// ---- Immutable Per-Fork Process Identity Cache ----

/// Truly immutable per-process identity fields cached per `(fork_gen, pid)`.
///
/// Mutable host fields (`host`, `machine_id`) are deliberately NEVER cached here so daemons
/// running across a VM snapshot restore or hostname change pick up rotated identities immediately.
#[derive(Clone, Debug)]
pub(crate) struct LocalProcessIdentity {
    pub pid: u32,
    pub boot_id: Option<String>,
    pub boot_id_field: Option<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub procfs_own: bool,
    pub pidns: Option<String>,
    pub pidns_field: Option<String>,
    pub timens: Option<String>,
    pub timens_field: Option<String>,
    pub start_ticks: Option<u64>,
    pub create_time: Option<f64>,
}

static SELF_IDENTITY_CACHE: ForkSafe<Mutex<Option<LocalProcessIdentity>>> = ForkSafe::new();

fn compute_local_process_identity(pid: u32) -> LocalProcessIdentity {
    let linux = PlatformOs::current() == PlatformOs::Linux;
    let procfs_own = if linux { procfs_is_own_pidns() } else { true };
    let (create_time, start_ticks, pidns) = if linux && !procfs_own {
        (None, None, None)
    } else {
        let info = platform_pid_info(pid, true, true);
        let (ct, ticks) = match info {
            Some((true, ct, ticks)) => (ct, ticks),
            _ => (None, None),
        };
        (ct, ticks, local_pidns(true))
    };
    let boot_id = local_boot_id();
    let timens = local_timens();
    LocalProcessIdentity {
        pid,
        boot_id_field: protocol::optional_text_or_none(boot_id.clone()),
        boot_id,
        procfs_own,
        pidns_field: protocol::optional_text_or_none(pidns.clone()),
        pidns,
        timens_field: protocol::optional_text_or_none(timens.clone()),
        timens,
        start_ticks,
        create_time: recorded_create_time(linux, create_time, start_ticks),
    }
}

/// XF-JSN-04: On Linux, never record `create_time` without `start_ticks`.
fn recorded_create_time(
    linux: bool,
    create_time: Option<f64>,
    start_ticks: Option<u64>,
) -> Option<f64> {
    create_time
        .filter(|&ct| protocol::is_valid_create_time(ct) && (!linux || start_ticks.is_some()))
}

pub(crate) fn get_local_process_identity() -> LocalProcessIdentity {
    let mutex = SELF_IDENTITY_CACHE.get();
    let mut guard = mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(ref ident) = *guard {
        return ident.clone();
    }
    let ident = compute_local_process_identity(std::process::id());
    *guard = Some(ident.clone());
    ident
}

/// Rule 6 for one owner: `Some(false)` is proven dead, `Some(true)` alive, `None` unknown.
fn probe_owner_liveness_with(
    owner: &OwnerIdentity,
    scope: &LocalLivenessScope<'_>,
    token_utc: Option<f64>,
    is_local_fs: impl FnOnce() -> bool,
    boot_time_utc: impl FnOnce() -> Option<f64>,
    pid_identity: impl FnOnce() -> PidIdentityVerdict,
) -> Option<bool> {
    match protocol::evaluate_liveness_scope(owner, scope, token_utc).action {
        LivenessAction::Unknown => None,
        LivenessAction::NeedEarlierBootCheck => {
            match protocol::evaluate_earlier_boot(is_local_fs(), boot_time_utc(), token_utc) {
                EarlierBootVerdict::Dead => Some(false),
                EarlierBootVerdict::Unknown => None,
            }
        }
        LivenessAction::NeedPidProbe => match pid_identity() {
            PidIdentityVerdict::Unknown => None,
            PidIdentityVerdict::Dead => Some(false),
            PidIdentityVerdict::Verified | PidIdentityVerdict::Unverified => Some(true),
        },
    }
}

impl LivenessOps for RealLiveness {
    fn current_pid(&self) -> u32 {
        std::process::id()
    }

    fn current_fork_generation(&self) -> u64 {
        current_fork_generation()
    }

    fn build_owner_identity(&self) -> OwnerIdentity {
        let ident = get_local_process_identity();
        let host_raw = local_host();
        let host = if protocol::is_text_field(&host_raw, false) {
            host_raw
        } else {
            String::from(protocol::UNKNOWN_HOST_FALLBACK)
        };
        let machine_id = protocol::optional_text_or_none(local_machine_id());
        OwnerIdentity {
            host,
            pid: ident.pid,
            machine_id,
            boot_id: ident.boot_id_field,
            pidns: ident.pidns_field,
            timens: ident.timens_field,
            start_ticks: ident.start_ticks,
            create_time: ident.create_time,
        }
    }

    fn probe_owner_liveness(
        &self,
        owner: &OwnerIdentity,
        lock_path: Option<&Path>,
        token: Option<&str>,
    ) -> Option<bool> {
        let plat = PlatformOs::current();
        let cur_host = local_host();
        if !protocol::is_text_field(&cur_host, false) {
            return None;
        }
        let cur_mid = local_machine_id();
        if owner.host != cur_host || owner.machine_id != cur_mid {
            return None;
        }
        let ident = get_local_process_identity();
        let cur_boot = if plat == PlatformOs::Win32 {
            None
        } else {
            ident.boot_id.as_deref()
        };
        let token_utc = token.and_then(protocol::parse_token_timestamp_utc);

        probe_owner_liveness_with(
            owner,
            &LocalLivenessScope {
                platform: plat,
                host: &cur_host,
                machine_id: cur_mid.as_deref(),
                pidns: ident.pidns.as_deref(),
                boot_id: cur_boot,
                timens: ident.timens.as_deref(),
            },
            token_utc,
            || lock_path.is_some_and(|path| RealFs.is_verified_local_filesystem(path)),
            get_current_boot_time_utc,
            || self.pid_identity(owner),
        )
    }

    fn pid_identity(&self, owner: &OwnerIdentity) -> PidIdentityVerdict {
        pid_identity_live(owner.pid, owner.create_time, owner.start_ticks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::fs::{ClockOps, RealClock};

    #[test]
    fn live_owner_identity_passes_wire_validation_and_canonical_boot_id() {
        let liveness = RealLiveness;
        let owner = liveness.build_owner_identity();
        assert!(protocol::is_text_field(&owner.host, false));
        assert_eq!(owner.pid, std::process::id());
        // On Linux and macOS, local boot_id must be in the canonical exact UUID form Rule 6.2 accepts.
        let plat = PlatformOs::current();
        if matches!(plat, PlatformOs::Linux | PlatformOs::Darwin) {
            if let Some(ref bid) = owner.boot_id {
                assert!(
                    protocol::is_exact_boot_id_for_os(bid, plat)
                        || bid.starts_with(protocol::BOOT_PREFIX),
                    "unexpected boot_id format: {bid:?}"
                );
            }
        }
        // Self liveness probe must classify current process as alive & verified.
        assert_eq!(
            liveness.probe_owner_liveness(&owner, None, None),
            Some(true)
        );
        assert_eq!(liveness.pid_identity(&owner), PidIdentityVerdict::Verified);
    }

    #[cfg(unix)]
    #[test]
    fn kill_probe_reads_eperm_as_alive_and_only_esrch_as_dead() {
        for (rc, errno, expected) in [
            (0, None, PidProbeState::Alive),
            (0, Some(libc::ESRCH), PidProbeState::Alive),
            (-1, Some(libc::EPERM), PidProbeState::Alive),
            (-1, Some(libc::ESRCH), PidProbeState::Dead),
            (-1, Some(libc::EINVAL), PidProbeState::Unknown),
            (-1, None, PidProbeState::Unknown),
        ] {
            assert_eq!(classify_kill(rc, errno), expected, "{rc} {errno:?}");
        }
        // PID 1 always exists, and `kill` gives EPERM for it to an unprivileged user.
        assert_eq!(posix_kill_probe(1), PidProbeState::Alive);
        assert_eq!(posix_kill_probe(i32::MAX as u32), PidProbeState::Dead);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unreadable_proc_stat_is_no_evidence_of_death() {
        let root = tempfile::tempdir().unwrap();
        let info = || platform_pid_info_at(root.path(), 42, true, false);
        assert_eq!(info(), None);
        std::fs::create_dir(root.path().join("42")).unwrap();
        assert_eq!(info(), None);
        let fields = "S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0";
        std::fs::write(root.path().join("42/stat"), format!("42 (x) {fields}")).unwrap();
        assert_eq!(info(), Some((true, None, Some(777))));
    }

    /// A process chooses its own `comm`, in any bytes.
    #[cfg(target_os = "linux")]
    #[test]
    fn proc_stat_with_a_comm_that_is_not_utf8_gives_start_ticks() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("42")).unwrap();
        let stat = b"42 (caf\xe9) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0";
        std::fs::write(root.path().join("42/stat"), stat).unwrap();
        assert_eq!(
            platform_pid_info_at(root.path(), 42, true, false),
            Some((true, None, Some(777)))
        );
    }

    #[test]
    fn pid_identity_asks_kill_only_without_platform_info() {
        let judge = |info, kill| {
            let calls = std::cell::Cell::new(0);
            let verdict = pid_identity_from(PlatformOs::Linux, None, Some(777), info, || {
                calls.set(calls.get() + 1);
                kill
            });
            (verdict, calls.get())
        };
        assert_eq!(
            judge(None, PidProbeState::Alive),
            (PidIdentityVerdict::Unverified, 1)
        );
        assert_eq!(
            judge(None, PidProbeState::Unknown),
            (PidIdentityVerdict::Unknown, 1)
        );
        assert_eq!(
            judge(None, PidProbeState::Dead),
            (PidIdentityVerdict::Dead, 1)
        );
        assert_eq!(
            judge(Some((true, None, Some(777))), PidProbeState::Dead),
            (PidIdentityVerdict::Verified, 0)
        );
        assert_eq!(
            judge(Some((false, None, None)), PidProbeState::Alive),
            (PidIdentityVerdict::Dead, 0)
        );
        // `kill(0, 0)` would ask about the caller's own process group.
        assert_eq!(
            pid_identity_live(0, None, None),
            PidIdentityVerdict::Unknown
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn time_namespace_read_error_is_not_absence() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            local_timens_at(root.path()).as_deref(),
            Some(protocol::TIMENS_UNSUPPORTED)
        );
        let ns_dir = root.path().join("thread-self/ns");
        std::fs::create_dir_all(&ns_dir).unwrap();
        // `readlink` fails with EINVAL for a regular file, also for root.
        std::fs::write(ns_dir.join("time"), b"").unwrap();
        assert_eq!(local_timens_at(root.path()), None);
        std::fs::remove_file(ns_dir.join("time")).unwrap();
        std::os::unix::fs::symlink("time:[4026531834]", ns_dir.join("time")).unwrap();
        assert_eq!(
            local_timens_at(root.path()).as_deref(),
            Some("time:[4026531834]")
        );
    }

    #[test]
    fn owner_is_dead_only_on_a_local_file_system_or_by_its_pid() {
        const BOOT: f64 = 1_000_000.0;
        let same_boot = OwnerIdentity {
            host: String::from("h"),
            pid: 42,
            machine_id: Some("a".repeat(32)),
            boot_id: Some(String::from("11111111-2222-3333-4444-555555555555")),
            pidns: Some(String::from(protocol::INITIAL_PIDNS)),
            timens: Some(String::from("time:[4026531834]")),
            start_ticks: Some(777),
            create_time: None,
        };
        let earlier_boot = OwnerIdentity {
            boot_id: Some(String::from("99999999-2222-3333-4444-555555555555")),
            ..same_boot.clone()
        };
        let scope = LocalLivenessScope {
            platform: PlatformOs::Linux,
            host: &same_boot.host,
            machine_id: same_boot.machine_id.as_deref(),
            pidns: same_boot.pidns.as_deref(),
            boot_id: same_boot.boot_id.as_deref(),
            timens: same_boot.timens.as_deref(),
        };
        let earlier = |token_utc, is_local| {
            probe_owner_liveness_with(
                &earlier_boot,
                &scope,
                Some(token_utc),
                || is_local,
                || Some(BOOT),
                || unreachable!("a PID of an earlier boot says nothing"),
            )
        };
        assert_eq!(earlier(BOOT - 3600.0, true), Some(false));
        assert_eq!(earlier(BOOT - 3600.0, false), None);
        assert_eq!(earlier(BOOT + 3600.0, true), None);

        for (verdict, expected) in [
            (PidIdentityVerdict::Unknown, None),
            (PidIdentityVerdict::Dead, Some(false)),
            (PidIdentityVerdict::Verified, Some(true)),
            (PidIdentityVerdict::Unverified, Some(true)),
        ] {
            let alive = probe_owner_liveness_with(
                &same_boot,
                &scope,
                Some(BOOT + 3600.0),
                || unreachable!("the file system does not matter for this boot"),
                || unreachable!("the boot time does not matter for this boot"),
                || verdict,
            );
            assert_eq!(alive, expected, "{verdict:?}");
        }
    }

    const THIS_BOOT: &str = "1a2b3c4d-1111-4222-8333-abcdefabcdef";
    const EARLIER_BOOT: &str = "9f8e7d6c-0000-4000-8000-0123456789ab";
    const CONTAINER_PIDNS: &str = "pid:[4026532201]";

    /// What a machine of this platform would record for a process of this boot.
    fn owner_here(platform: PlatformOs) -> OwnerIdentity {
        let linux = platform == PlatformOs::Linux;
        OwnerIdentity {
            host: String::from("worker-01.example"),
            pid: 4242,
            machine_id: Some("a".repeat(32)),
            boot_id: Some(String::from(THIS_BOOT)),
            pidns: linux.then(|| String::from(protocol::INITIAL_PIDNS)),
            timens: None,
            start_ticks: None,
            create_time: None,
        }
    }

    /// Rule 6 for `owner`, whose token precedes this boot, on a local file system of the machine
    /// that would record `here`. Returns the verdict and whether the PID was looked at.
    fn judge(
        platform: PlatformOs,
        here: &OwnerIdentity,
        owner: &OwnerIdentity,
        pid_identity: PidIdentityVerdict,
    ) -> (Option<bool>, bool) {
        const BOOT_TIME: f64 = 1_700_000_000.0;
        let scope = LocalLivenessScope {
            platform,
            host: &here.host,
            machine_id: here.machine_id.as_deref(),
            pidns: here.pidns.as_deref(),
            boot_id: here.boot_id.as_deref(),
            timens: here
                .timens
                .as_deref()
                .or(Some(protocol::TIMENS_UNSUPPORTED)),
        };
        let mut probed = false;
        let verdict = probe_owner_liveness_with(
            owner,
            &scope,
            Some(BOOT_TIME - 3600.0),
            || true,
            || Some(BOOT_TIME),
            || {
                probed = true;
                pid_identity
            },
        );
        (verdict, probed)
    }

    #[test]
    fn earlier_boot_needs_pid_namespaces_that_mean_the_same_across_boots() {
        use PlatformOs::{Darwin, Linux};
        let initial = Some(protocol::INITIAL_PIDNS);
        // An equal number of a container's namespace on another boot is a coincidence.
        let container = Some(CONTAINER_PIDNS);
        for (platform, local, recorded, expected) in [
            (Linux, initial, initial, Some(false)),
            (Linux, container, container, None),
            (Linux, initial, container, None),
            (Linux, container, initial, None),
            (Linux, None, initial, None),
            (Linux, initial, None, None),
            (Darwin, None, None, Some(false)),
        ] {
            let here = OwnerIdentity {
                pidns: local.map(str::to_owned),
                ..owner_here(platform)
            };
            let owner = OwnerIdentity {
                pidns: recorded.map(str::to_owned),
                boot_id: Some(String::from(EARLIER_BOOT)),
                ..here.clone()
            };
            assert_eq!(
                judge(platform, &here, &owner, PidIdentityVerdict::Dead),
                (expected, false),
                "{platform:?} {local:?} {recorded:?}"
            );
        }
    }

    #[test]
    fn earlier_boot_takes_only_rfc4122_boot_uuids() {
        let dead = (Some(false), false);
        let unknown = (None, false);
        let looked_at = (Some(true), true);
        for platform in [PlatformOs::Linux, PlatformOs::Darwin] {
            for (local, recorded, expected) in [
                (THIS_BOOT, EARLIER_BOOT, dead),
                (THIS_BOOT, &EARLIER_BOOT.to_uppercase(), dead),
                (&THIS_BOOT.to_uppercase(), EARLIER_BOOT, dead),
                (THIS_BOOT, &THIS_BOOT.to_uppercase(), looked_at),
                (&THIS_BOOT.to_uppercase(), THIS_BOOT, looked_at),
                (THIS_BOOT, &THIS_BOOT.replace('-', ""), unknown),
                (THIS_BOOT, &format!("{{{THIS_BOOT}}}"), unknown),
                (THIS_BOOT, "btime:1766150796", unknown),
                (THIS_BOOT, "boot:1766150796", unknown),
            ] {
                let here = OwnerIdentity {
                    boot_id: Some(String::from(local)),
                    ..owner_here(platform)
                };
                let owner = OwnerIdentity {
                    boot_id: Some(String::from(recorded)),
                    ..here.clone()
                };
                assert_eq!(
                    judge(platform, &here, &owner, PidIdentityVerdict::Verified),
                    expected,
                    "{platform:?} {local:?} {recorded:?}"
                );
            }
        }
    }

    /// The PID is this process's own, so "dead" would let another waiter in beside it.
    #[cfg(unix)]
    #[test]
    fn this_boot_written_another_way_never_proves_a_live_owner_dead() {
        let platform = PlatformOs::current();
        let here = OwnerIdentity {
            pid: std::process::id(),
            ..owner_here(platform)
        };
        let judge_boot = |boot_id: &str| {
            let owner = OwnerIdentity {
                boot_id: Some(String::from(boot_id)),
                ..here.clone()
            };
            judge(platform, &here, &owner, RealLiveness.pid_identity(&owner)).0
        };
        assert_eq!(judge_boot(THIS_BOOT), Some(true));
        assert_eq!(judge_boot(&THIS_BOOT.to_uppercase()), Some(true));
        assert_eq!(judge_boot(&THIS_BOOT.replace('-', "")), None);
        assert_eq!(judge_boot(&format!("{{{THIS_BOOT}}}")), None);
        assert_eq!(judge_boot("btime:1766150796"), None);
        assert_eq!(judge_boot(EARLIER_BOOT), Some(false));
    }

    #[test]
    fn earlier_boot_needs_a_specific_host_name() {
        for (host, expected) in [
            ("worker-01.example", Some(false)),
            ("", None),
            ("localhost", None),
            ("LOCALHOST.localdomain", None),
            ("localhost6.localdomain6", None),
            ("(none)", None),
            ("(NONE)", None),
        ] {
            let here = OwnerIdentity {
                host: String::from(host),
                ..owner_here(PlatformOs::Linux)
            };
            let owner = OwnerIdentity {
                boot_id: Some(String::from(EARLIER_BOOT)),
                ..here.clone()
            };
            assert_eq!(
                judge(PlatformOs::Linux, &here, &owner, PidIdentityVerdict::Dead),
                (expected, false),
                "{host:?}"
            );
        }
    }

    #[test]
    fn container_still_finds_a_dead_owner_of_its_own_boot() {
        let here = OwnerIdentity {
            pidns: Some(String::from(CONTAINER_PIDNS)),
            timens: Some(String::from("time:[4026531834]")),
            ..owner_here(PlatformOs::Linux)
        };
        assert_eq!(
            judge(PlatformOs::Linux, &here, &here, PidIdentityVerdict::Dead),
            (Some(false), true)
        );
    }

    #[test]
    fn unknown_pid_namespace_or_boot_is_never_probed() {
        let without = |platform, field: fn(&mut OwnerIdentity)| {
            let mut here = owner_here(platform);
            field(&mut here);
            judge(platform, &here, &here, PidIdentityVerdict::Dead)
        };
        let no_pidns: fn(&mut OwnerIdentity) = |owner| owner.pidns = None;
        let no_boot: fn(&mut OwnerIdentity) = |owner| owner.boot_id = None;
        assert_eq!(without(PlatformOs::Linux, no_pidns), (None, false));
        assert_eq!(without(PlatformOs::Linux, no_boot), (None, false));
        assert_eq!(without(PlatformOs::Darwin, no_boot), (None, false));
        // macOS has no PID namespaces.
        assert_eq!(without(PlatformOs::Darwin, no_pidns), (Some(false), true));
    }

    #[test]
    fn windows_scopes_pids_by_machine_id_and_not_by_boot() {
        let machine = |machine_id: Option<&str>, boot_id: &str| OwnerIdentity {
            machine_id: machine_id.map(str::to_owned),
            boot_id: Some(String::from(boot_id)),
            ..owner_here(PlatformOs::Win32)
        };
        let judge_dead =
            |here, owner| judge(PlatformOs::Win32, &here, &owner, PidIdentityVerdict::Dead);
        let here = || machine(Some("a"), "boot:2000000000");
        // An earlier boot, or this one before a clock step.
        let same_machine = judge_dead(here(), machine(Some("a"), "boot:1000"));
        assert_eq!(same_machine, (Some(false), true));
        let other_machine = judge_dead(here(), machine(Some("b"), "boot:1000"));
        assert_eq!(other_machine, (None, false));
        assert_eq!(
            judge_dead(here(), machine(None, "boot:1000")),
            (None, false)
        );
        let unknown = judge_dead(machine(None, "boot:1000"), machine(None, "boot:1000"));
        assert_eq!(unknown, (None, false));
    }

    #[test]
    fn record_of_another_host_or_machine_is_unknown() {
        let own = OwnerIdentity {
            pid: 2_147_483_647,
            ..RealLiveness.build_owner_identity()
        };
        let other_host = OwnerIdentity {
            host: format!("{}-other", own.host),
            ..own.clone()
        };
        let other_machine = OwnerIdentity {
            machine_id: Some("0".repeat(32)),
            ..own
        };
        for owner in [other_host, other_machine] {
            assert_eq!(RealLiveness.probe_owner_liveness(&owner, None, None), None);
        }
    }

    /// `btime` moves when the clock is stepped, and with it every `create_time`.
    #[test]
    fn linux_create_time_alone_never_proves_a_live_owner_dead() {
        let stat = format!("4242 (worker) S{} 500 0 0", " 0".repeat(18));
        let judge_at = |btime| {
            let info = protocol::parse_linux_proc_stat(&stat, 100, Some(btime));
            let no_kill = || unreachable!("procfs has answered");
            pid_identity_from(PlatformOs::Linux, Some(1_005.0), None, info, no_kill)
        };
        assert_eq!(judge_at(1_000), PidIdentityVerdict::Verified);
        assert_eq!(judge_at(1_002), PidIdentityVerdict::Unknown);

        // So the Linux writer never records it alone.
        assert_eq!(recorded_create_time(true, Some(1_005.0), None), None);
        assert_eq!(
            recorded_create_time(true, Some(1_005.0), Some(500)),
            Some(1_005.0)
        );
        assert_eq!(
            recorded_create_time(false, Some(1_005.0), None),
            Some(1_005.0)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zombie_leader_with_live_threads_is_alive() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("42")).unwrap();
        let info = |state: &str, threads: u32| {
            let stat = format!("42 (x) {state}{} {threads} 0 777 0 0", " 0".repeat(16));
            std::fs::write(root.path().join("42/stat"), stat).unwrap();
            platform_pid_info_at(root.path(), 42, true, false)
        };
        assert_eq!(info("Z", 2), Some((true, None, Some(777))));
        assert_eq!(info("Z", 1), Some((false, None, None)));
        assert_eq!(info("Z", 0), Some((false, None, None)));
        assert_eq!(info("X", 3), Some((false, None, None)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_machine_id_falls_back_to_the_dbus_copy() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        let dbus = dir.path().join("dbus");
        let read = || linux_machine_id_from(&[&etc, &dbus]);
        std::fs::write(&etc, "uninitialized\n").unwrap();
        assert_eq!(read(), None);
        std::fs::write(&dbus, "0123456789abcdef0123456789abcdef\n").unwrap();
        assert_eq!(read().unwrap(), b"0123456789abcdef0123456789abcdef");
        std::fs::write(&etc, "fedcba9876543210fedcba9876543210\n").unwrap();
        assert_eq!(read().unwrap(), b"fedcba9876543210fedcba9876543210");
    }

    #[test]
    fn record_holds_the_keyed_hash_and_never_the_platform_machine_id() {
        let raw = platform_machine_id();
        assert!(raw.is_some() || cfg!(target_os = "linux"));
        let recorded = RealLiveness.build_owner_identity().machine_id;
        assert_eq!(recorded, raw.as_deref().map(protocol::hash_machine_id));
        if let (Some(raw), Some(recorded)) = (raw, recorded) {
            assert_ne!(recorded.as_bytes(), raw);
        }
    }

    #[test]
    fn machine_guid_that_is_not_unicode_text_is_unavailable() {
        let guid: Vec<u16> = " 1a2b-3c\0".encode_utf16().collect();
        assert_eq!(machine_id_from_guid(&guid).unwrap(), b"1a2b-3c");
        let cut_pair = [u16::from(b'1'), 0xD800];
        for unavailable in [&[][..], &[0], &cut_pair, &[0xDC00], &[0xDC00, 0xD800]] {
            assert_eq!(machine_id_from_guid(unavailable), None, "{unavailable:?}");
        }
    }

    #[test]
    fn earlier_boot_owner_without_a_lock_path_is_unknown() {
        let owner = OwnerIdentity {
            boot_id: Some(String::from("99999999-2222-3333-4444-555555555555")),
            ..RealLiveness.build_owner_identity()
        };
        let token = "20000101T000000Z-000000-00000000000000000000";
        assert!(protocol::parse_token_timestamp_utc(token).is_some());
        // Windows has no boot ID that proves an earlier boot, so there the PID decides: this process.
        let verdict = cfg!(windows).then_some(true);
        assert_eq!(
            RealLiveness.probe_owner_liveness(&owner, None, Some(token)),
            verdict
        );
    }

    #[test]
    fn identity_cache_invalidates_on_fork_generation_bump() {
        let first = get_local_process_identity();
        let second = get_local_process_identity();
        assert_eq!(first.pid, second.pid);
        assert_eq!(first.boot_id, second.boot_id);

        let before_gen = current_fork_generation();
        let after_gen = bump_fork_generation_for_test();
        assert_eq!(after_gen, before_gen + 1);
        let third = get_local_process_identity();
        assert_eq!(third.pid, first.pid);
    }

    #[test]
    fn reentrant_lock_allows_same_thread_recursion() {
        let lock = ReentrantLock::new();
        let _g1 = lock.lock();
        let _g2 = lock.lock();
        let _g3 = lock.lock();
    }

    #[test]
    fn unusual_node_name_falls_back_to_unknown_host() {
        let invalid_hosts = ["", "bad\nhost", "bad\u{202E}bidi", &"x".repeat(256)];
        for bad in invalid_hosts {
            assert!(!protocol::is_text_field(bad, false));
            let recorded = if protocol::is_text_field(bad, false) {
                bad
            } else {
                protocol::UNKNOWN_HOST_FALLBACK
            };
            assert_eq!(recorded, "(none)");
            let owner = OwnerIdentity {
                host: String::from(recorded),
                pid: std::process::id(),
                machine_id: local_machine_id(),
                boot_id: local_boot_id(),
                pidns: local_pidns(false),
                timens: local_timens(),
                start_ticks: None,
                create_time: None,
            };
            // Reader with invalid own node name never matches local scope.
            let decision = protocol::evaluate_liveness_scope(
                &owner,
                &LocalLivenessScope {
                    platform: PlatformOs::current(),
                    host: bad,
                    machine_id: owner.machine_id.as_deref(),
                    pidns: owner.pidns.as_deref(),
                    boot_id: owner.boot_id.as_deref(),
                    timens: owner.timens.as_deref(),
                },
                None,
            );
            assert_eq!(decision.action, LivenessAction::Unknown);
        }
    }

    #[cfg(unix)]
    #[test]
    #[expect(
        unsafe_code,
        reason = "Deterministic POSIX pipe/fork test proving ForkSafe resets held parent mutexes"
    )]
    fn fork_safe_resets_mutex_held_by_another_thread_across_fork() {
        const WORKER_ENV: &str = "XFLOCK_FORK_SAFE_HELD_MUTEX_WORKER";
        static TEST_LOCK: ForkSafe<std::sync::Mutex<u32>> = ForkSafe::new();

        if !run_in_own_process(
            WORKER_ENV,
            "liveness::tests::fork_safe_resets_mutex_held_by_another_thread_across_fork",
        ) {
            return;
        }

        let mut ready_fds = [0 as libc::c_int; 2];
        let mut resume_fds = [0 as libc::c_int; 2];
        // SAFETY: Valid 2-element fd arrays for POSIX pipe(2).
        assert_eq!(unsafe { libc::pipe(ready_fds.as_mut_ptr()) }, 0);
        // SAFETY: Valid 2-element fd arrays for POSIX pipe(2).
        assert_eq!(unsafe { libc::pipe(resume_fds.as_mut_ptr()) }, 0);

        let ready_wr = ready_fds[1];
        let resume_rd = resume_fds[0];
        let holder = std::thread::spawn(move || {
            let _guard = TEST_LOCK.get().lock().expect("lock parent ForkSafe");
            let mut b: u8 = b'R';
            // SAFETY: Valid pipe write fd and 1-byte buffer.
            let _ = unsafe { libc::write(ready_wr, (&raw const b).cast(), 1) };
            // Block inside the kernel read(2) syscall while holding `TEST_LOCK` (not holding
            // libc's allocator lock) until parent finishes fork + waitpid.
            // SAFETY: Valid pipe read fd and 1-byte buffer.
            let _ = unsafe { libc::read(resume_rd, (&raw mut b).cast(), 1) };
        });

        let mut sig: u8 = 0;
        // SAFETY: Valid pipe read fd and 1-byte buffer.
        assert_eq!(
            unsafe { libc::read(ready_fds[0], (&raw mut sig).cast(), 1) },
            1
        );
        std::thread::sleep(std::time::Duration::from_millis(10));

        // SAFETY: Holder thread is parked in libc::read(2) holding only `TEST_LOCK`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork(2) failed");
        if pid == 0 {
            // Child MUST observe a fresh unlocked slot from ForkSafe instead of deadlocking on
            // the parent thread's held mutex.
            let mut g = TEST_LOCK.get().lock().expect("child ForkSafe lock");
            *g = 7;
            // SAFETY: Immediate _exit(2) in forked child.
            unsafe { libc::_exit(0) };
        }

        let exit_code = wait_for_forked_child(pid);
        let go: u8 = b'G';
        // SAFETY: Valid pipe write fd.
        let _ = unsafe { libc::write(resume_fds[1], (&raw const go).cast(), 1) };
        holder.join().expect("join holder thread");
        for fd in [ready_fds[0], ready_fds[1], resume_fds[0], resume_fds[1]] {
            // SAFETY: Closing pipe fds created above.
            let _ = unsafe { libc::close(fd) };
        }
        assert_eq!(
            exit_code,
            Some(0),
            "forked child deadlocked on held ForkSafe mutex"
        );
    }

    /// What a forked child can reach on its way out may not wait for a one-time initializer,
    /// which another thread of the parent can have been running at the fork. This test cannot
    /// time such a fork. The `disallowed-types` in `clippy.toml` keep those initializers out.
    #[cfg(unix)]
    #[test]
    #[expect(unsafe_code, reason = "fork(2) with an inherited handle")]
    fn forked_child_reads_the_clock_and_drops_an_inherited_handle() {
        const WORKER_ENV: &str = "XFLOCK_FORK_DROP_WORKER";
        if !run_in_own_process(
            WORKER_ENV,
            "liveness::tests::forked_child_reads_the_clock_and_drops_an_inherited_handle",
        ) {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let options = crate::LockOptions::new().timeout(std::time::Duration::ZERO);
        let held = crate::acquire_xflock(dir.path().join("x.lock"), &options).unwrap();
        let generation = current_fork_generation();
        let started = RealClock::new().monotonic_s();
        // SAFETY: Isolated single-test process, whose other threads are idle.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork(2) failed");
        if pid == 0 {
            let forked = current_fork_generation() > generation;
            let clock_goes_on = RealClock::new().monotonic_s() >= started;
            drop(held);
            // SAFETY: Immediate _exit(2) in forked child.
            unsafe { libc::_exit(i32::from(!(forked && clock_goes_on))) };
        }
        assert_eq!(wait_for_forked_child(pid), Some(0));
        assert!(held.release().unwrap(), "the child released the lock");
    }

    /// Whether this is the process that runs only the test `name`. If not, run that process,
    /// since a test that forks must not share its process with other tests.
    #[cfg(unix)]
    fn run_in_own_process(worker_env: &str, name: &str) -> bool {
        if std::env::var_os(worker_env).is_some() {
            return true;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1"])
            .env(worker_env, "1")
            .status()
            .unwrap();
        assert!(status.success(), "isolated worker of {name} failed");
        false
    }

    /// The exit code of the forked child, or `None` if it did not exit within 10 seconds.
    #[cfg(unix)]
    #[expect(unsafe_code, reason = "waitpid(2) and kill(2) on the forked child")]
    fn wait_for_forked_child(pid: libc::pid_t) -> Option<libc::c_int> {
        let mut status: libc::c_int = 0;
        for _ in 0..400 {
            // SAFETY: Valid child PID returned by fork(2).
            if unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) } == pid {
                return libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status));
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        // SAFETY: Kill and reap the hung child, whose PID is still ours.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &raw mut status, 0);
        }
        None
    }
}
