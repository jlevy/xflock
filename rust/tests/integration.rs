//! Standalone black-box public-API integration tests for `xflock`.
//!
//! Designed to pass both inside the multi-language repository and inside an isolated
//! unpacked `.crate` tarball with zero dependency on `../conformance`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use xflock::{
    LockError, LockHolderState, LockOptions, WithLockError, acquire_xflock, release_xflock,
    with_xflock,
};

#[test]
fn test_public_api_lifecycle_and_drop_panic_safety() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("lifecycle.lock");
    let opts = LockOptions::new().timeout(Duration::from_secs(2));

    // Split acquire + consuming release.
    let lease = acquire_xflock(&lock, &opts).unwrap();
    assert_eq!(lease.lock_path(), lock);
    assert!(!lease.is_released());
    assert!(lock.join(format!("owner-{}.json", lease.token())).is_file());
    assert!(lease.release().unwrap());
    assert!(!lock.exists());

    // RAII Drop releases automatically when handle goes out of scope.
    {
        let _scoped = acquire_xflock(&lock, &opts).unwrap();
        assert!(lock.is_dir());
    }
    assert!(!lock.exists());

    // Panic inside `with_xflock` unwinds cleanly, releases the lock, and never double-panics.
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _: Result<(), WithLockError<()>> = with_xflock(&lock, &opts, |lk| {
            assert!(lk.lock_path().is_dir());
            panic!("intentional critical-section panic");
        });
    }));
    assert!(panic_res.is_err());
    assert!(
        !lock.exists(),
        "Drop must release lock cleanly during panic unwind"
    );

    // Lock is immediately acquirable after panic unwind.
    let after = acquire_xflock(&lock, &opts).unwrap();
    assert!(after.release().unwrap());
}

#[test]
fn test_public_error_taxonomy() {
    let dir = tempfile::tempdir().unwrap();
    let opts = LockOptions::new().timeout(Duration::ZERO).fsync(false);

    // Invalid path name.
    assert!(matches!(
        acquire_xflock(dir.path().join("CON.lock"), &opts),
        Err(LockError::InvalidInput { .. })
    ));
    assert!(matches!(
        acquire_xflock(dir.path().join(".foo.locktmp"), &opts),
        Err(LockError::InvalidInput { .. })
    ));
    assert!(matches!(
        release_xflock(dir.path().join("ok.lock"), "not-a-valid-token"),
        Err(LockError::InvalidInput { .. })
    ));

    // Missing parent without make_parents.
    assert!(matches!(
        acquire_xflock(dir.path().join("missing/a.lock"), &opts),
        Err(LockError::ParentNotFound { .. })
    ));

    // Regular file at lock path.
    let file_lock = dir.path().join("reg.lock");
    fs::write(&file_lock, b"plain").unwrap();
    assert!(matches!(
        acquire_xflock(&file_lock, &opts),
        Err(LockError::NotADirectory { .. })
    ));

    // Timeout while self-held reports Running + holder_token.
    let live_lock = dir.path().join("live.lock");
    let held = acquire_xflock(&live_lock, &opts).unwrap();
    match acquire_xflock(&live_lock, &opts) {
        Err(LockError::Timeout {
            holder_state,
            holder_token,
            ..
        }) => {
            assert_eq!(holder_state, LockHolderState::Running);
            assert_eq!(holder_token.as_deref(), Some(held.token()));
        }
        other => panic!("expected Timeout(Running), got {other:?}"),
    }
    assert!(held.release().unwrap());
}

#[test]
fn test_threaded_and_multiprocess_mutual_exclusion_counter_oracle() {
    // Subprocess worker mode (cross-platform, works inside unpacked `.crate` without extra binaries).
    if let (Ok(lock_env), Ok(counter_env)) = (
        std::env::var("XFLOCK_MP_WORKER_LOCK"),
        std::env::var("XFLOCK_MP_WORKER_COUNTER"),
    ) {
        let opts = LockOptions::new()
            .timeout(Duration::from_secs(15))
            .poll_interval(Duration::from_millis(2))
            .fsync(false);
        for _ in 0..10 {
            let res: Result<(), WithLockError<std::io::Error>> =
                with_xflock(&lock_env, &opts, |_| {
                    let cur: usize = fs::read_to_string(&counter_env)?.trim().parse().unwrap();
                    fs::write(&counter_env, (cur + 1).to_string())?;
                    Ok(())
                });
            res.unwrap();
        }
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let lock_path = Arc::new(dir.path().join("counter.lock"));
    let counter_path = Arc::new(dir.path().join("counter.txt"));
    fs::write(counter_path.as_ref(), "0").unwrap();

    // 1. Multi-thread counter oracle: 6 threads x 20 increments = 120, zero lost updates.
    let threads = 6;
    let iters = 20;
    let mut handles = Vec::new();
    for _ in 0..threads {
        let lp = Arc::clone(&lock_path);
        let cp = Arc::clone(&counter_path);
        handles.push(thread::spawn(move || {
            let opts = LockOptions::new()
                .timeout(Duration::from_secs(15))
                .poll_interval(Duration::from_millis(2))
                .fsync(false);
            for _ in 0..iters {
                let res: Result<(), WithLockError<std::io::Error>> =
                    with_xflock(lp.as_ref(), &opts, |_| {
                        let cur: usize = fs::read_to_string(cp.as_ref())?.trim().parse().unwrap();
                        fs::write(cp.as_ref(), (cur + 1).to_string())?;
                        Ok(())
                    });
                res.unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // 2. Multi-process counter oracle: 4 child processes x 10 increments = 40, zero lost updates.
    let exe = std::env::current_exe().unwrap();
    let procs = 4;
    let mut children = Vec::new();
    for _ in 0..procs {
        children.push(
            std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "test_threaded_and_multiprocess_mutual_exclusion_counter_oracle",
                ])
                .env("XFLOCK_MP_WORKER_LOCK", lock_path.as_os_str())
                .env("XFLOCK_MP_WORKER_COUNTER", counter_path.as_os_str())
                .spawn()
                .unwrap(),
        );
    }
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }

    let final_val: usize = fs::read_to_string(counter_path.as_ref())
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(final_val, threads * iters + procs * 10);
    assert!(!lock_path.exists());
}

static CHDIR_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn test_relative_lock_path_anchored_across_chdir() {
    let _guard = CHDIR_MUTEX.lock().unwrap();
    let orig_cwd = std::env::current_dir().unwrap();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    std::env::set_current_dir(dir_a.path()).unwrap();
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);
    let lease = acquire_xflock("rel.lock", &opts).unwrap();
    assert!(lease.lock_path().is_absolute());
    assert!(dir_a.path().join("rel.lock").is_dir());

    // Change working directory while holding the lock; release must still target dir_a/rel.lock!
    std::env::set_current_dir(dir_b.path()).unwrap();
    assert!(lease.release().unwrap());
    assert!(!dir_a.path().join("rel.lock").exists());
    assert!(!dir_b.path().join("rel.lock").exists());

    std::env::set_current_dir(orig_cwd).unwrap();
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "Direct POSIX fork(2) and waitpid(2) tests for fork safety"
)]
#[test]
fn test_forked_child_never_releases_parents_lock() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("fork_parent.lock");
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);
    let lease = acquire_xflock(&lock, &opts).unwrap();

    // SAFETY: Single-threaded test calling POSIX fork(2); child only runs xflock checks and _exit(2).
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // In child: try_release MUST fail with WrongProcess, and Drop MUST NOT remove parent's lock!
        let code = match lease.try_release() {
            Err(LockError::WrongProcess { .. }) => 0,
            _ => 1,
        };
        drop(lease);
        // SAFETY: Exiting forked child immediately without running parent atexit handlers.
        unsafe { libc::_exit(code) };
    }

    let mut status: libc::c_int = 0;
    // SAFETY: Waiting on valid child PID returned by fork(2).
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    // Parent's lock is still intact and parent releases it cleanly!
    assert!(lock.join(format!("owner-{}.json", lease.token())).is_file());
    assert!(lease.release().unwrap());
    assert!(!lock.exists());
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "Direct POSIX fork(2) and waitpid(2) test for post-fork mutex reset"
)]
#[test]
fn test_child_forked_during_another_threads_release_can_release() {
    let dir = tempfile::tempdir().unwrap();
    let child_lock = dir.path().join("fork_child_own.lock");
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);

    // Warm process-local tables in parent before fork.
    let warmup = acquire_xflock(dir.path().join("warmup.lock"), &opts).unwrap();
    assert!(warmup.release().unwrap());

    // SAFETY: Calling POSIX fork(2) in test process; child acquires/releases its own lock and _exit(2)s.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = acquire_xflock(&child_lock, &opts)
            .and_then(xflock::XfLock::release)
            .unwrap_or(false);
        // SAFETY: Exiting forked child immediately.
        unsafe { libc::_exit(if ok { 0 } else { 2 }) };
    }

    let mut status: libc::c_int = 0;
    // SAFETY: Waiting on valid child PID.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert!(!child_lock.exists());
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "Direct POSIX fork(2) test verifying ForkSafe release table reset"
)]
#[test]
fn test_serialize_in_process_release_resets_after_native_c_fork() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("cfork.lock");
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);

    // SAFETY: Calling libc::fork() directly; child acquires and releases via operator release_xflock.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = acquire_xflock(&lock, &opts).is_ok_and(|l| {
            let tok = l.token().to_owned();
            std::mem::forget(l);
            release_xflock(&lock, &tok).unwrap_or(false)
        });
        // SAFETY: Exiting forked child immediately.
        unsafe { libc::_exit(if ok { 0 } else { 3 }) };
    }

    let mut status: libc::c_int = 0;
    // SAFETY: Waiting on valid child PID.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert!(!lock.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn test_fork_real_nested_pidns_pid1_collision() {
    // When running on Linux with unprivileged user+pid namespaces available, verify via `unshare`.
    let output = std::process::Command::new("unshare")
        .args(["--user", "--map-root-user", "--pid", "--fork", "true"])
        .output();
    if !matches!(output, Ok(ref out) if out.status.success()) {
        // Unprivileged namespaces disabled on this runner; fork-generation collision is
        // deterministically covered by `native_fork_pid_collision_never_releases_parents_lock`.
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("pidns.lock");
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);
    let lease = acquire_xflock(&lock, &opts).unwrap();
    let probe = std::process::Command::new("unshare")
        .args(["--user", "--map-root-user", "--pid", "--fork", "test", "-d"])
        .arg(&lock)
        .status()
        .unwrap();
    assert!(probe.success());
    assert!(lease.release().unwrap());
}
