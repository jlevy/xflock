//! Standalone black-box public-API integration tests for `xflock`.
//!
//! Designed to pass both inside the multi-language repository and inside an isolated
//! unpacked `.crate` tarball with zero dependency on `../conformance`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use xflock::{
    ContainerInvalidReason, LockError, LockHolderState, LockOptions, WithLockError, acquire_xflock,
    clean_xflock, release_xflock, with_xflock,
};

#[test]
fn test_public_api_lifecycle_and_drop_panic_safety() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("lifecycle.lock");
    let opts = LockOptions::new().timeout(Duration::from_secs(2));

    // Split acquire + release.
    let lease = acquire_xflock(&lock, &opts).unwrap();
    assert_eq!(lease.lock_path(), lock);
    assert!(!lease.is_released());
    assert!(lock.join(".xflock-f02").is_file());
    assert!(
        lock.join("held")
            .join(format!("owner-{}.json", lease.token()))
            .is_file()
    );
    assert!(lease.release().unwrap());
    assert!(lease.is_released());
    assert!(!lease.release().unwrap());
    assert!(lock.is_dir());
    assert!(lock.join(".xflock-f02").is_file());
    assert!(!lock.join("held").exists());

    // RAII Drop releases automatically when handle goes out of scope.
    {
        let _scoped = acquire_xflock(&lock, &opts).unwrap();
        assert!(lock.join("held").is_dir());
    }
    assert!(!lock.join("held").exists());

    // Panic inside `with_xflock` unwinds cleanly, releases the lock, and never double-panics.
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _: Result<(), WithLockError<()>> = with_xflock(&lock, &opts, |lk| {
            assert!(lk.lock_path().join("held").is_dir());
            panic!("intentional critical-section panic");
        });
    }));
    assert!(panic_res.is_err());
    assert!(
        !lock.join("held").exists(),
        "Drop must release lock cleanly during panic unwind"
    );

    // Lock is immediately acquirable after panic unwind, and offline clean removes the container.
    let after = acquire_xflock(&lock, &opts).unwrap();
    assert!(after.release().unwrap());
    assert!(clean_xflock(&lock).unwrap());
    assert!(!lock.exists());
    assert!(!clean_xflock(&lock).unwrap());
}

#[test]
fn test_dotfile_lock_end_to_end_and_container() {
    let dir = tempfile::tempdir().unwrap();
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(1))
        .fsync(false);
    let now = LockOptions::new().timeout(Duration::ZERO).fsync(false);

    let dot_lock = dir.path().join(".app.lock");
    let held = acquire_xflock(&dot_lock, &opts).unwrap();
    assert!(dot_lock.join(".xflock-f02").is_file());
    assert!(
        dot_lock
            .join("held")
            .join(format!("owner-{}.json", held.token()))
            .is_file()
    );
    match acquire_xflock(&dot_lock, &now) {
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
    assert!(dot_lock.is_dir());
    assert!(!dot_lock.join("held").exists());
    let entries: Vec<String> = fs::read_dir(&dot_lock)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![String::from(".xflock-f02")]);

    for valid in [
        ".xflock",
        ".cache.lock",
        ".NUL",
        ".con.lock",
        "..a",
        ".a-b_c",
        ".locktmp",
        "foo.locktmp",
    ] {
        let p = dir.path().join(valid);
        let res: Result<(), WithLockError<()>> = with_xflock(&p, &opts, |lk| {
            assert!(lk.lock_path().join("held").is_dir());
            Ok(())
        });
        res.unwrap();
        assert!(p.join(".xflock-f02").is_file());
        assert!(!p.join("held").exists());
        assert!(clean_xflock(&p).unwrap());
        assert!(!p.exists());
    }

    for invalid in [
        ".",
        "..",
        "...",
        ".foo.",
        "-app.lock",
        "NUL.lock",
        "COM1.lock",
    ] {
        assert!(
            matches!(
                acquire_xflock(dir.path().join(invalid), &now),
                Err(LockError::InvalidInput { .. })
            ),
            "expected InvalidInput for {invalid:?}"
        );
    }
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
        acquire_xflock(dir.path().join("-bad.lock"), &opts),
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

    // Legacy f01 lock directory is refused fail-fast with InvalidContainer(LegacyF01Lock).
    let legacy = dir.path().join("legacy.lock");
    fs::create_dir(&legacy).unwrap();
    let legacy_tok = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n";
    fs::write(legacy.join(format!("owner-{legacy_tok}.json")), b"{}").unwrap();
    match acquire_xflock(&legacy, &opts) {
        Err(LockError::InvalidContainer {
            reason,
            record_token,
            ..
        }) => {
            assert_eq!(reason, ContainerInvalidReason::LegacyF01Lock);
            assert_eq!(record_token.as_deref(), Some(legacy_tok));
        }
        other => panic!("expected InvalidContainer(LegacyF01Lock), got {other:?}"),
    }
    assert!(matches!(
        clean_xflock(&legacy),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::LegacyF01Lock,
            ..
        })
    ));

    // Timeout while self-held reports Running + holder_token.
    let live_lock = dir.path().join("live.lock");
    let held = acquire_xflock(&live_lock, &opts).unwrap();
    assert!(matches!(
        clean_xflock(&live_lock),
        Err(LockError::InvalidContainer {
            reason: ContainerInvalidReason::NotEmpty,
            ..
        })
    ));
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

    // `with_xflock` says whether the closure ran, and which release error it met.
    let not_run: Result<(), WithLockError<()>> =
        with_xflock(&live_lock, &opts, |_| unreachable!("the lock is held"));
    match not_run {
        Err(WithLockError::Acquire(err @ LockError::Timeout { .. })) => {
            assert_eq!(err.lock_path(), Some(live_lock.as_path()));
            assert_eq!(err.token(), None);
        }
        other => panic!("expected Acquire(Timeout), got {other:?}"),
    }
    assert!(held.release().unwrap());

    let mut token = String::new();
    let lost: Result<(), WithLockError<()>> = with_xflock(&live_lock, &opts, |lk| {
        lk.token().clone_into(&mut token);
        assert!(release_xflock(lk.lock_path(), lk.token()).unwrap());
        Ok(())
    });
    match lost {
        Err(WithLockError::Release(err @ LockError::Lost { .. })) => {
            assert_eq!(err.lock_path(), Some(live_lock.as_path()));
            assert_eq!(err.token(), Some(token.as_str()));
        }
        other => panic!("expected Release(Lost), got {other:?}"),
    }
    let failed: Result<(), WithLockError<&str>> = with_xflock(&live_lock, &opts, |_| Err("boom"));
    assert!(matches!(
        failed,
        Err(WithLockError::Body {
            error: "boom",
            release: None,
            ..
        })
    ));

    // A leftover entry blocks the path, but the lock and its handle are released.
    let blocked = dir.path().join("blocked.lock");
    let held = acquire_xflock(&blocked, &opts).unwrap();
    fs::write(blocked.join("held").join("not-ours"), b"").unwrap();
    match held.release() {
        Err(LockError::ForeignEntriesLeftover {
            lock_path, entries, ..
        }) => {
            assert_eq!(lock_path, blocked);
            assert_eq!(entries, ["not-ours"]);
        }
        other => panic!("expected ForeignEntriesLeftover, got {other:?}"),
    }
    assert!(held.is_released());
    assert!(!held.release().unwrap());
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
    assert!(!lock_path.join("held").exists());
    assert!(clean_xflock(lock_path.as_ref()).unwrap());
    assert!(!lock_path.exists());
}

/// Re-exec the current test binary as an isolated single-threaded process (`--test-threads=1`)
/// before mutating process-global state (`chdir`) or calling POSIX `fork(2)`.
/// Returns `true` when the parent has already executed and verified the isolated child.
fn run_in_isolated_process(test_name: &str, env_var: &str) -> bool {
    if std::env::var_os(env_var).is_some() {
        return false;
    }
    let exe = std::env::current_exe().unwrap();
    let status = std::process::Command::new(exe)
        .args(["--exact", test_name, "--test-threads=1"])
        .env(env_var, "1")
        .status()
        .unwrap();
    assert!(status.success(), "isolated test {test_name} failed");
    true
}

#[test]
fn test_relative_lock_path_anchored_across_chdir() {
    if run_in_isolated_process(
        "test_relative_lock_path_anchored_across_chdir",
        "XFLOCK_ISOLATED_CHDIR_TEST",
    ) {
        return;
    }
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
    assert!(!dir_a.path().join("rel.lock").join("held").exists());
    assert!(!dir_b.path().join("rel.lock").exists());

    std::env::set_current_dir(orig_cwd).unwrap();
}

// macOS file systems refuse such a name.
#[cfg(target_os = "linux")]
#[test]
fn test_parent_directory_name_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let parent = dir
        .path()
        .join(std::ffi::OsStr::from_bytes(b"parent_\xff_dir"));
    fs::create_dir(&parent).unwrap();
    let lock = parent.join("x.lock");
    let opts = LockOptions::new().timeout(Duration::ZERO).fsync(false);
    let held = acquire_xflock(&lock, &opts).unwrap();
    assert_eq!(held.lock_path(), lock);
    assert!(
        lock.join("held")
            .join(format!("owner-{}.json", held.token()))
            .is_file()
    );
    assert!(matches!(
        acquire_xflock(&lock, &opts),
        Err(LockError::Timeout {
            holder_state: LockHolderState::Running,
            ..
        })
    ));
    assert!(held.release().unwrap());
    assert!(clean_xflock(&lock).unwrap());
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "Direct POSIX fork(2) and waitpid(2) tests for fork safety"
)]
#[test]
fn test_forked_child_never_releases_parents_lock() {
    if run_in_isolated_process(
        "test_forked_child_never_releases_parents_lock",
        "XFLOCK_ISOLATED_FORK_PARENT_TEST",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("fork_parent.lock");
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);
    let lease = acquire_xflock(&lock, &opts).unwrap();

    // SAFETY: Isolated `--test-threads=1` test process; child runs xflock checks and `_exit(2)`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // In child: release MUST fail with WrongProcess, and Drop MUST NOT remove parent's lock!
        let code = match lease.release() {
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
    assert!(
        lock.join("held")
            .join(format!("owner-{}.json", lease.token()))
            .is_file()
    );
    assert!(lease.release().unwrap());
    assert!(!lock.join("held").exists());
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "Direct POSIX fork(2) and waitpid(2) test for post-fork mutex reset"
)]
#[test]
fn test_child_forked_during_another_threads_release_can_release() {
    // End-to-end public-API post-fork acquire/release on the same warmed lock path in an isolated
    // single-threaded process (the deterministic held-mutex across-fork proof lives in
    // `liveness::tests::fork_safe_resets_mutex_held_by_another_thread_across_fork`).
    if run_in_isolated_process(
        "test_child_forked_during_another_threads_release_can_release",
        "XFLOCK_ISOLATED_FORK_RELEASE_TEST",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let shared_lock = dir.path().join("fork_shared.lock");
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);

    // Warm process-local release serialization tables for `shared_lock` in parent before fork.
    let warmup = acquire_xflock(&shared_lock, &opts).unwrap();
    assert!(warmup.release().unwrap());

    // SAFETY: Isolated `--test-threads=1` test process calling POSIX fork(2).
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = acquire_xflock(&shared_lock, &opts)
            .and_then(|lease| lease.release())
            .unwrap_or(false);
        // SAFETY: Exiting forked child immediately.
        unsafe { libc::_exit(if ok { 0 } else { 2 }) };
    }

    let mut status: libc::c_int = 0;
    // SAFETY: Waiting on valid child PID.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert!(!shared_lock.join("held").exists());
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "Direct POSIX fork(2) test verifying ForkSafe release table reset"
)]
#[test]
fn test_serialize_in_process_release_resets_after_native_c_fork() {
    if run_in_isolated_process(
        "test_serialize_in_process_release_resets_after_native_c_fork",
        "XFLOCK_ISOLATED_CFORK_TEST",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("cfork.lock");
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);

    // SAFETY: Isolated `--test-threads=1` process calling libc::fork() directly.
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
    assert!(!lock.join("held").exists());
}

#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "Real Linux CLONE_NEWPID nested PID-1 collision test via libc::unshare and libc::fork"
)]
#[test]
fn test_fork_real_nested_pidns_pid1_collision() {
    const INNER_ENV: &str = "XFLOCK_PIDNS_COLLISION_LOCK";
    if let Ok(lock_str) = std::env::var(INNER_ENV) {
        // Inside the outer PID namespace we are single-threaded (`--test-threads=1`) and PID 1.
        assert_eq!(
            std::process::id(),
            1,
            "outer namespace worker must be PID 1"
        );
        let lock = std::path::PathBuf::from(lock_str);
        let opts = LockOptions::new()
            .timeout(Duration::ZERO)
            .reclaim_dead(false)
            .fsync(false);
        let lease = acquire_xflock(&lock, &opts).unwrap();

        // SAFETY: Single-threaded process creating a nested child PID namespace.
        if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
            let _ = lease.release();
            // Exit 77 signals nested CLONE_NEWPID is not permitted on this kernel.
            // SAFETY: Immediate child exit.
            unsafe { libc::_exit(77) };
        }
        // SAFETY: Single-threaded process forking into the new nested PID namespace (child PID == 1).
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "nested fork failed");
        if pid == 0 {
            let code = if std::process::id() == 1 {
                let res = match lease.release() {
                    Err(LockError::WrongProcess { .. }) => 0,
                    _ => 5,
                };
                drop(lease);
                res
            } else {
                4
            };
            // SAFETY: Immediate _exit(2) in nested PID-1 child.
            unsafe { libc::_exit(code) };
        }

        let mut status: libc::c_int = 0;
        // SAFETY: Waiting on valid nested child PID.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        // Parent PID 1's owner record must still be intact and releasable by parent.
        assert!(
            lock.join("held")
                .join(format!("owner-{}.json", lease.token()))
                .is_file()
        );
        assert!(lease.release().unwrap());
        assert!(!lock.join("held").exists());
        return;
    }

    let require_ns = std::env::var("XFLOCK_REQUIRE_NAMESPACE_TESTS").is_ok_and(|v| v == "1");
    let mut base_args: Vec<&str> = vec!["--pid", "--fork"];
    // SAFETY: `libc::geteuid()` has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        base_args.insert(0, "--map-root-user");
    }

    let probe = std::process::Command::new("unshare")
        .args(&base_args)
        .arg("true")
        .output();
    if !matches!(probe, Ok(ref out) if out.status.success()) {
        assert!(
            !require_ns,
            "XFLOCK_REQUIRE_NAMESPACE_TESTS=1 but unshare {base_args:?} failed: {probe:?}"
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("nested_pid1.lock");
    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new("unshare")
        .args(&base_args)
        .arg(&exe)
        .args([
            "--exact",
            "test_fork_real_nested_pidns_pid1_collision",
            "--test-threads=1",
        ])
        .env(INNER_ENV, lock.as_os_str())
        .output()
        .unwrap();
    if out.status.code() == Some(77) {
        assert!(
            !require_ns,
            "XFLOCK_REQUIRE_NAMESPACE_TESTS=1 but nested CLONE_NEWPID unshare was denied"
        );
        return;
    }
    assert!(
        out.status.success(),
        "nested PID-1 collision test failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(!lock.join("held").exists());
}

#[cfg(windows)]
#[test]
fn test_windows_native_ntfs_junction_and_long_path() {
    use std::os::windows::fs::MetadataExt;
    use std::path::PathBuf;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let dir = tempfile::tempdir().unwrap();
    let zero_opts = LockOptions::new().timeout(Duration::ZERO).fsync(false);
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(2))
        .fsync(false);

    // 1. Native NTFS directory junction (`cmd /C mklink /J`) at `<lock>` and at `<lock>/held`.
    let target_dir = dir.path().join("junction_target");
    fs::create_dir(&target_dir).unwrap();
    let sentinel = target_dir.join("keep.txt");
    fs::write(&sentinel, b"untouched").unwrap();

    let junction_lock = dir.path().join("junction.lock");
    let mk_lock = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_lock)
        .arg(&target_dir)
        .output()
        .unwrap();
    assert!(
        mk_lock.status.success(),
        "mklink /J failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mk_lock.stdout),
        String::from_utf8_lossy(&mk_lock.stderr),
    );

    assert!(matches!(
        acquire_xflock(&junction_lock, &zero_opts),
        Err(LockError::NotADirectory { .. })
    ));
    assert!(matches!(
        release_xflock(
            &junction_lock,
            "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n"
        ),
        Err(LockError::NotADirectory { .. })
    ));
    let jmeta = fs::symlink_metadata(&junction_lock).unwrap();
    assert_ne!(
        jmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
        0,
        "NTFS junction must remain intact and un-clobbered"
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");

    let lock_with_junction_held = dir.path().join("jheld.lock");
    fs::create_dir(&lock_with_junction_held).unwrap();
    fs::write(lock_with_junction_held.join(".xflock-f02"), b"").unwrap();
    let junction_held = lock_with_junction_held.join("held");
    let mk_held = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_held)
        .arg(&target_dir)
        .output()
        .unwrap();
    assert!(
        mk_held.status.success(),
        "mklink /J for held failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mk_held.stdout),
        String::from_utf8_lossy(&mk_held.stderr),
    );
    assert!(matches!(
        acquire_xflock(&lock_with_junction_held, &zero_opts),
        Err(LockError::NotADirectory { .. })
    ));
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");

    // Remove junctions cleanly before proceeding (removes reparse point only, not target).
    fs::remove_dir(&junction_lock).unwrap();
    fs::remove_dir(&junction_held).unwrap();
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");

    // 2. `\\?\` verbatim lock path strictly exceeding Windows MAX_PATH (260 chars).
    let base_abs = fs::canonicalize(dir.path()).unwrap();
    let base_str = base_abs.to_string_lossy();
    let verbatim_base = if base_str.starts_with(r"\\?\") {
        PathBuf::from(base_str.as_ref())
    } else {
        PathBuf::from(format!(r"\\?\{base_str}"))
    };
    let long_root = verbatim_base.join("longpath_root");
    let mut deep_parent = long_root.clone();
    let mut idx = 0u32;
    while deep_parent.to_string_lossy().len() < 275 {
        deep_parent = deep_parent.join(format!("seg_{idx:02}_0123456789abcdef0123456789"));
        idx += 1;
    }
    fs::create_dir_all(&deep_parent).unwrap();
    let long_lock = deep_parent.join("verbatim_long.lock");
    let plain_len = long_lock
        .to_string_lossy()
        .strip_prefix(r"\\?\")
        .map_or_else(|| long_lock.to_string_lossy().len(), str::len);
    assert!(
        plain_len > 260,
        "expected lock path > 260 chars without \\\\?\\ prefix, got {plain_len}"
    );

    let lease = acquire_xflock(&long_lock, &opts).unwrap();
    assert!(
        long_lock
            .join("held")
            .join(format!("owner-{}.json", lease.token()))
            .is_file()
    );
    match acquire_xflock(&long_lock, &zero_opts) {
        Err(LockError::Timeout {
            holder_state,
            holder_token,
            ..
        }) => {
            assert_eq!(holder_state, LockHolderState::Running);
            assert_eq!(holder_token.as_deref(), Some(lease.token()));
        }
        other => panic!("expected Timeout(Running) on long path, got {other:?}"),
    }
    assert!(lease.release().unwrap());
    assert!(!long_lock.join("held").exists());

    let scoped: Result<u32, WithLockError<std::io::Error>> =
        with_xflock(&long_lock, &opts, |held| {
            assert!(held.lock_path().join("held").is_dir());
            Ok(7)
        });
    assert_eq!(scoped.unwrap(), 7);
    assert!(!long_lock.join("held").exists());
    assert!(clean_xflock(&long_lock).unwrap());
    assert!(!long_lock.exists());

    // Remove the >260-char tree via verbatim path so `tempfile::TempDir` drop succeeds cleanly.
    fs::remove_dir_all(&long_root).unwrap();
}

#[cfg(windows)]
#[test]
fn test_windows_long_path_without_a_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let mut parent = dir.path().to_path_buf();
    while parent.as_os_str().len() < 275 {
        parent.push("seg_0123456789abcdef0123456789");
    }
    fs::create_dir_all(&parent).unwrap();
    let lock = parent.join("plain_long.lock");
    assert!(!lock.to_str().unwrap().starts_with(r"\\?\"));

    let opts = LockOptions::new().timeout(Duration::ZERO).fsync(false);
    let lease = acquire_xflock(&lock, &opts).unwrap();
    assert!(
        lock.join("held")
            .join(format!("owner-{}.json", lease.token()))
            .is_file()
    );
    assert!(matches!(
        acquire_xflock(&lock, &opts),
        Err(LockError::Timeout {
            holder_state: LockHolderState::Running,
            ..
        })
    ));
    assert!(lease.release().unwrap());
    assert!(clean_xflock(&lock).unwrap());
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
}
