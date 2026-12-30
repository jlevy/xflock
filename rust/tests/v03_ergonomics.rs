//! Integration tests for v0.3.0 Issue #38 ergonomics:
//! `XfLock::assert_owned`, `XfLock::is_acquiring_process`, `LockOptions::private`,
//! `LockOptions::no_timeout`, and `LockError::Timeout::holder_owner`.

use std::fs;
use std::thread;
use std::time::Duration;

use xflock::{LockError, LockHolderState, LockOptions, acquire_xflock, release_xflock};

#[test]
fn assert_owned_live_released_external_and_retire_rename() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lock_path = dir.path().join("fence.lock");
    let opts = LockOptions::new().fsync(false);

    let lease = acquire_xflock(&lock_path, &opts).expect("acquire");
    assert!(lease.is_acquiring_process());
    lease.assert_owned().expect("owned while held");

    // Rename owner file out to a retire receipt (inode still alive elsewhere): must fail!
    let owner_path = lock_path
        .join("held")
        .join(format!("owner-{}.json", lease.token()));
    let retired_path = lock_path.join("retire-20261229T000000Z-000001-abc.json");
    fs::rename(&owner_path, &retired_path).expect("rename out");
    let err = lease.assert_owned().expect_err("lost after rename");
    assert!(matches!(err, LockError::Lost { .. }), "got {err:?}");
    assert_eq!(err.token(), Some(lease.token()));

    // Move back, verify live, then release cleanly.
    fs::rename(&retired_path, &owner_path).expect("rename back");
    lease.assert_owned().expect("owned again");
    assert!(lease.release().expect("release"));

    // Released handle returns LockError::Lost immediately.
    let err_rel = lease.assert_owned().expect_err("lost after release");
    assert!(matches!(err_rel, LockError::Lost { .. }), "got {err_rel:?}");

    // Externally released lock returns LockError::Lost.
    let lease2 = acquire_xflock(&lock_path, &opts).expect("acquire 2");
    assert!(release_xflock(&lock_path, lease2.token()).expect("external release"));
    let err_ext = lease2.assert_owned().expect_err("lost after external");
    assert!(matches!(err_ext, LockError::Lost { .. }), "got {err_ext:?}");
}

#[cfg(unix)]
#[test]
fn assert_owned_fifo_and_symlink_fail_fast_without_blocking() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().expect("tempdir");
    let opts = LockOptions::new().fsync(false);

    // 1. FIFO planted at owner-<token>.json must NOT block and must return LockError::Lost.
    let fifo_lock = dir.path().join("fifo.lock");
    let lease = acquire_xflock(&fifo_lock, &opts).expect("acquire fifo");
    let owner_path = fifo_lock
        .join("held")
        .join(format!("owner-{}.json", lease.token()));
    fs::remove_file(&owner_path).expect("unlink owner");
    let c_fifo = std::ffi::CString::new(owner_path.as_os_str().as_bytes()).expect("cstring");
    #[expect(unsafe_code, reason = "Creating a test FIFO via POSIX libc::mkfifo")]
    // SAFETY: valid NUL-terminated path passed to POSIX mkfifo.
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    let err = lease.assert_owned().expect_err("FIFO must be Lost");
    assert!(matches!(err, LockError::Lost { .. }), "got {err:?}");
    fs::remove_file(&owner_path).expect("cleanup fifo");
    fs::remove_dir(fifo_lock.join("held")).expect("cleanup held");

    // 2. Symlink planted at owner-<token>.json must return LockError::Lost.
    let sym_lock = dir.path().join("sym.lock");
    let lease2 = acquire_xflock(&sym_lock, &opts).expect("acquire sym");
    let owner2 = sym_lock
        .join("held")
        .join(format!("owner-{}.json", lease2.token()));
    let target = dir.path().join("target.json");
    fs::write(&target, b"{}").expect("write target");
    fs::remove_file(&owner2).expect("unlink owner2");
    symlink(&target, &owner2).expect("symlink owner2");
    let err2 = lease2.assert_owned().expect_err("symlink must be Lost");
    assert!(matches!(err2, LockError::Lost { .. }), "got {err2:?}");
    fs::remove_file(&owner2).expect("cleanup symlink");
    fs::remove_dir(sym_lock.join("held")).expect("cleanup held");
}

#[cfg(unix)]
#[test]
fn private_option_creates_0700_dirs_and_0600_files_without_chmodding_existing() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let existing = dir.path().join("existing");
    fs::create_dir(&existing).expect("create existing");
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).expect("chmod 755");

    let lock_path = existing.join("new_a").join("new_b").join("secret.lock");
    let opts = LockOptions::new()
        .make_parents(true)
        .private(true)
        .fsync(false);
    let lease = acquire_xflock(&lock_path, &opts).expect("acquire private");

    let mode =
        |p: &std::path::Path| fs::symlink_metadata(p).expect("lstat").permissions().mode() & 0o777;
    assert_eq!(mode(&existing), 0o755, "must not chmod pre-existing parent");
    assert_eq!(mode(&existing.join("new_a")), 0o700);
    assert_eq!(mode(&existing.join("new_a").join("new_b")), 0o700);
    assert_eq!(mode(&lock_path), 0o700);
    assert_eq!(mode(&lock_path.join("held")), 0o700);
    assert_eq!(mode(&lock_path.join(".xflock-f02")), 0o600);
    assert_eq!(
        mode(
            &lock_path
                .join("held")
                .join(format!("owner-{}.json", lease.token()))
        ),
        0o600
    );
    assert!(lease.release().expect("release private"));
}

#[test]
fn timeout_populates_holder_owner_and_no_timeout_waits_for_release() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lock_path = dir.path().join("holder_and_wait.lock");
    let holder = acquire_xflock(&lock_path, &LockOptions::new().fsync(false)).expect("holder");

    // Try-lock timeout carries structured holder_owner.
    let err = acquire_xflock(
        &lock_path,
        &LockOptions::new().timeout(Duration::ZERO).fsync(false),
    )
    .expect_err("expected timeout");
    match err {
        LockError::Timeout {
            holder_token,
            holder_state,
            holder_owner,
            ..
        } => {
            assert_eq!(holder_token.as_deref(), Some(holder.token()));
            assert_eq!(holder_state, LockHolderState::Running);
            let owner = holder_owner.expect("holder_owner must be populated");
            assert_eq!(owner.format, "f02");
            assert_eq!(owner.token, holder.token());
            assert_eq!(owner.pid, std::process::id());
        }
        other => panic!("expected Timeout, got {other:?}"),
    }

    // `no_timeout()` waits until background thread releases the lock.
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        holder.release().expect("release holder");
    });

    let wait_opts = LockOptions::new()
        .no_timeout()
        .poll_interval(Duration::from_millis(10))
        .fsync(false);
    let waiter = acquire_xflock(&lock_path, &wait_opts).expect("waiter acquires");
    waiter.assert_owned().expect("waiter owned");
    assert!(waiter.release().expect("release waiter"));
    releaser.join().expect("join releaser");
}

#[cfg(unix)]
#[test]
fn assert_owned_readonly_held_unix_socket_and_private_parent_edge_cases() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().expect("tempdir");
    let opts = LockOptions::new().fsync(false);

    // 1. Read-only `<lock>/held` (0o555, simulating multi-user 0o755 takeover):
    //    - while our owner file is present, assert_owned() succeeds
    //    - when our owner file is absent, assert_owned() returns LockError::Lost (not Io/PermissionDenied)
    let ro_lock = dir.path().join("ro_held.lock");
    let lease = acquire_xflock(&ro_lock, &opts).expect("acquire ro");
    let held = ro_lock.join("held");
    let owner_path = held.join(format!("owner-{}.json", lease.token()));
    fs::set_permissions(&held, fs::Permissions::from_mode(0o555)).expect("chmod 555");
    lease.assert_owned().expect("owned even when held is 0o555");
    fs::set_permissions(&held, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    fs::remove_file(&owner_path).expect("unlink owner");
    fs::set_permissions(&held, fs::Permissions::from_mode(0o555)).expect("chmod 555 again");
    let err = lease
        .assert_owned()
        .expect_err("missing owner under 0o555 held must be Lost");
    assert!(matches!(err, LockError::Lost { .. }), "got {err:?}");
    fs::set_permissions(&held, fs::Permissions::from_mode(0o755)).expect("restore 755");
    fs::remove_dir(&held).expect("cleanup held");

    // 2. Planted Unix domain socket at owner-<token>.json -> LockError::Lost (on macOS & Linux).
    //    Use a short `/tmp`-rooted directory so `sun_path` stays under macOS's 104-byte limit.
    let short_dir = tempfile::Builder::new()
        .prefix("x")
        .tempdir_in("/tmp")
        .expect("short tempdir");
    let sock_lock = short_dir.path().join("a");
    let lease_sock = acquire_xflock(&sock_lock, &opts).expect("acquire sock");
    let sock_path = sock_lock
        .join("held")
        .join(format!("owner-{}.json", lease_sock.token()));
    fs::remove_file(&sock_path).expect("unlink owner for socket");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    let err_sock = lease_sock
        .assert_owned()
        .expect_err("Unix socket must be Lost");
    assert!(
        matches!(err_sock, LockError::Lost { .. }),
        "got {err_sock:?}"
    );
    drop(listener);
    fs::remove_file(&sock_path).expect("cleanup socket");
    fs::remove_dir(sock_lock.join("held")).expect("cleanup held");

    // 3. `make_parents(true).private(true)` follows intermediate symlink-to-dir without chmodding target.
    let target_dir = dir.path().join("sym_target");
    fs::create_dir(&target_dir).expect("create target");
    fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    let sym_parent = dir.path().join("sym_parent");
    symlink(&target_dir, &sym_parent).expect("symlink parent");
    let sym_lock = sym_parent.join("sub").join("via_sym.lock");
    let priv_opts = LockOptions::new()
        .make_parents(true)
        .private(true)
        .fsync(false);
    let sym_lease = acquire_xflock(&sym_lock, &priv_opts).expect("acquire via symlink");
    let mode =
        |p: &std::path::Path| fs::symlink_metadata(p).expect("lstat").permissions().mode() & 0o777;
    assert_eq!(mode(&target_dir), 0o755);
    assert_eq!(mode(&sym_parent.join("sub")), 0o700);
    assert_eq!(mode(&sym_lock), 0o700);
    assert!(sym_lease.release().expect("release sym_lease"));

    // 4. `make_parents(true).private(true)` with an intermediate regular file fails cleanly.
    let blocker = dir.path().join("file_blocker");
    fs::write(&blocker, b"x").expect("write blocker");
    let err_parent = acquire_xflock(blocker.join("nested").join("bad.lock"), &priv_opts)
        .expect_err("regular file intermediate parent must fail");
    assert!(
        matches!(
            err_parent,
            LockError::NotADirectory { .. } | LockError::Io { .. }
        ),
        "got {err_parent:?}"
    );
}
