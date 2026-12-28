//! Integration tests for v0.2 ergonomics, names with a leading dot, and read-only lock inspection.

use std::fs;
use std::path::{Path, PathBuf};

use xflock::{
    LockError, LockInvalidReason, LockOptions, LockOwnerLiveness, LockStatus, acquire_xflock,
    inspect_xflock, is_valid_lock_name, release_xflock, with_xflock,
};

const SAMPLE_TOKEN: &str = "20261219T143012Z-481920-k8f2x9q1m0v7c3b5p4n";
const SAMPLE_TOKEN_2: &str = "20261219T143013Z-481920-k8f2x9q1m0v7c3b5p4m";

/// The directory in a lock directory that holds the record while the lock is held.
fn held(lock: &Path) -> PathBuf {
    lock.join("held")
}

fn write_owner_json(lock: &Path, token: &str, body: &str) {
    fs::create_dir_all(held(lock)).expect("mkdir");
    fs::write(held(lock).join(format!("owner-{token}.json")), body).expect("write owner");
}

#[test]
fn test_is_valid_lock_name_and_dot_names() {
    for good in [
        "index.lock",
        ".xflock",
        ".app.lock",
        "_job.lock",
        "..job.lock",
        "COM0.lock",
    ] {
        assert!(is_valid_lock_name(good), "{good} should be valid");
    }
    for bad in [
        "",
        "-bad.lock",
        "trailing.",
        "foo.locktmp",
        "foo.LOCKTMP",
        ".locktmp",
        "CON",
        "nul.lock",
        "dir/app.lock",
        "dir\\app.lock",
        "caf\u{00e9}.lock",
    ] {
        assert!(!is_valid_lock_name(bad), "{bad} should be invalid");
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let opts = LockOptions::new().fsync(false);
    // Each lock keeps all its entries in its own directory, which stays.
    let names = [
        "settings.lock",
        ".settings.lock",
        ".xflock",
        "_job.lock",
        "..job.lock",
    ];
    for name in names {
        let lp = dir.path().join(name);
        let res: Result<(), xflock::WithLockError<()>> = with_xflock(&lp, &opts, |_| Ok(()));
        res.expect("acquire/release");
        assert!(lp.is_dir(), "{name}");
        assert_eq!(fs::read_dir(&lp).expect("list").count(), 0, "{name}");
    }
    assert_eq!(fs::read_dir(dir.path()).expect("list").count(), names.len());

    // `settings.lock` and `.settings.lock` are two locks.
    let plain = acquire_xflock(dir.path().join("settings.lock"), &opts).expect("acquire plain");
    let dot = acquire_xflock(dir.path().join(".settings.lock"), &opts).expect("acquire dot");
    assert_ne!(plain.token(), dot.token());
    assert!(dot.release().expect("release dot"));
    assert!(plain.release().expect("release plain"));
}

#[test]
fn test_inspect_xflock_all_states_and_invalid_reasons() {
    let dir = tempfile::tempdir().expect("tempdir");
    let opts = LockOptions::new().fsync(false);

    // 1. Unlocked (parent exists vs parent missing)
    let absent = dir.path().join("absent.lock");
    let info = inspect_xflock(&absent).expect("inspect absent");
    assert_eq!(info.status, LockStatus::Unlocked);
    assert_eq!(info.holder_state, None);
    assert_eq!(info.invalid_reason, None);
    assert_eq!(info.token(), None);
    assert_eq!(info.record_token, None);
    assert_eq!(info.detail, None);

    let missing_parent = dir.path().join("nope").join("missing.lock");
    let info_mp = inspect_xflock(&missing_parent).expect("inspect missing parent");
    assert_eq!(info_mp.status, LockStatus::Unlocked);
    assert_eq!(
        info_mp.detail.as_deref(),
        Some("parent directory does not exist")
    );

    // A lock directory without `held`, also with a file that is not xflock's, is free.
    let free = dir.path().join("free.lock");
    fs::create_dir(&free).expect("mkdir free");
    fs::write(free.join(".DS_Store"), "junk").expect("write junk");
    let info_free = inspect_xflock(&free).expect("inspect free");
    assert_eq!(info_free.status, LockStatus::Unlocked);
    assert_eq!(info_free.detail, None);
    assert_eq!(fs::read_dir(&free).expect("list").count(), 1);

    // 2. Empty directory
    let empty = dir.path().join("empty.lock");
    fs::create_dir_all(held(&empty)).expect("mkdir empty");
    let info_e = inspect_xflock(&empty).expect("inspect empty");
    assert_eq!(info_e.status, LockStatus::Empty);

    // 3. Clean held lock (running self)
    let held_path = dir.path().join("held.lock");
    let lease = acquire_xflock(&held_path, &opts).expect("acquire");
    let info_h = inspect_xflock(&held_path).expect("inspect held");
    assert_eq!(info_h.status, LockStatus::Locked);
    assert_eq!(info_h.holder_state, Some(LockOwnerLiveness::Running));
    assert_eq!(info_h.invalid_reason, None);
    assert_eq!(info_h.token(), Some(lease.token()));
    assert_eq!(info_h.record_token.as_deref(), Some(lease.token()));
    let owner = info_h.owner.as_ref().expect("owner");
    assert_eq!(owner.format, "f01");
    assert_eq!(owner.pid, std::process::id());
    assert!(lease.release().expect("release"));

    // 4. Held lock with host=null (unknown)
    let null_host = dir.path().join("null_host.lock");
    write_owner_json(
        &null_host,
        SAMPLE_TOKEN,
        &format!(
            r#"{{"xflock":"f01","token":"{SAMPLE_TOKEN}","host":null,"pid":4242,"machine_id":null,"boot_id":null,"pidns":null,"timens":null,"start":null}}"#
        ),
    );
    let null_host_info = inspect_xflock(&null_host).expect("inspect null host");
    assert_eq!(null_host_info.status, LockStatus::Locked);
    assert_eq!(
        null_host_info.holder_state,
        Some(LockOwnerLiveness::Unknown)
    );
    assert_eq!(null_host_info.owner.as_ref().expect("owner").host, None);

    // 5. invalid: foreign_entries alongside valid owner
    let dirty = dir.path().join("dirty.lock");
    let lease_d = acquire_xflock(&dirty, &opts).expect("acquire dirty");
    fs::write(held(&dirty).join(".DS_Store"), "junk").expect("write junk");
    let info_d = inspect_xflock(&dirty).expect("inspect dirty");
    assert_eq!(info_d.status, LockStatus::Invalid);
    assert_eq!(
        info_d.invalid_reason,
        Some(LockInvalidReason::ForeignEntries)
    );
    assert_eq!(info_d.holder_state, Some(LockOwnerLiveness::Running));
    assert_eq!(info_d.token(), Some(lease_d.token()));
    assert_eq!(info_d.foreign_entries, vec![String::from(".DS_Store")]);
    fs::remove_file(held(&dirty).join(".DS_Store")).expect("rm junk");
    assert!(lease_d.release().expect("release dirty"));

    // 6. invalid: unreadable_record (0-byte regular file exposes record_token and recovers)
    let zero = dir.path().join("zero.lock");
    write_owner_json(&zero, SAMPLE_TOKEN, "");
    let info_z = inspect_xflock(&zero).expect("inspect zero");
    assert_eq!(info_z.status, LockStatus::Invalid);
    assert_eq!(
        info_z.invalid_reason,
        Some(LockInvalidReason::UnreadableRecord)
    );
    assert_eq!(info_z.token(), None);
    assert_eq!(info_z.record_token.as_deref(), Some(SAMPLE_TOKEN));
    assert!(
        release_xflock(&zero, info_z.record_token.as_deref().expect("tok")).expect("recover zero")
    );
    assert!(!held(&zero).exists());

    // 7. invalid: unsupported_format (f02 regular file)
    let f02 = dir.path().join("f02.lock");
    write_owner_json(
        &f02,
        SAMPLE_TOKEN,
        &format!(r#"{{"xflock":"f02","token":"{SAMPLE_TOKEN}"}}"#),
    );
    let info_f02 = inspect_xflock(&f02).expect("inspect f02");
    assert_eq!(info_f02.status, LockStatus::Invalid);
    assert_eq!(
        info_f02.invalid_reason,
        Some(LockInvalidReason::UnsupportedFormat)
    );
    assert_eq!(info_f02.record_token.as_deref(), Some(SAMPLE_TOKEN));
    assert!(
        info_f02
            .detail
            .as_deref()
            .is_some_and(|d| d.starts_with("unsupported lock format: f02"))
    );

    // 8. invalid: multiple_owners
    let multi = dir.path().join("multi.lock");
    write_owner_json(&multi, SAMPLE_TOKEN, "");
    write_owner_json(&multi, SAMPLE_TOKEN_2, "");
    fs::write(held(&multi).join("stray.txt"), "x").expect("write stray");
    let info_m = inspect_xflock(&multi).expect("inspect multi");
    assert_eq!(info_m.status, LockStatus::Invalid);
    assert_eq!(
        info_m.invalid_reason,
        Some(LockInvalidReason::MultipleOwners)
    );
    assert_eq!(info_m.record_token, None);
    assert_eq!(info_m.foreign_entries, vec![String::from("stray.txt")]);

    // 9. invalid: not_a_lock + 64-entry cap + Unicode scalar sort
    let notlock = dir.path().join("notlock.lock");
    fs::create_dir_all(held(&notlock)).expect("mkdir notlock");
    for i in 0..70 {
        fs::write(held(&notlock).join(format!("item-{i:03}")), "").expect("write item");
    }
    let info_nl = inspect_xflock(&notlock).expect("inspect notlock");
    assert_eq!(info_nl.status, LockStatus::Invalid);
    assert_eq!(info_nl.invalid_reason, Some(LockInvalidReason::NotALock));
    assert_eq!(info_nl.foreign_entries.len(), 64);
    assert!(
        info_nl
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("showing 64 of 70"))
    );

    let sort_dir = dir.path().join("sort.lock");
    fs::create_dir_all(held(&sort_dir)).expect("mkdir sort");
    fs::write(held(&sort_dir).join("\u{10000}"), "").expect("write astral");
    fs::write(held(&sort_dir).join("\u{e000}"), "").expect("write bmp");
    let info_s = inspect_xflock(&sort_dir).expect("inspect sort");
    assert_eq!(
        info_s.foreign_entries,
        vec![String::from("\u{e000}"), String::from("\u{10000}")]
    );

    // 10. Oversized and token-mismatched regular owner files expose record_token
    let oversized = dir.path().join("oversized.lock");
    let tok_over = "20261219T143012Z-481920-over0000000001";
    write_owner_json(&oversized, tok_over, &" ".repeat(4097));
    let info_over = inspect_xflock(&oversized).expect("inspect oversized");
    assert_eq!(info_over.status, LockStatus::Invalid);
    assert_eq!(
        info_over.invalid_reason,
        Some(LockInvalidReason::UnreadableRecord)
    );
    assert_eq!(info_over.record_token.as_deref(), Some(tok_over));

    let mismatch = dir.path().join("mismatch.lock");
    let tok_m1 = "20261219T143012Z-481920-mism0000000001";
    let tok_m2 = "20261219T143012Z-481920-mism0000000002";
    write_owner_json(
        &mismatch,
        tok_m1,
        &format!(
            "{{\"xflock\":\"f01\",\"token\":\"{tok_m2}\",\"host\":\"r\",\"pid\":42,\"machine_id\":null,\"boot_id\":null,\"pidns\":null,\"timens\":null,\"start\":null}}\n"
        ),
    );
    let info_mis = inspect_xflock(&mismatch).expect("inspect mismatch");
    assert_eq!(info_mis.status, LockStatus::Invalid);
    assert_eq!(
        info_mis.invalid_reason,
        Some(LockInvalidReason::UnreadableRecord)
    );
    assert_eq!(info_mis.record_token.as_deref(), Some(tok_m1));

    // 11. Non-dir and invalid lock name errors (preserving lock_path context)
    let regular = dir.path().join("regular.lock");
    fs::write(&regular, "not a dir").expect("write regular");
    let reg_err = inspect_xflock(&regular).expect_err("regular file must fail");
    assert!(matches!(reg_err, LockError::NotADirectory { .. }));
    assert_eq!(reg_err.lock_path(), Some(regular.as_path()));
    // The same for `held`.
    let regular_held = dir.path().join("regular_held.lock");
    fs::create_dir(&regular_held).expect("mkdir regular_held");
    fs::write(held(&regular_held), "not a dir").expect("write regular held");
    let held_err = inspect_xflock(&regular_held).expect_err("regular held must fail");
    assert!(
        matches!(&held_err, LockError::NotADirectory { path, .. } if *path == held(&regular_held))
    );
    assert_eq!(held_err.lock_path(), Some(regular_held.as_path()));

    // 12. A lock of xflock 0.2 or earlier, whose record is directly in the lock directory.
    let old = dir.path().join("old.lock");
    let old_record = old.join(format!("owner-{SAMPLE_TOKEN}.json"));
    fs::create_dir(&old).expect("mkdir old");
    fs::write(&old_record, "{}").expect("write old record");
    let info_old = inspect_xflock(&old).expect("inspect old");
    assert_eq!(info_old.status, LockStatus::Invalid);
    assert_eq!(
        info_old.invalid_reason,
        Some(LockInvalidReason::UnsupportedFormat)
    );
    let expected = format!(
        "lock {lock} is held by xflock 0.2 or earlier ({record} names its process), and this \
         version cannot share a lock with it: stop every program that uses xflock 0.2 or earlier \
         on this lock, delete {lock} and, if present, {old_dir}, upgrade those programs to xflock \
         0.3 or later, and run this again",
        lock = old.display(),
        record = old_record.display(),
        old_dir = dir.path().join(".old.lock.locktmp").display(),
    );
    assert_eq!(info_old.detail.as_deref(), Some(expected.as_str()));
    assert!(!held(&old).exists());
    assert!(matches!(
        inspect_xflock(dir.path().join("-bad.lock")),
        Err(LockError::InvalidInput { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlink at lock path fails with NotADirectory carrying lock_path.
        let target_dir = dir.path().join("sym_target");
        fs::create_dir(&target_dir).expect("mkdir target");
        let sym_lock = dir.path().join("sym.lock");
        symlink(&target_dir, &sym_lock).expect("symlink lock");
        let sym_err = inspect_xflock(&sym_lock).expect_err("symlink lock must fail");
        assert!(matches!(sym_err, LockError::NotADirectory { .. }));
        assert_eq!(sym_err.lock_path(), Some(sym_lock.as_path()));

        // Symlink owner file inside lock dir yields unreadable_record with record_token=None.
        let sym_owner_dir = dir.path().join("sym_owner.lock");
        fs::create_dir_all(held(&sym_owner_dir)).expect("mkdir sym_owner");
        let tok_sym = "20261219T143012Z-481920-symown00000001";
        let decoy = dir.path().join("decoy.json");
        fs::write(
            &decoy,
            format!(
                "{{\"xflock\":\"f01\",\"token\":\"{tok_sym}\",\"host\":\"r\",\"pid\":42,\"machine_id\":null,\"boot_id\":null,\"pidns\":null,\"timens\":null,\"start\":null}}\n"
            ),
        )
        .expect("write decoy");
        symlink(
            &decoy,
            held(&sym_owner_dir).join(format!("owner-{tok_sym}.json")),
        )
        .expect("symlink owner");
        let info_sym = inspect_xflock(&sym_owner_dir).expect("inspect sym_owner");
        assert_eq!(info_sym.status, LockStatus::Invalid);
        assert_eq!(
            info_sym.invalid_reason,
            Some(LockInvalidReason::UnreadableRecord)
        );
        assert_eq!(info_sym.record_token, None);

        #[cfg(target_os = "linux")]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let raw_dir = dir.path().join("raw_bytes.lock");
            fs::create_dir_all(held(&raw_dir)).expect("mkdir raw_bytes");
            fs::write(
                held(&raw_dir).join(OsStr::from_bytes(b"bad_\xff_name")),
                b"",
            )
            .expect("write raw");
            let info_raw = inspect_xflock(&raw_dir).expect("inspect raw_bytes");
            assert_eq!(
                info_raw.foreign_entries,
                vec![String::from("bad_\u{fffd}_name")]
            );
        }
    }
}
