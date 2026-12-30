// Port of Python: python/tests/conformance_driver.py

//! Thin black-box conformance CLI adapter for the Rust `xflock` crate.
//!
//! Uses ONLY `xflock`'s public API so building and running this example against an unpacked
//! `.crate` exercises the real packaged artifact.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::{self, Command, ExitCode};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use xflock::{
    LockError, LockHolderState, LockOptions, WithLockError, XfLock, acquire_xflock, clean_xflock,
    inspect_xflock, is_valid_lock_name, release_xflock, with_xflock,
};

const BASE36_CHARS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

#[derive(Debug)]
struct BodyError(String);

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BodyError {}

fn emit(payload: &Value) {
    let mut stdout = io::stdout().lock();
    let line = serde_json::to_string(payload).expect("serialize JSON payload");
    let _ = writeln!(stdout, "{line}");
    let _ = stdout.flush();
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!("invalid boolean value: {raw:?}")),
    }
}

fn parse_duration_secs(name: &str, raw: &str) -> Result<Duration, String> {
    raw.parse()
        .ok()
        .filter(|val| (0.0..=9_223_372_036.0).contains(val))
        .map(Duration::from_secs_f64)
        .ok_or_else(|| format!("{name} must be a finite non-negative number, got {raw:?}"))
}

fn random_base36(entropy_bytes: usize) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let mut state: u128 = nanos ^ (u128::from(process::id()) << 64) ^ 0x9e37_79b9_7f4a_7c15_u128;
    // Mix via SplitMix-style steps for probe IDs.
    let mut val: u128 = 0;
    for i in 0..entropy_bytes.min(16) {
        state = state
            .wrapping_add(0x9e37_79b9_7f4a_7c15_u128)
            .wrapping_mul(0xbf58_476d_1ce4_e5b9_u128);
        let byte = (((state >> 56) ^ (state >> (i % 32))) & 0xFF) as u8;
        val = (val << 8) | u128::from(byte);
    }
    if val == 0 {
        return String::from("0");
    }
    let mut digits = Vec::new();
    while val > 0 {
        let rem = (val % 36) as usize;
        val /= 36;
        digits.push(BASE36_CHARS[rem]);
    }
    digits.reverse();
    String::from_utf8(digits).expect("ASCII base36")
}

fn error_kind(err: &LockError) -> &'static str {
    match err {
        LockError::Timeout { .. } => "timeout",
        LockError::Lost { .. } => "lost",
        LockError::ForeignEntriesLeftover { .. } => "foreign_entries_leftover",
        LockError::InvalidContainer { .. } => "invalid_container",
        LockError::WrongProcess { .. } => "wrong_process",
        LockError::InvalidInput { .. } => "invalid_input",
        LockError::ParentNotFound { .. } => "parent_not_found",
        LockError::NotADirectory { .. } => "not_a_directory",
        _ => "io_error",
    }
}

fn failure_payload(error_kind: &str, message: &str) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(String::from("ok"), Value::Bool(false));
    map.insert(
        String::from("error_kind"),
        Value::String(error_kind.to_owned()),
    );
    map.insert(String::from("holder_state"), Value::Null);
    map.insert(String::from("holder_token"), Value::Null);
    map.insert(String::from("message"), Value::String(message.to_owned()));
    map
}

fn error_payload(err: &LockError) -> Map<String, Value> {
    let mut map = failure_payload(error_kind(err), &err.to_string());
    if let LockError::Timeout {
        holder_state,
        holder_token,
        ..
    } = err
    {
        map.insert(String::from("holder_state"), json!(holder_state.as_str()));
        map.insert(String::from("holder_token"), json!(holder_token));
    }
    if let LockError::ForeignEntriesLeftover { token, entries, .. } = err {
        map.insert(String::from("token"), json!(token));
        map.insert(String::from("foreign_entries"), json!(entries));
    }
    if let LockError::InvalidContainer {
        reason,
        record_token,
        entries,
        ..
    } = err
    {
        map.insert(String::from("invalid_reason"), json!(reason.as_str()));
        map.insert(String::from("record_token"), json!(record_token));
        map.insert(String::from("foreign_entries"), json!(entries));
    }
    map
}

#[cfg(unix)]
fn apply_umask(raw: Option<&str>) -> Option<libc::mode_t> {
    let s = raw?;
    let val = u32::from_str_radix(s.trim(), 8).ok()?;
    #[allow(
        clippy::cast_possible_truncation,
        clippy::unnecessary_cast,
        reason = "libc::mode_t is u16 on macOS and u32 on Linux; octal umask <= 0o777 fits both"
    )]
    let mode = val as libc::mode_t;
    #[expect(
        unsafe_code,
        reason = "Applying --umask option requested by conformance harness"
    )]
    // SAFETY: `libc::umask` is always safe and returns the previous process umask.
    Some(unsafe { libc::umask(mode) })
}

#[cfg(unix)]
fn restore_umask(old: Option<libc::mode_t>) {
    if let Some(m) = old {
        #[expect(
            unsafe_code,
            reason = "Restoring previous process umask after conformance command"
        )]
        // SAFETY: `m` is the previous umask returned by `libc::umask`.
        let _ = unsafe { libc::umask(m) };
    }
}

#[cfg(not(unix))]
fn apply_umask(_raw: Option<&str>) -> Option<u32> {
    None
}

#[cfg(not(unix))]
fn restore_umask(_old: Option<u32>) {}

struct CommonOpts {
    lock: PathBuf,
    options: LockOptions,
    umask: Option<String>,
    release_after: bool,
    body: Option<String>,
    cmd: Vec<String>,
}

fn parse_common_opts(args: &[String], default_timeout_s: f64) -> Result<CommonOpts, String> {
    let mut lock: Option<PathBuf> = None;
    let mut timeout = Duration::from_secs_f64(default_timeout_s);
    let mut poll_interval = Duration::from_millis(50);
    let mut reclaim_dead = true;
    let mut make_parents = false;
    let mut fsync = true;
    let mut umask: Option<String> = None;
    let mut release_after = false;
    let mut body: Option<String> = None;
    let mut cmd: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            cmd = args[i + 1..].to_vec();
            break;
        }
        let next = |idx: &mut usize, flag: &str| -> Result<&str, String> {
            *idx += 1;
            args.get(*idx)
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg {
            "--lock" => lock = Some(PathBuf::from(next(&mut i, "--lock")?)),
            "--timeout" => timeout = parse_duration_secs("timeout", next(&mut i, "--timeout")?)?,
            "--poll-interval" => {
                poll_interval =
                    parse_duration_secs("poll_interval", next(&mut i, "--poll-interval")?)?;
            }
            "--reclaim-dead" => {
                reclaim_dead = parse_bool(next(&mut i, "--reclaim-dead")?)?;
            }
            "--make-parents" => {
                make_parents = parse_bool(next(&mut i, "--make-parents")?)?;
            }
            "--fsync" => {
                fsync = parse_bool(next(&mut i, "--fsync")?)?;
            }
            "--umask" => umask = Some(next(&mut i, "--umask")?.to_owned()),
            "--release-after" => {
                release_after = parse_bool(next(&mut i, "--release-after")?)?;
            }
            "--body" => body = Some(next(&mut i, "--body")?.to_owned()),
            other => return Err(format!("unknown flag: {other:?}")),
        }
        i += 1;
    }

    let lock_path = lock.ok_or("missing required --lock argument")?;
    let options = LockOptions::new()
        .timeout(timeout)
        .poll_interval(poll_interval)
        .reclaim_dead(reclaim_dead)
        .make_parents(make_parents)
        .fsync(fsync);

    Ok(CommonOpts {
        lock: lock_path,
        options,
        umask,
        release_after,
        body,
        cmd,
    })
}

fn cmd_meta() -> ExitCode {
    let artifact = env::current_exe()
        .and_then(fs::canonicalize)
        .unwrap_or_else(|_| env::current_exe().unwrap_or_else(|_| PathBuf::from("unknown")));
    let raw_artifact = artifact.to_string_lossy();
    let artifact_str = if let Some(unc) = raw_artifact.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw_artifact.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw_artifact.into_owned()
    };
    emit(&json!({
        "surface": "rust",
        "version": env!("CARGO_PKG_VERSION"),
        "artifact": artifact_str,
        "pid": process::id(),
        "capabilities": {
            "fork": cfg!(unix),
            "fifo": cfg!(unix),
            "posix_mode": cfg!(unix),
        },
    }));
    ExitCode::SUCCESS
}

fn cmd_identity(args: &[String]) -> ExitCode {
    let mut target: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--path" {
            i += 1;
            if let Some(p) = args.get(i) {
                target = Some(PathBuf::from(p));
            }
        }
        i += 1;
    }
    let Some(target_dir) = target else {
        emit(&json!({ "ok": false, "error_kind": "invalid_input", "message": "missing --path" }));
        return ExitCode::FAILURE;
    };
    if let Err(e) = fs::create_dir_all(&target_dir) {
        emit(&json!({ "ok": false, "error_kind": "io_error", "message": e.to_string() }));
        return ExitCode::FAILURE;
    }

    let probe_id = random_base36(6);
    let probe_lock = target_dir.join(format!("xflock-id-{probe_id}.lock"));
    let opts = LockOptions::new()
        .timeout(Duration::from_secs(5))
        .fsync(false);
    let lease = match acquire_xflock(&probe_lock, &opts) {
        Ok(l) => l,
        Err(e) => {
            emit(&Value::Object(error_payload(&e)));
            return ExitCode::FAILURE;
        }
    };
    let owner_file = probe_lock
        .join("held")
        .join(format!("owner-{}.json", lease.token()));
    let raw = match fs::read_to_string(&owner_file) {
        Ok(s) => s,
        Err(e) => {
            let _ = lease.release();
            emit(&json!({ "ok": false, "error_kind": "io_error", "message": e.to_string() }));
            return ExitCode::FAILURE;
        }
    };
    let _ = lease.release();
    let _ = clean_xflock(&probe_lock);
    let record: Value = serde_json::from_str(&raw).expect("valid owner JSON");
    let owner = record;

    // Behavioral local-FS probe using ONLY public acquire_xflock(reclaim_dead=true).
    let synth_lock = target_dir.join(format!("xflock-localprobe-{probe_id}.lock"));
    let synth_held = synth_lock.join("held");
    let synth_token = format!("20000101T000000Z-000000-{}", random_base36(8));
    let own_boot = owner["boot_id"].as_str().unwrap_or("").to_ascii_lowercase();
    let synth_boot = if own_boot == "00000000-0000-4000-8000-000000000001" {
        "00000000-0000-4000-8000-000000000002"
    } else {
        "00000000-0000-4000-8000-000000000001"
    };
    let mut synth_record = owner.clone();
    synth_record["token"] = json!(synth_token);
    synth_record["pid"] = json!(process::id());
    synth_record["boot_id"] = json!(synth_boot);
    synth_record["start"] = Value::Null;

    let mut is_verified_local_fs = false;
    if fs::create_dir(&synth_lock).is_ok()
        && fs::write(synth_lock.join(".xflock-f02"), b"").is_ok()
        && fs::create_dir(&synth_held).is_ok()
    {
        let synth_owner = synth_held.join(format!("owner-{synth_token}.json"));
        if fs::write(&synth_owner, serde_json::to_string(&synth_record).unwrap()).is_ok() {
            let probe_opts = LockOptions::new()
                .timeout(Duration::ZERO)
                .reclaim_dead(true)
                .fsync(false);
            match acquire_xflock(&synth_lock, &probe_opts) {
                Ok(reclaimed) => {
                    is_verified_local_fs = true;
                    let _ = reclaimed.release();
                }
                Err(LockError::Timeout {
                    // On a Linux SMB mount, nobody looks at the holder: "contended".
                    holder_state: LockHolderState::Unknown | LockHolderState::Contended,
                    ..
                }) => {
                    is_verified_local_fs = false;
                }
                Err(other) => {
                    let _ = fs::remove_dir_all(&synth_lock);
                    emit(&json!({
                        "ok": false,
                        "error_kind": "io_error",
                        "message": format!("unexpected error during local-FS probe: {other}"),
                    }));
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    let _ = fs::remove_dir_all(&synth_lock);

    emit(&json!({
        "owner": owner,
        "is_verified_local_fs": is_verified_local_fs,
    }));
    ExitCode::SUCCESS
}

fn cmd_acquire(args: &[String]) -> ExitCode {
    let parsed = match parse_common_opts(args, 0.0) {
        Ok(c) => c,
        Err(message) => {
            emit(&Value::Object(failure_payload("invalid_input", &message)));
            return ExitCode::FAILURE;
        }
    };
    let old_umask = apply_umask(parsed.umask.as_deref());
    let res = acquire_xflock(&parsed.lock, &parsed.options);
    restore_umask(old_umask);

    match res {
        Ok(lease) => {
            let tok = lease.token().to_owned();
            if parsed.release_after {
                match lease.release() {
                    Ok(released) => {
                        std::mem::forget(lease);
                        emit(&json!({ "ok": true, "token": tok, "released": released }));
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        let mut map = error_payload(&e);
                        map.insert(String::from("token"), Value::String(tok));
                        map.insert(String::from("released"), Value::Bool(lease.is_released()));
                        // Prevent Drop from retrying release during failure exit.
                        std::mem::forget(lease);
                        emit(&Value::Object(map));
                        ExitCode::FAILURE
                    }
                }
            } else {
                // Intentionally leave lock held when `--release-after false` (caller expects it on disk).
                std::mem::forget(lease);
                emit(&json!({ "ok": true, "token": tok, "released": false }));
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            emit(&Value::Object(error_payload(&e)));
            ExitCode::FAILURE
        }
    }
}

fn cmd_hold(args: &[String]) -> ExitCode {
    let parsed = match parse_common_opts(args, 30.0) {
        Ok(c) => c,
        Err(message) => {
            emit(&Value::Object(failure_payload("invalid_input", &message)));
            return ExitCode::FAILURE;
        }
    };
    let old_umask = apply_umask(parsed.umask.as_deref());
    let lease = match acquire_xflock(&parsed.lock, &parsed.options) {
        Ok(l) => {
            restore_umask(old_umask);
            l
        }
        Err(e) => {
            restore_umask(old_umask);
            emit(&Value::Object(error_payload(&e)));
            return ExitCode::FAILURE;
        }
    };

    emit(&json!({
        "event": "acquired",
        "token": lease.token(),
        "pid": process::id(),
    }));

    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(raw_line) = line_res else {
            break;
        };
        let cmd = raw_line.trim();
        if cmd.is_empty() {
            continue;
        }
        if cmd == "release" {
            match lease.release() {
                Ok(released) => {
                    emit(&json!({ "event": "released", "released": released }));
                    std::mem::forget(lease);
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    let mut map = error_payload(&e);
                    map.insert(
                        String::from("event"),
                        Value::String(String::from("released")),
                    );
                    map.insert(String::from("released"), Value::Bool(lease.is_released()));
                    emit(&Value::Object(map));
                    std::mem::forget(lease);
                    return ExitCode::FAILURE;
                }
            }
        }
        if cmd == "try-release" {
            match lease.release() {
                Ok(released) => {
                    emit(&json!({
                        "event": "try_released",
                        "ok": true,
                        "released": released,
                        "handle_released": lease.is_released(),
                    }));
                }
                Err(e) => {
                    let mut map = error_payload(&e);
                    map.insert(
                        String::from("event"),
                        Value::String(String::from("try_released")),
                    );
                    map.insert(
                        String::from("handle_released"),
                        Value::Bool(lease.is_released()),
                    );
                    emit(&Value::Object(map));
                }
            }
            continue;
        }
        if cmd == "acquire-nested" {
            let nested_opts = LockOptions::new()
                .timeout(Duration::from_millis(50))
                .poll_interval(Duration::from_millis(10));
            match acquire_xflock(lease.lock_path(), &nested_opts) {
                Ok(nested) => {
                    let tok = nested.token().to_owned();
                    let _ = nested.release();
                    emit(&json!({
                        "event": "acquire_nested",
                        "ok": true,
                        "token": tok,
                    }));
                }
                Err(e) => {
                    let mut map = error_payload(&e);
                    map.insert(
                        String::from("event"),
                        Value::String(String::from("acquire_nested")),
                    );
                    emit(&Value::Object(map));
                }
            }
            continue;
        }
        if cmd == "exit" {
            // Match Python `hold` "exit": exits without implicitly releasing (for simulating leaked/kept locks).
            std::mem::forget(lease);
            return ExitCode::SUCCESS;
        }
    }
    std::mem::forget(lease);
    ExitCode::SUCCESS
}

fn cmd_release(args: &[String]) -> ExitCode {
    let mut lock: Option<PathBuf> = None;
    let mut token: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lock" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    lock = Some(PathBuf::from(p));
                }
            }
            "--token" => {
                i += 1;
                if let Some(t) = args.get(i) {
                    token = Some(t.clone());
                }
            }
            _ => {}
        }
        i += 1;
    }
    let (Some(lock_path), Some(tok)) = (lock, token) else {
        emit(&json!({
            "ok": false,
            "error_kind": "invalid_input",
            "holder_state": Value::Null,
            "holder_token": Value::Null,
            "message": "missing --lock or --token",
        }));
        return ExitCode::FAILURE;
    };
    match release_xflock(&lock_path, &tok) {
        Ok(released) => {
            emit(&json!({ "ok": true, "released": released }));
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit(&Value::Object(error_payload(&e)));
            ExitCode::FAILURE
        }
    }
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    let mut lock: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--lock" {
            i += 1;
            if let Some(p) = args.get(i) {
                lock = Some(PathBuf::from(p));
            }
        }
        i += 1;
    }
    let Some(lock_path) = lock else {
        emit(&Value::Object(failure_payload(
            "invalid_input",
            "missing --lock",
        )));
        return ExitCode::FAILURE;
    };
    match inspect_xflock(&lock_path) {
        Ok(info) => {
            let owner_json = info.owner.as_ref().map(|o| {
                json!({
                    "format": o.format,
                    "token": o.token,
                    "host": o.host,
                    "pid": o.pid,
                    "machine_id": o.machine_id,
                    "boot_id": o.boot_id,
                    "pidns": o.pidns,
                    "timens": o.timens,
                    "start": o.start,
                })
            });
            emit(&json!({
                "ok": true,
                "status": info.status.as_str(),
                "holder_state": info.holder_state.map(xflock::LockOwnerLiveness::as_str),
                "invalid_reason": info.invalid_reason.map(xflock::LockInvalidReason::as_str),
                "token": info.token(),
                "record_token": info.record_token,
                "owner": owner_json,
                "foreign_entries": info.foreign_entries,
                "detail": info.detail,
            }));
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit(&Value::Object(error_payload(&e)));
            ExitCode::FAILURE
        }
    }
}

fn cmd_clean(args: &[String]) -> ExitCode {
    let mut lock: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--lock" {
            i += 1;
            if let Some(p) = args.get(i) {
                lock = Some(PathBuf::from(p));
            }
        }
        i += 1;
    }
    let Some(lock_path) = lock else {
        emit(&Value::Object(failure_payload(
            "invalid_input",
            "missing --lock",
        )));
        return ExitCode::FAILURE;
    };
    match clean_xflock(&lock_path) {
        Ok(cleaned) => {
            emit(&json!({ "ok": true, "cleaned": cleaned }));
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit(&Value::Object(error_payload(&e)));
            ExitCode::FAILURE
        }
    }
}

fn cmd_validate_name(args: &[String]) -> ExitCode {
    let mut name: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if let Some(val) = args[i].strip_prefix("--name=") {
            name = Some(val.to_owned());
        } else if args[i] == "--name" {
            i += 1;
            if let Some(n) = args.get(i) {
                name = Some(n.clone());
            }
        }
        i += 1;
    }
    let Some(raw) = name else {
        emit(&Value::Object(failure_payload(
            "invalid_input",
            "missing --name",
        )));
        return ExitCode::FAILURE;
    };
    emit(&json!({ "ok": true, "valid": is_valid_lock_name(&raw) }));
    ExitCode::SUCCESS
}

fn run_with_lock_body(
    lk: &XfLock,
    body: Option<&str>,
    cmd: &[String],
    extra: &mut Map<String, Value>,
) -> Result<(), BodyError> {
    if !cmd.is_empty() {
        let status = Command::new(&cmd[0])
            .args(&cmd[1..])
            .env("XFLOCK_LOCK_PATH", lk.lock_path())
            .env("XFLOCK_TOKEN", lk.token())
            .status()
            .map_err(|e| BodyError(format!("failed running body command: {e}")))?;
        let code = status.code().unwrap_or(1);
        extra.insert(String::from("cmd_exit_code"), json!(code));
        if code != 0 {
            return Err(BodyError(format!("body command exited with status {code}")));
        }
        return Ok(());
    }

    let mode = body.unwrap_or("ok");
    match mode {
        "ok" => Ok(()),
        "raise" => Err(BodyError(String::from("body failed"))),
        "early-release" => {
            let r1 = lk.release().map_err(|e| BodyError(e.to_string()))?;
            let r2 = lk.release().map_err(|e| BodyError(e.to_string()))?;
            extra.insert(String::from("first_release"), Value::Bool(r1));
            extra.insert(String::from("second_release"), Value::Bool(r2));
            Ok(())
        }
        "early-release-then-raise" => {
            let r1 = lk.release().map_err(|e| BodyError(e.to_string()))?;
            extra.insert(String::from("first_release"), Value::Bool(r1));
            Err(BodyError(String::from("body failed")))
        }
        "external-steal" => {
            let stolen =
                release_xflock(lk.lock_path(), lk.token()).map_err(|e| BodyError(e.to_string()))?;
            extra.insert(String::from("stolen"), Value::Bool(stolen));
            Ok(())
        }
        "external-steal-then-raise" => {
            let stolen =
                release_xflock(lk.lock_path(), lk.token()).map_err(|e| BodyError(e.to_string()))?;
            extra.insert(String::from("stolen"), Value::Bool(stolen));
            Err(BodyError(String::from("body failed")))
        }
        "early-release-after-steal" => {
            let stolen =
                release_xflock(lk.lock_path(), lk.token()).map_err(|e| BodyError(e.to_string()))?;
            let early = lk.release().map_err(|e| BodyError(e.to_string()))?;
            extra.insert(String::from("stolen"), Value::Bool(stolen));
            extra.insert(String::from("early_release"), Value::Bool(early));
            Ok(())
        }
        "unlink-owner" => {
            let owner_path = lk
                .lock_path()
                .join("held")
                .join(format!("owner-{}.json", lk.token()));
            fs::remove_file(owner_path).map_err(|e| BodyError(e.to_string()))?;
            Ok(())
        }
        "corrupt-owner" => {
            let owner_path = lk
                .lock_path()
                .join("held")
                .join(format!("owner-{}.json", lk.token()));
            fs::write(owner_path, "{corrupt").map_err(|e| BodyError(e.to_string()))?;
            Ok(())
        }
        other if other.starts_with("add-foreign:") => {
            let foreign_name = &other["add-foreign:".len()..];
            fs::write(lk.lock_path().join("held").join(foreign_name), b"junk")
                .map_err(|e| BodyError(e.to_string()))?;
            Ok(())
        }
        other => Err(BodyError(format!("unknown --body mode: {other:?}"))),
    }
}

fn cmd_with_lock(args: &[String]) -> ExitCode {
    let parsed = match parse_common_opts(args, 0.5) {
        Ok(c) => c,
        Err(message) => {
            let mut map = failure_payload("invalid_input", &message);
            map.insert(String::from("lock_lost"), Value::Bool(false));
            emit(&Value::Object(map));
            return ExitCode::FAILURE;
        }
    };
    let old_umask = apply_umask(parsed.umask.as_deref());
    let mut extra = Map::new();
    let mut held_token: Option<String> = None;

    let res = with_xflock(&parsed.lock, &parsed.options, |lk| {
        held_token = Some(lk.token().to_owned());
        run_with_lock_body(lk, parsed.body.as_deref(), &parsed.cmd, &mut extra)
    });
    restore_umask(old_umask);

    match res {
        Ok(()) => {
            let mut map = Map::new();
            map.insert(String::from("ok"), Value::Bool(true));
            map.insert(String::from("lock_lost"), Value::Bool(false));
            map.insert(String::from("released"), Value::Bool(true));
            for (k, v) in extra {
                map.insert(k, v);
            }
            emit(&Value::Object(map));
            ExitCode::SUCCESS
        }
        Err(err) => {
            let mut map = match &err {
                WithLockError::Acquire(err) => {
                    let mut map = error_payload(err);
                    map.insert(String::from("lock_lost"), Value::Bool(false));
                    map
                }
                WithLockError::Release(err) => {
                    let mut map = error_payload(err);
                    let lost = matches!(err, LockError::Lost { .. });
                    let released = matches!(err, LockError::ForeignEntriesLeftover { .. });
                    map.insert(String::from("lock_lost"), Value::Bool(lost));
                    map.insert(String::from("released"), Value::Bool(released));
                    map.insert(String::from("token"), json!(held_token));
                    map
                }
                WithLockError::Body { error, release, .. } => {
                    let mut map = failure_payload("body_error", &error.to_string());
                    let released = matches!(
                        release,
                        None | Some(LockError::ForeignEntriesLeftover { .. })
                    );
                    map.insert(String::from("lock_lost"), Value::Bool(false));
                    map.insert(String::from("released"), Value::Bool(released));
                    map
                }
                _ => failure_payload("io_error", &err.to_string()),
            };
            map.extend(extra);
            emit(&Value::Object(map));
            ExitCode::FAILURE
        }
    }
}

fn cmd_broken_hold() -> ExitCode {
    emit(&json!({
        "event": "acquired",
        "token": "broken",
        "pid": process::id(),
    }));
    let stdin = io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        if line.trim() == "release" {
            emit(&json!({ "event": "released", "released": true }));
            return ExitCode::SUCCESS;
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(subcmd) = args.first().map(String::as_str) else {
        let _ = writeln!(
            io::stderr(),
            "usage: xflock-conformance-driver <subcommand> ..."
        );
        return ExitCode::FAILURE;
    };
    let rest = &args[1..];
    match subcmd {
        "meta" => cmd_meta(),
        "identity" => cmd_identity(rest),
        "acquire" => cmd_acquire(rest),
        "hold" => cmd_hold(rest),
        "release" => cmd_release(rest),
        "inspect" => cmd_inspect(rest),
        "clean" => cmd_clean(rest),
        "validate-name" => cmd_validate_name(rest),
        "with-lock" => cmd_with_lock(rest),
        "broken-hold" => cmd_broken_hold(),
        other => {
            let _ = writeln!(io::stderr(), "unknown subcommand: {other}");
            ExitCode::FAILURE
        }
    }
}
