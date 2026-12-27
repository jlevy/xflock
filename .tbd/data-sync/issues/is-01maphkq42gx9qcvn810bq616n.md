---
type: is
id: is-01maphkq42gx9qcvn810bq616n
title: "Design: remaining findings on #12"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:02.946Z
updated_at: 2026-12-27T16:39:28.997Z
closed_at: 2026-12-27T16:39:28.997Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 11.4 Remaining findings on #12

### Fork safety of process-wide state (#12 B7). Owner #12

Rule: nothing that a forked child can reach on the release path may sit behind a lock-based one-time initializer. A child inherits such an initializer in the "running" state if another thread was inside it at the fork, and then blocks forever.

- `liveness.rs:ensure_atfork_registered`: replace `ATFORK_ONCE` by `static REGISTERED: AtomicBool`. Register first, set the flag second:

  ```rust
  if !REGISTERED.load(Ordering::Acquire) {
      // SAFETY: as today.
      let _ = unsafe { libc::pthread_atfork(None, None, Some(on_fork_child)) };
      REGISTERED.store(true, Ordering::Release);
  }
  ```

  This differs from the suggested `swap(true)`-then-register in one way: no thread can see the flag set before a handler is registered. Racing first calls may register the handler more than once, which is harmless: it only increments the generation counter, and generations are compared for equality.
- `fs.rs:RealClock::monotonic_s`: on Unix, return `libc::clock_gettime(libc::CLOCK_MONOTONIC)` as seconds; no origin and no static. `PROCESS_MONO_ORIGIN` stays only under `cfg(windows)`, where there is no fork.
- Guard, in `rust/clippy.toml` (CI runs clippy with `-D warnings`):

  ```toml
  disallowed-types = [
      { path = "std::sync::Once", reason = "a forked child can inherit it mid-initialization (#12 B7)" },
      { path = "std::sync::OnceLock", reason = "a forked child can inherit it mid-initialization (#12 B7)" },
      { path = "std::sync::LazyLock", reason = "a forked child can inherit it mid-initialization (#12 B7)" },
  ]
  disallowed-methods = [
      { path = "std::fs::File::sync_all", reason = "F_FULLFSYNC on macOS; use fs::fsync_fd_if_supported" },
      { path = "std::fs::File::sync_data", reason = "F_FULLFSYNC on macOS; use fs::fsync_fd_if_supported" },
  ]
  ```

  The Windows static carries `#[expect(clippy::disallowed_types, reason = "no fork on Windows")]`. The one existing `file.sync_all()` (`fs.rs`, in the `cfg(not(any(unix, windows)))` branch of the owner-file writer) gets an `#[expect(clippy::disallowed_methods, ...)]` with its reason. `ForkSafe` needs no change: it is an `AtomicPtr` with compare-and-swap. The second list is the Rust guard for the macOS flush choice that #13 B14 found untested.
- Test: a Unix test forks; the child calls `current_fork_generation()` and `RealClock::new().monotonic_s()`, drops an inherited handle, then `_exit(0)`; the parent waits at most 10 s. It does not reproduce the race (that needs a shim that delays `__register_atfork`); the clippy list is what keeps the defect from coming back.

### Action pin age (#12 B6, #13 B2). Owner #12 for `ci.yml`, #13 for `release.yml`

- Re-pin `taiki-e/install-action` to the newest release whose upstream date is at least 14 days before the day of the change, and pin `cargo-deny` and `cargo-semver-checks` to versions that this release's manifest knows and that are themselves at least 14 days old. The evidence for the dates (tag or release date, crates.io publish date) goes in the commit message.
- Use the same `with:` block in both workflows: `checksum: true` and `fallback: none`.
- If no such release can install usable tool versions: `cargo install --locked cargo-deny@<version>` (and the same for `cargo-semver-checks`) with versions at least 14 days old. No exception to the 14-day rule is taken.
- The pin comment records the date: `# v2.x.y (released YYYY-MM-DD)`.
- Declined: an automated age check. The release date of a SHA cannot be checked offline, and a self-reported date in a test table adds a second place to be wrong without adding proof. `SUPPLY-CHAIN-SECURITY.md` gets one sentence instead: a PR that changes a pin states the upstream release date and where it was read (#13, with #13 B15).

### Table

| Finding | Decision |
| --- | --- |
| #12 B1 | Implement: the scenario of section 7.1 (#9) and the extractions and tests of section 7.2 (#12). A new trait is not needed |
| #12 B2 | Implement: section 4. The suggested "keep `Drop` armed in `with_xflock`" is replaced by one release attempt whose error names the lock and the token. Owner #12 |
| #12 B3 | Implement: section 1. Owner #12 |
| #12 B4 | Implement: section 7.2. Owner #12 |
| #12 B5 | Implement: section 8, rule 10 (checker, #9) and the single static fault table (#12) |
| #12 B6 | Implement as above; the automated age check is declined. Owner #12 |
| #12 B7 | Implement differently, as above (register, then set the flag; no `OnceLock` on Unix; clippy guard). Owner #12 |
| #12 B8 | Implement as suggested: `std::fs::read` and `String::from_utf8_lossy` in `platform_pid_info_at` (section 7.2), with a fixture `stat` file whose `comm` holds the byte `0xE9`: `start_ticks` is parsed. Owner #12 |
| #12 B9 | Implement: section 2. Owner #12 |
| #12 B10 | Implement as suggested: `ENOTDIR` from the parent creation in `acquire_xflock_with_ops` becomes `LockError::NotADirectory` with the parent path. Checked here: for `<d>/file/x/a.lock` Python raises `NotADirectoryError` and TypeScript `ENOTDIR`; for `<d>/file/a.lock` both report `EEXIST`, so Rust keeps `Io` there. One unit test for each case. Owner #12 |
| #12 B11 | Implement by supporting it on Unix: section 5.4. Owner #12 |
| #12 B12 | Document only (`docs/xflock-notes.md`, #13): Rust drops a `lock_name` with an unpaired surrogate; the field is informational and record validity is the same in all three |
| #12 B13 | Implement as suggested: the fake probe of `timeout-uninspectable-pid-never-dead` returns `None`; add unit cases for fresh-stage retention and for `reclaim_dead = false`. Owner #12 |
| #12 B14 | Implement: section 8 (`rust-tests.json` and the scanner are never created). Owner #12 |
| #12 B15 | Implement differently: one static `(id, handler)` table instead of a loop driven by the catalog, because the packaged crate's tests run without `conformance/`: section 8. Owner #12 |
| #12 B16 | Implement: section 4 (`#[non_exhaustive]`, private `LockOptions` fields). Owner #12 |
| #12 B17 | Implement: section 4. Owner #12 |
| #12 B18 | Implement as "public in all three": section 4. Python #8, TypeScript #11, Rust unchanged |
| #12 A5 | Implement: section 4 (`Body { error, release: Option<LockError> }`). Owner #12 |
