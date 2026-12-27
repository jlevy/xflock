---
type: is
id: is-01maphkm5xrbdqmkw1vpwqgvdw
title: "Design: handle state after a failed release"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:07:59.933Z
updated_at: 2026-12-27T16:39:28.920Z
closed_at: 2026-12-27T16:39:28.920Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 4. Handle state after a failed release

Findings: #12 B2, #12 A5, #12 B16, B17, B18, #11 B26. The Python code change is in section 12 (already FINAL); this section adds its tests.

### Rule (all three languages)

1. **State.** A handle becomes "released" only when its own release call retired the owner record: the call returned true, or it reported "foreign entries left over". After `false` or any other error the handle is unchanged and release may be called again.
2. **Scoped forms** (`with xflock()` in Python; `withXflock`, `withXflockSync`, `using` and `await using` in TypeScript; `with_xflock` in Rust) make exactly one release attempt when the scope ends:
   - body succeeded, release true: the body's value;
   - body succeeded, release false: "lock lost" (`LockLostError`, `LockError::Lost`), with lock path and token;
   - body succeeded, release failed: the release error, which names the lock path and the token, so the caller can retry with the release-by-token function;
   - body failed: the body's error wins, with the lost lock or the release error attached.
3. **Implicit cleanup** exists only in Rust (`Drop`): one best-effort attempt when the handle is not released, in the acquiring process only, result discarded, never a panic. It stays armed after a failed explicit `release()`. It is disarmed by a successful release, by "foreign entries left over", and by the one attempt of `with_xflock`.
4. **Foreign entries left over.** Meaning: this acquisition's owner record was retired, so the lock is released and so is the handle; only `rmdir(<lock>)` was blocked by entries xflock did not create. It is a typed, public error in all three languages. It is not `true`, because the lock path stays blocked for the next acquirer until someone removes the entries; it is not `false`, because nobody else holds the lock. It carries the lock path and the sorted entry names. A second release on the same handle returns false. In a scoped form it counts as a release error (rule 2).

Why: Python and TypeScript already follow rule 1. Rust does not: `release(self)` (`locking.rs:303-308`) consumes the handle and disarms `Drop` whatever the result, `with_xflock` (`:3466`, `:3484`) disarms before the result is known, and `LockError::Io` carries neither path nor token. After one `EIO` the lock stays held until the process exits (the #12 B2 repro).

### Rust public shapes. Owner #12

```rust
impl XfLock {
    pub fn lock_path(&self) -> &Path;
    pub fn token(&self) -> &str;
    pub fn is_released(&self) -> bool;
    /// Ok(true): this call retired the lock. Ok(false): this acquisition no longer holds it, or
    /// this handle already released it. Err: not released (except ForeignEntriesLeftover).
    /// May be called again after Ok(false) or Err.
    pub fn release(&self) -> Result<bool, LockError>;
}

#[non_exhaustive] pub enum LockHolderState { /* as today */ }

#[non_exhaustive] pub enum LockError {        // each struct variant is #[non_exhaustive] too
    /* Timeout, Lost, InvalidInput, ParentNotFound, NotADirectory, WrongProcess, ForeignEntriesLeftover: as today */
    Io { message: String, source: io::Error, lock_path: Option<PathBuf>, token: Option<String> },
}
impl LockError {
    pub fn lock_path(&self) -> Option<&Path>;   // Timeout, Lost, WrongProcess, ForeignEntriesLeftover, Io
    pub fn token(&self) -> Option<&str>;        // this acquisition's token: Lost, Io
}

#[non_exhaustive] pub enum WithLockError<E> {
    Acquire(LockError),                                              // the closure did not run
    #[non_exhaustive] Body { error: E, release: Option<LockError> }, // the closure returned Err
    Release(LockError),                                              // the closure returned Ok; its value is dropped
}
```

- **One release method.** `release(self)` and the name `try_release` are deleted. Today's `try_release_with_ops` body (`locking.rs:258-298`) is the body of `release(&self)`. It is the contract of Python `XfLock.release()` and TypeScript `release()`. A consuming release cannot hand the handle back on failure without another error type; a `&self` release needs none, and `XfLock` already keeps its state behind `&self`.
- **`with_xflock_with_ops`** (`:3451`): acquire, mapping the error to `Acquire`; run the closure; make the one attempt with `release_for_context_exit_with_ops` (`:310`); then clear `drop_armed`. Map `(body, release)`: `(Ok(v), Ok(true))` to `Ok(v)`; `(Ok, Ok(false))` to `Release(Lost)`; `(Ok, Err(e))` to `Release(e)`; `(Err(b), Ok(true))` to `Body { error: b, release: None }`; `(Err(b), Ok(false))` to `Body { error: b, release: Some(Lost) }`; `(Err(b), Err(e))` to `Body { error: b, release: Some(e) }`. This is #12 A5: one optional error replaces `release_error` plus `lock_lost`. A panic in the closure still unwinds through `Drop`, which is armed at that point.
- **`drop_armed`** stays as a private field with the meaning of rule 3. `Drop` (`:340-350`) is unchanged.
- **Path and token on `Io`.** One helper, `LockError::with_lock_context(self, lock_path: &Path, token: Option<&str>) -> Self`, fills the two fields of an `Io` error when they are empty. It is applied where an error leaves the crate: `acquire_xflock_with_ops` (`:3264`, path only), `release_xflock_with_ops` (`:3405`), `XfLock::release`, and `release_for_context_exit_with_ops` (so `with_xflock` has it too). The 20 `LockError::io(` sites inside `locking.rs` do not change. `Display` for `Io` appends the lock path and the token when present.
- **`#[non_exhaustive]`** (#12 B16) on `LockHolderState`, `LockError` and its struct variants, `WithLockError<E>` and its `Body` variant.
- **`LockOptions`** (#12 B16): the five fields become private; the five builder methods stay. Getters can be added later without a break.
- **Defaults** (#12 B17): delete `DEFAULT_LOCK_TIMEOUT_S` and `DEFAULT_LOCK_POLL_INTERVAL_S` (`protocol.rs:22`, `:28`; `lib.rs:35-36`).
- **`ForeignEntriesLeftover`** (#12 B18): stays a public variant, as it is.
- Documentation in the crate docs and `rust/README.md`: `Drop` is a best-effort release that reports nothing; use `release()` or `with_xflock` when the result matters.

Tests (owner #12, in `rust/src/locking/fault_tests.rs` unless noted):

| Test | Asserts |
| --- | --- |
| `release_error_leaves_handle_retryable` (the #12 B2 repro, inverted) | retire rename fails with `EIO`: `release()` is `Err(Io)` with `lock_path()` and `token()` set, `is_released()` is false; fault removed: `release()` is `Ok(true)` and the lock directory is gone |
| `with_xflock_release_error_names_lock_and_token` | `Err(WithLockError::Release(e))`; `e.lock_path()` is the lock, `e.token()` is the token seen inside the closure; after the fault ends `release_xflock(path, token)` is `Ok(true)` |
| `with_xflock_makes_one_release_attempt` | with the fault still present, the number of retire renames after `with_xflock` returns equals that of one `release()` call on the same setup (`Drop` did not try again) |
| `with_xflock_body_error_wins_and_carries_lost` | the closure removes the lock and returns `Err("boom")`: `Body { error: "boom", release: Some(LockError::Lost { .. }) }` |
| `with_xflock_acquire_failure_is_acquire_variant` | a timeout gives `Acquire(LockError::Timeout { .. })` and the closure did not run |
| `drop_after_failed_release_tries_once_more` | failed `release()`, fault removed, handle dropped: the lock directory is gone |
| `foreign_entries_leftover_marks_handle_released` | the error is `ForeignEntriesLeftover` with the sorted names; `is_released()` is true; a second `release()` is `Ok(false)`; dropping does nothing |
| `rust/tests/integration.rs`: builds `LockOptions` with the builder methods and matches errors with `..` | the public surface compiles from another crate |

### TypeScript. Owner #11

State handling is already right (`locking.ts:3222-3290`: `internal.released` is set only on true or on `ForeignEntriesLeftoverError`).

- #11 B26 item 1: export `ForeignEntriesLeftoverError` from `src/index.ts`. The class (`locking.ts:268-287`) gets `lockPath` (same value as the existing errno-style `path`) and `entries` (rename of `foreignEntries`), matching `LockLostError` and the other two languages; `code` stays. One README sentence with the meaning of rule 4.
- `withXflockWithOps` and `withXflockSyncWithOps` (`:3422-3489`), normal exit: wrap the release in `try`/`catch`; for an error other than `ForeignEntriesLeftoverError` add, with `addErrorNote`, the same note the body-error path adds (lock path, token, how to release by token), then rethrow.
- `[Symbol.dispose]` and `[Symbol.asyncDispose]` (`:3291-3303`) follow rule 2: call `releaseForContextExitSync` or `releaseForContextExitAsync`; throw `LockLostError` when it returns false; add the note on an error. Today a lost lock is silent under `using`, while `withXflock` reports it. This is my own observation, not from a review finding. When the block also threw, the language wraps both errors in a `SuppressedError`; that is the standard behaviour and is left alone.
- #11 B26 item 2 (`VERSION`): section 9.
- Tests: `withXflock` with a failing retire rename rejects with an error whose message names the lock path and the token, and `releaseXflock(path, { token })` then returns true; `using` on a lost lock throws `LockLostError`; `ForeignEntriesLeftoverError` is importable from the package root, has `lockPath` and `entries`, and the handle reads `released === true`.

### Python. Owner #8

Code: section 12. Tests to add with it:

- `test_scoped_release_error_names_lock_and_token`: `with xflock(...)` whose retire rename fails with `EIO` raises that `OSError`, its notes name the lock path and the token, the handle is not released, and `release_xflock(path, token=...)` then returns true.
- `test_foreign_entries_leftover_error_is_public_and_marks_released`: `from xflock import ForeignEntriesLeftoverError`; a release that leaves a foreign file raises it with `lock_path` and sorted `entries`; `lock.released` is true; a second `release()` returns false.

Neither is a catalog fault. Each gets a ledger row in `test-mapping.json` (section 8) whose `native` entry names the TypeScript and Rust tests above, so each port has to carry its equivalent. Rule 1 itself already has the catalog fault `retire-rename-failed-handle-retryable` (section 2).

### Risks

- The Rust API changes are breaking, which is free only before the first publish. The conformance driver crate and `rust/tests/integration.rs` need the `..` patterns and the builder methods.
- After a failed explicit `release()`, dropping the handle makes a second attempt, which can block as long as one release does. That is the documented meaning of `Drop`; a caller that does not want it can `std::mem::forget` the handle.
