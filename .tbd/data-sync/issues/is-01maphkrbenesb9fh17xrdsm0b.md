---
type: is
id: is-01maphkrbenesb9fh17xrdsm0b
title: "Design: rolling back a publish that ran but reported a refusal"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:04.206Z
updated_at: 2026-12-27T16:39:29.031Z
closed_at: 2026-12-27T16:39:29.031Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## C1 of #11

Findings: #11 C1 (round 4, inline at `typescript/src/locking.ts:2909`). The finding is correct, and all three ports have it. Each commit function clears `rename_attempted` on the same seven branches, and only the rollback reads the flag. So when a publish rename takes effect but reports `EEXIST`, `ENOTEMPTY`, `EACCES`, `EPERM` or `EBUSY` (on Linux SMB also `EIO` or `ENOTDIR`), the inspection that follows fails, and the call then ends (timeout, abort, `KeyboardInterrupt`, panic), `<lock>/owner-<token>.json` stays behind and the error says nothing about it.

Rust (#12) has the same gap, checked by reading and by a probe: `try_commit_stage` (`rust/src/locking.rs:2953`) clears at `:2988`, `:2994`, `:3007`, `:3013`, `:3022`, `:3030` and `:3052`, and both failure paths (the `Err` arm at `:3378` and `AcquireGuard::drop` at `:3250`) call `rollback_failed_acquire` (`:2796`), which tests the flag at `:2803`.

Line references in this section are for today's branch heads: spec and Python at #8 `967a49a`, catalog at #9 `8aa7217`, TypeScript at #11 `ec7cd83`, Rust at #12 `27f9bf7`.

### Rule

A failed acquisition rolls back its current token unless its own `stage-<token>` is still in `.<name>.locktmp/`, asked with two calls that make a network client ask its server. The decision is taken once, on the failure path. The commit function and the acquire state do not change.

```python
if state.stage_stat is not None and (
    state.rename_attempted or not _stage_is_still_staged(state)
):
```

- Why the stage is a proof: the publish rename moves the stage directory and nothing else, and only this call creates a `stage-<token>` with this token. After an error reply, a stage that is still in place was not renamed, whatever the errno said. A stage that is gone was renamed, pruned or removed, and then `<lock>` is asked. Asking is safe: `_rollback_token` retires only `owner-<own token>.json`.
- `rename_attempted` keeps both values. True (the commit is known, or the error is of no class that means "not applied", such as `EIO` or `ETIMEDOUT`, which can come without a reply): unconditional rollback, as today. False (an error that normally means "not applied", or nothing attempted yet): the stage decides. All seven clears stay.
- `_stage_is_still_staged` is `_touch_dir_nofollow(.<name>.locktmp)` and then `_touch_dir_nofollow(stage-<token>)`. This is the helper that `_ensure_fresh_stage` already uses on every platform to notice a vanished stage, and it is the Linux half of `_drop_stale_dir_cache`. The first call changes the directory that holds the stage, so an NFS client looks the stage name up again instead of trusting its positive entry (the means that `_revalidate_parent_dir` and `_drop_stale_dir_cache` already use). The second call sets a timestamp by path, which an SMB client sends to the server while `lstat` may still be answered from its attribute cache. False from either call means "not proven", and the rollback runs.
- This is the third option of the request, with two differences. No second flag is needed: a cleared flag already means "ask the stage". And the two touches replace `_drop_stale_dir_cache(parent, .locktmp)` plus `lstat(stage)`: that call lists the lock's parent, starts with the verified-local check on every failed try-lock (in TypeScript on macOS, two subprocesses each time), and still leaves the answer to an `lstat` that an SMB client may serve from its cache.
- The `ENOTDIR` branch already argues this way at the time of the error (`locking.py:2330`: clear only `if _fs._exists(state.stage_dir)`). The rule applies the argument to every cleared branch, at the end, with a refresh. That branch stays as it is.
- The current token is rolled back directly instead of being moved to `unsettled_tokens`: no state changes on the failure path (Rust keeps `&AcquireState`, also in `Drop`), and `_retire_lock` already re-checks a wrong "absent" twice.
- Dropping the flag (stage test for every error) was considered and rejected: the ambiguous class would then depend on the cache refresh, where today it asks `<lock>` regardless. "Never strand" comes before simplicity.
- Also considered and not adopted: a second flag that skips the stage test when the inspection after the last rename saw a valid record of another holder. It would bring a plain timeout back to exactly today's calls. But it adds state in three ports, and it trusts an inspection that a stale client cache can get wrong as well, where the stage is asked later and with a refresh. If the four calls ever matter, this is where to save them.

### Spec wording (owner #8)

`XF-PUB-05`: no change. Append two sentences to the `XF-PUB-02` bullet of step 2 in section 3.1 of `docs/xflock-spec.md`, after "rather than stranding its own lock.":

```markdown
     An error from the commit does not prove that the rename was not applied, and that
     inspection can itself fail. An acquirer that gives up (timeout, error, or
     interruption) MUST NOT assume that an attempted commit failed unless
     `stage-<token>` is still present in `.<name>.locktmp/` after it refreshed any
     cached view of that directory; otherwise [`XF-PUB-05`] applies to `<token>` as if
     the commit had succeeded.
```

No new `XF-*` ID, and the 88-column wrap is kept. "Unless" states a necessary condition, so the unconditional retirement after ambiguous errors conforms, and so does the handling of unsettled tokens, which inspects `<lock>` for them. The touches do not conflict with `XF-PUB-07`: they set timestamps on `.<name>.locktmp/` and on the caller's own stage, not inside `<lock>/`.

Matrix: in #13's rewritten row 1, the "Error Handling and Retries" cell gains "a failed acquire asks its stage directory whether a refused publish rename ran (`XF-PUB-02`)". Do not touch row 1 in #8.

### Per language

One new helper and one changed condition per port. Nothing else changes: not the commit function, not `_abandon_vanished_stage`, `_handle_contention`, `_find_unsettled_token` or `_rollback_token`. Add one comment line where the flag is declared (Python `:2054`, TypeScript `:2547`, Rust `:2530`): false means that a failure asks the stage.

- Python (owner #8), `python/src/xflock/locking.py`. In `_rollback_failed_acquire` (`:2160`), the first branch (`:2165`, `if state.rename_attempted and state.stage_stat is not None:`) gets the condition shown under "Rule". Its body and the unsettled-token branch after it stay. New helper directly above:

  ```python
  def _stage_is_still_staged(state: _AcquireState) -> bool:
      """
      Whether `stage-<token>` is still in `.locktmp`, which proves that no rename has published it.

      Both calls set a timestamp, so that a network client asks the server instead of its cache:
      the change to `.locktmp` makes an NFS client look the stage up again, and an SMB client sends
      the change to the stage by path.
      """
      return (
          state.stage_dir is not None
          and _fs._touch_dir_nofollow(_protocol._locktmp_dir(state.path))
          and _fs._touch_dir_nofollow(state.stage_dir)
      )
  ```

  `_try_commit_stage` (`:2285`) is unchanged. Its clears, for reference: `:2310` and `:2314` (`ENOENT` with the stage intact: retry, and retries used up), `:2327` and `:2331` (`ENOTDIR`: Linux SMB contention, and the raise), `:2335` (`EEXIST`, `ENOTEMPTY`), `:2342` (Windows `PermissionError`), `:2356` (transient denial and Linux SMB `EIO`).
- TypeScript (owner #11), `typescript/src/locking.ts`. In `rollbackFailedAcquireGen` (`:2715`), the first branch (`:2721`) becomes `if (state.stageStat !== null && (state.renameAttempted || !isStageStillStaged(ops, state))) {`. New helper above it: `function isStageStillStaged(ops: RuntimeOps, state: AcquireState): boolean { return state.stageDir !== null && touchDirNofollow(ops, locktmpDir(state.path)) && touchDirNofollow(ops, state.stageDir); }` (both callees are already imported; `touchDirNofollow` is `fs.ts:813`). `tryCommitStageGen` (`:2822`) is unchanged; its clears are at `:2848`, `:2854`, `:2867`, `:2873`, `:2880`, `:2889`, `:2909`. The helper has no sleep and runs inside `uninterruptible` (`:3210`), so an abort cannot split it.
- Rust (owner #12), `rust/src/locking.rs`. In `rollback_failed_acquire` (`:2796`), the first branch (`:2803`) becomes `if state.stage_stat.is_some() && (state.rename_attempted || !stage_is_still_staged(state, fs)) {`. New helper above it:

  ```rust
  fn stage_is_still_staged(state: &AcquireState, fs: &dyn FsOps) -> bool {
      state.stage_dir.as_deref().is_some_and(|stage_dir| {
          touch_dir_nofollow(fs, &protocol::locktmp_dir(&state.path))
              && touch_dir_nofollow(fs, stage_dir)
      })
  }
  ```

  The signature and both callers (`:3250`, `:3378`) are unchanged, and so is `try_commit_stage` (`:2953`). `touch_dir_nofollow` (`fs.rs:856`) returns `bool` and has no panicking path, which matters in `Drop`.

The three diffs were tested on scratch copies of the heads named above (formatters, `ruff`, `tsc`, `eslint` and `clippy` are clean on them).

### Paths named in the request

| Path | Under the rule |
| --- | --- |
| Stage found gone by `_ensure_fresh_stage` or by `ENOENT` (`_abandon_vanished_stage`, unsettled tokens) | Unchanged. `stage_stat` is `None`, so only `_find_unsettled_token` runs |
| Restage | Unchanged between two stages. With a new stage, the rule applies to that stage, and older tokens stay unsettled. If the new stage's rename was applied and refused, its token is rolled back, and the unsettled check runs only if that released nothing |
| `ENOENT` with the stage intact (9p), also after the retries are used up | The flag is cleared as today. On failure the stage is still there: no rollback, no note |
| Windows sharing error; Linux SMB `EIO` and `ENOTDIR` | Strand today. Rolled back under the rule |
| A later poll finds the own record | Unchanged: `_reconcile_lost_rename` or `_is_own_committed_inspection` returns the lock. The rule acts only when the call fails |
| Abort, `KeyboardInterrupt`, panic | The same function, so the same decision |
| Stage pruned or removed by another process, and the call fails before its next rename | One rollback attempt. Against a readable record of another holder it returns false: no note, no sleep. If `<lock>` is unreadable or invalid: three attempts, two sleeps of 10 ms, and the note. A vanished stage gets the same today once the next rename has seen it |
| Plain timeout against a live holder | The stage is in place: no rollback. Cost under "Tests" |

### Tests

Five new faults (owner #9). The Python tests are owned by #8, the handlers by #11 and #12.

```json
{
  "id": "applied-publish-refused-timeout-rolls-back",
  "category": "publish_commit",
  "spec_ids": ["XF-PUB-02", "XF-PUB-05"],
  "syscall_boundary": "rename(stage, lock) -> EEXIST / ENOTEMPTY / EACCES / EPERM / EBUSY; listdir(lock) -> EIO",
  "injected_fault": "Publish rename takes effect and then reports EEXIST, ENOTEMPTY, EACCES, EPERM or EBUSY; the next listing of <lock> fails once with EIO; timeout=0.",
  "expected_outcome": "LockTimeoutError without a note; the failure path finds its stage gone and retires its own token, so <lock> and .locktmp are absent afterwards.",
  "python_test": "test_applied_publish_that_reported_a_refusal_is_rolled_back_at_timeout"
},
{
  "id": "applied-publish-refused-unreadable-names-token",
  "category": "publish_commit",
  "spec_ids": ["XF-PUB-02", "XF-PUB-05"],
  "syscall_boundary": "rename(stage, lock) -> ENOTEMPTY / EACCES; listdir(lock) -> EIO (lasting)",
  "injected_fault": "Publish rename takes effect and then reports ENOTEMPTY or EACCES; every later listing of <lock> fails with EIO; timeout=0.",
  "expected_outcome": "LockTimeoutError names the token that <lock> may still hold; the record stays; release_xflock(path, token=...) returns True once listings work again.",
  "python_test": "test_applied_publish_that_stays_unreadable_names_its_token"
},
{
  "id": "applied-publish-refused-interrupt-rolls-back",
  "category": "publish_commit",
  "spec_ids": ["XF-PUB-02", "XF-PUB-05"],
  "syscall_boundary": "rename(stage, lock) -> ENOTEMPTY / EACCES; listdir(lock) -> EIO; interrupt in the poll sleep",
  "injected_fault": "Publish rename takes effect and then reports ENOTEMPTY or EACCES; the next listing of <lock> fails once with EIO; the acquirer is interrupted in the poll sleep that follows (timeout > 0).",
  "expected_outcome": "The interruption reaches the caller unchanged and without a note; <lock> and .locktmp are absent afterwards.",
  "python_test": "test_applied_publish_that_reported_a_refusal_is_rolled_back_on_interrupt"
},
{
  "id": "smb-applied-publish-eio-rolls-back",
  "category": "linux_smb",
  "spec_ids": ["XF-PUB-02", "XF-PUB-05"],
  "syscall_boundary": "rename(stage, lock) -> EIO / ENOTDIR on Linux SMB; listdir(lock) -> EIO",
  "injected_fault": "On Linux SMB the publish rename takes effect and then reports EIO or ENOTDIR; the next listing of <lock> fails once with EIO; the call ends by timeout=0, and separately by an interruption in the poll sleep.",
  "expected_outcome": "LockTimeoutError, or the interruption, without a note; <lock> and .locktmp are absent afterwards.",
  "python_test": "test_linux_smb_applied_publish_that_reported_eio_is_rolled_back"
},
{
  "id": "plain-timeout-runs-no-rollback",
  "category": "publish_commit",
  "spec_ids": ["XF-PUB-07", "XF-PUB-02"],
  "syscall_boundary": "rename(stage, lock) -> EEXIST / ENOTEMPTY (not applied); timeout",
  "injected_fault": "A live holder keeps <lock>; a second acquirer with timeout=0 sees the holder's valid record, and separately cannot list <lock> (EACCES), and separately finds an invalid record.",
  "expected_outcome": "LockTimeoutError without a note, without a sleep and without a release attempt; <lock> is listed once; the holder's record and the mtime of <lock> are unchanged.",
  "python_test": "test_plain_timeout_checks_only_its_stage"
}
```

- Python (#8): inject through `os.rename` and `os.listdir` (inspection lists `<lock>` with `os.listdir`, `locking.py:1117`). The interruption is a `KeyboardInterrupt` raised by `ml.time.sleep`. The note is in `__notes__`. In the no-regression test, count the calls of `ml._retire_lock`, `ml.time.sleep`, `os.listdir(<lock>)` and `os.rename`. Measured with drafts of all five tests: at `967a49a` and at #13 `df89efe`, 13 cases fail before the change and 16 pass after it; the 3 no-regression cases pass before and after.
- TypeScript (#11): handlers in `typescript/tests/fault_handlers_io.ts` and, for the SMB fault, `typescript/tests/fault_handlers_netfs.ts`, with `fsOverrides` for `rename` and `readdir`. The interruption is an abort, synchronous and asynchronous; abort before the poll sleep is awaited. An abort that arrives after the sleep has resolved lets the next poll find the record and return the lock, which is correct and is not this fault. The note is in `error.notes`. In the no-regression handler, assert on the recorded calls for Linux, macOS and Windows: one `readdir(<lock>)` after the failed rename, no rename to `retire-*`, `clock.sleeps` empty.
- Rust (#12): handlers in `catalog_faults()` (`rust/src/locking/fault_tests.rs:692`), with the `rename` and `listdir` hooks of `FaultFs`. The interruption is a clock whose first `sleep` panics once, under `catch_unwind`; the rollback then runs in `AcquireGuard::drop`. The unreadable fault uses `timeout = 0`, because a panic has no error to carry the note. In the no-regression handler, assert on `events()` and `sleeps()`.
- Assert properties, not totals. The totals below are evidence, and a pinned count would break on the next unrelated change.

No regression, measured on the scratch copies. The cost is per failed acquisition, not per poll (TypeScript with a 300 ms timeout and three polls: 98 to 102 calls):

| Port | Plain timeout against a live holder, before and after | Added |
| --- | --- | --- |
| Python (`strace`, `fsync=False`) | 93 and 97 system calls | 2 `lstat`, 2 `utimensat` |
| TypeScript (fs calls in the fault runtime) | 53 and 57 (Linux local, NFS), 54 and 58 (Linux SMB), 38 and 42 (macOS), 28 and 32 (Windows) | 2 `lstat`, 2 `lutimes` |
| Rust (`FaultFs` events) | 18 and 22 | 2 `lstat`, 2 `utime` |

In all three: one listing of `<lock>` after the failed rename, no sleep, no note, no `retire-*`, and the holder's record is untouched. The same holds when the other holder's lock is unreadable or its record is invalid (TypeScript 39 and 43 for an unreadable lock, 40 and 44 for an invalid record; Rust 16 and 20 for an unreadable lock).

The gap and the fix, on the same scratch copies (a rename that takes effect and reports the error, one failed listing, then the end of the call):

| Port | Cases | Before | With the rule |
| --- | --- | --- | --- |
| Python `967a49a` | 16: five errnos and SMB `EIO`, each at `timeout=0` and with `KeyboardInterrupt`; SMB `ENOTDIR`; a lock that stays unreadable; two SMB cache models | 16 leave the record, no note | 15 leave nothing. The unreadable case keeps the record, and the error names the token |
| TypeScript `ec7cd83` | 26: Linux, Linux SMB, Windows, macOS; `timeout 0`, abort (both runners); after a restage; two NFS and two SMB cache models; two with a lock that stays unreadable | 24 leave the record, no note. 2 (NFS model) leave an empty `<lock>/` | 24 leave nothing. The 2 unreadable cases keep the record, and the error names the token |
| Rust `27f9bf7` | 24: five errnos, SMB `EIO`, SMB `ENOTDIR`, Windows `EACCES`, each at `timeout 0`, with a panic in the poll sleep, and with a lock that stays unreadable | 24 leave the record, no note | 16 leave nothing. The 8 unreadable cases return `Timeout` with the note |

Existing suites with the rule applied: Python `test_xflock.py` and `test_properties.py` 356 passed and 6 skipped at #8 (369 and 8 at #13 with `test_tier5_hardening.py`), the same as without it; TypeScript 266 of 266; Rust 96 library and 9 integration tests. A randomized run in TypeScript (15 scenarios, both runners, up to 40 seeds, an abort at every sleep, about 15,000 acquisitions): records left without a note 36 before and 0 after, records left with the note 40 and 44, no other invariant broken.

### Why not the other options

Measured in the TypeScript fault runtime at `ec7cd83`, each option placed on the failure path (checked at every contended attempt instead, the first two cost their calls per poll). "Extra calls" are per plain timeout against a live holder, for Linux local, NFS, Linux SMB, macOS and Windows.

| Option | Extra calls | Unreadable or invalid lock of another holder | The 26 cases above |
| --- | --- | --- | --- |
| Review comment, first option: clear only if `lstat(stage)` succeeds | 1 everywhere | 1 | 2 strands without a note (SMB model), 2 empty `<lock>/` (NFS model) |
| Third option as written: `_drop_stale_dir_cache(parent, .locktmp)`, then `lstat(stage)` | 6, 7, 7, 5 (two of them subprocesses), 2 | 6 or 7 | 2 strands without a note (SMB model) |
| Review comment, second option: never clear | 42, 44, 26, 37, 31 | 15 or 33, two sleeps of 10 ms, and the note | none |
| This rule | 4 everywhere | 4, no sleep, no note | none |

In the last column, "none" leaves the two cases whose lock stays unreadable: there the record stays under every option, and every option except today's code names the token.

### Order and risks

- Order: #8 (two spec sentences, the Python change, five tests), #9 (five catalog entries), #11 (TypeScript change, five handlers), #12 (Rust change, five handlers), #13 (matrix phrase).
- Two holders: no new risk. The rollback retires only `owner-<own token>.json`, through the normal retire path.
- A wrong "still staged" gives today's behaviour, never worse. Three known ways: TypeScript sets explicit times, which a `.locktmp` owned by another user refuses with `EPERM` (the helper then falls back to `lstat`); an NFSv3 server with coarse timestamps may show no change of `.locktmp`; and a mount whose rename copies the directory and then fails to remove the source, which is among the unsupported object-store mounts. In the NFS model the stage cleanup then removes the record through the stale name and leaves an empty `<lock>/`, which is free (`XF-PUB-06`), as today.
- A wrong "gone" (the stage is there but cannot be seen, for example `EIO` on its `lstat`) costs one rollback attempt: nothing against a readable record of another holder, and the note if `<lock>` cannot be read either. The note says "may", which is then true.
- Residual, accepted: while `<lock>` stays unreadable, the record stays. The error now names the token, where today it says nothing. In Rust, a panic has no error to carry the note (already so after ambiguous errors).
- Linux SMB `EIO` can be an error without a reply. A rename still in flight then escapes the rule as it escapes today's single inspection; the stage cleanup that follows removes its source.
- Not verified here: real NFS and SMB clients. The two cache models in the probes (a stage name that still resolves to the renamed directory; an `lstat` of the stage that is still answered from the cache) are simplifications written for this task, and no real mount was used. One optional check for the loopback QA (owner #13): mount one export twice, create and `lstat` a stage through the first mount, rename it to `<lock>` through the second, and require that `_stage_is_still_staged` through the first returns false at once.
