---
type: is
id: is-01maphkkawc2r5wf5zd6ref4zv
title: "Design: EINTR"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:07:59.067Z
updated_at: 2026-12-27T16:39:28.889Z
closed_at: 2026-12-27T16:39:28.889Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 1. EINTR

Findings: #8 B1, #11 B6, #12 B3.

### Rule

One rule for every Layer 1 system call, in every port, on POSIX hosts (Windows has no `EINTR`):

1. A call other than `close` that fails with `EINTR` is issued again at once with the same arguments. There is no limit and no sleep. Only the final result is classified.
2. `close` is issued exactly once. `EINTR` from `close` means "closed, success". It is never issued again and never reported.
3. An interrupted call may already have taken effect. Its repeat then fails with a different error, and that error takes the path the code already has. No new reconcile logic is needed:

| Call | Repeat after an applied call returns | Existing path |
| --- | --- | --- |
| publish `rename(stage-<token>, <lock>)` | `ENOENT` (source gone) | `XF-PUB-02` own-token inspection: Python `_try_commit_stage` to `_reconcile_lost_rename`; TypeScript `tryCommitStageGen`; Rust `try_commit_stage` |
| retire `rename(owner-<token>.json, retire-<attempt_id>.json)` (release, and reclaim of a dead owner: same code) | `ENOENT` | receipt check of spec 3.3 step 6 (section 2). The `attempt_id` is the same because the repeat happens inside Layer 1 |
| `mkdir(stage-<token>)` | `EEXIST` | remove the empty directory and restage with a new token (Python `_prepare_stage_dir`, the branch commented "Retransmitted NFS MKDIR") |
| exclusive `open` of the staged owner file | `EEXIST` | restage (`_StageVanishedError`) |
| `mkdir(.locktmp)` | `EEXIST` | "already exists" |
| `rmdir(<lock>)`, `unlink` of the receipt, cleanup `unlink` and `rmdir` | `ENOENT` | already suppressed |
| the two other renames, both best effort: prune detach `rename(stage-<token>, clean-<id>)` (`locking.py:661`) and the replacement of a phantom `.locktmp` (`:403`) | `ENOENT` | the pruner skips the entry and `clean-<id>` ages out; the replacement reports failure and the caller retries |
| `unlink(owner-<token>.json)` in the `XF-RET-02` fallback | `ENOENT` | reported as "already retired" (`false`). Accepted: the lock is released, this mode has no receipt to tell the two cases apart, and TypeScript cannot see libuv's internal repeat |

### Is repeating `rename` safe when it may have been applied?

Yes, for both protocol renames. The source name exists once (`stage-<token>` and `owner-<token>.json` are unique to the token), so after the rename has been applied the source is gone and a repeat cannot move anything a second time or touch another party's entry. It fails with `ENOENT`, and the caller then decides by looking at the disk: its own token inside `<lock>` (publish), or its own receipt (retire). If the first call was not applied, the repeat is an ordinary first attempt. If a pruner detached the stage in between, the repeat gives `ENOENT`, inspection finds no own token, and the acquirer restages.

### Why this rule

It is what the runtimes already do for most calls, so the ports only have to close the gaps:

| Runtime | Repeats `EINTR` itself | Does not |
| --- | --- | --- |
| CPython (PEP 475) | `open`, `read`, `write`, `fsync` | `rename`, `mkdir`, `rmdir`, `unlink`, `lstat`, `stat`, `listdir`, `utime`, `readlink`, `access`; `os.close` raises with the descriptor already closed |
| Node (libuv) | every `fs` request except `read` and `close`; `close` treats `EINTR` as success | `read` |
| Rust port | read and write loops (`fs.rs:1114`, `:1258`, `:1773`) | raw `libc::open`, `libc::fsync`, all `std::fs` path calls; `checked_close_guard` reports `EINTR` as an error |

Probe evidence (LD_PRELOAD shim, CPython 3.13.18 and Node v22.24.0): `os.rename` raises `InterruptedError` and does not repeat, also when the rename was applied. `os.close` raises `InterruptedError` and the descriptor is already closed. Node repeats `rename` inside libuv, and an applied-then-interrupted rename reaches JavaScript as `ENOENT`. The shim could not see Node's `close` (libuv does not call the libc symbol on Linux), so the Node `close` row rests on the libuv source, not on a probe. The TypeScript wrapper below does not depend on it.

`EINTR` on path calls is real on CIFS and FUSE mounts for any process with a signal handler that is installed without `SA_RESTART`. Every Python signal handler is installed that way.

### Matrix wording (owner #8)

No spec change and no new `XF-*` ID: this is Layer 1 policy, and without it the ports still fail closed. Append this section to `conformance/fs-policy-matrix.md` after the Layer 2 table, above the footer:

```markdown
## Interrupted System Calls (`EINTR`)

One rule covers every Layer 1 system call in every implementation.

- A call other than `close` that fails with `EINTR` is issued again at once with the same
  arguments, without a limit, until it returns anything else.
  Only that final result is classified.
- `close` is issued exactly once.
  `EINTR` from `close` means the descriptor is closed and the call succeeded.
  It is never issued again and never reported.
- An interrupted call may already have taken effect.
  The repeat then fails with a different error (`ENOENT` for `rename`, `rmdir`, and
  `unlink`; `EEXIST` for `mkdir` and an exclusive `open`), and that error takes the normal
  path: the publish lost-reply check [`XF-PUB-02`], the retire receipt check (spec section
  3.3 step 6), re-staging after `EEXIST`, or the suppressed `ENOENT` of cleanup.
  Both protocol renames are safe to repeat because their source name exists once: after the
  rename has been applied the source is gone, so a repeat changes nothing.
- One case cannot be told apart.
  In the degraded direct-`unlink` release [`XF-RET-02`], an `unlink` that was applied and
  then interrupted reports the lock as already retired (`false`).
  The lock is released either way.

| Language | Where the rule lives |
| --- | --- |
| Python | `_fs._retry_eintr` around every Layer 1 call and `_fs._close` for `close` |
| Rust | `EintrRetry` around the `FsOps` in use, `retry_eintr` at the raw `open` and `fsync` calls, and the `close` rule in `checked_close_guard` |
| TypeScript | `withEintrRetry` around `FsOps` (libuv already repeats every request except `read` and `close`) |
```

### Python (owner #8)

`python/src/xflock/_fs.py`, new helpers:

```python
def _retry_eintr(op: Callable[[], _T]) -> _T:
    while True:
        try:
            return op()
        except InterruptedError:
            continue


def _close(fd: int) -> None:
    try:
        os.close(fd)
    except InterruptedError:
        pass  # The descriptor is closed. Never close it again.
```

- A Python signal handler that raises (for example `KeyboardInterrupt`) still ends the loop: CPython runs the handler before it raises `InterruptedError`. That matches PEP 475.
- `_fs._retry_win_permission(op)` (`_fs.py:632`) runs every attempt through `_retry_eintr`. Call sites that already hand it a `functools.partial(os.<name>, ...)` need no edit (all five `os.unlink` sites, the `os.mkdir` of `.locktmp` and of the stage, the prune detach rename).
- Every other direct call is wrapped where it stands, `_fs._retry_eintr(lambda: os.<name>(...))`: `os.rename`, `os.mkdir`, `os.rmdir`, `os.lstat`, `os.stat`, `os.fstat`, `os.listdir`, `os.utime`, `os.readlink`, `os.access`, `os.listxattr`, and also `os.open`, `os.read`, `os.write`, `os.fsync`. Wrapping the four PEP 475 calls is redundant in production; it makes the rule uniform and lets a test inject `EINTR` on them. Helpers that are themselves passed to `_retry_win_permission` (for example `_fs._lstat_dir_or_recheck_smb`) wrap their inner calls too; a double loop is harmless.
- Keep `os.<name>` inside the lambda or `partial` so it is looked up at call time. Existing tests that monkeypatch `os.rename` and friends keep working.
- `os.close` becomes `_fs._close`. All six sites: `locking.py:965` and `:977`, `_fs.py:459`, `:538`, `:807`, `_liveness.py:304`. `_fs.py:459` is the `finally` of the owner-record read: today an `InterruptedError` there turns a completed read into a failure.
- `Path` methods in `locking.py`: `is_dir()` (8 sites), `exists()` (3) and `is_symlink()` (3) become `_fs._is_dir`, `_fs._exists`, `_fs._is_symlink`: repeat on `EINTR`; return `False` for `ENOENT`, `ENOTDIR`, `EBADF`, `ELOOP` (and for Windows error codes 21, 123 and 1921, and for `ValueError`); raise any other `OSError` unchanged. **Correction (ruled by the coordinator, replaces the earlier sentence that said "return `False` on any other `OSError`"):** this is exactly what the `Path` methods do on Python 3.11, 3.12 and 3.13 (checked here on 3.11.18, 3.12.3 and 3.13.18: all three methods raise errno 36 for an over-long name; the ignored list is `pathlib._IGNORED_ERRNOS` and `_IGNORED_WINERRORS`). Only 3.14 returns `False` for every error. The helpers pin the 3.11 to 3.13 behaviour on every version, so a parent directory that cannot be examined keeps its real error instead of reading as "absent". `probe.unlink()` (`:480`) and `path.parent.mkdir(parents=True, exist_ok=True)` (`:2557`) are wrapped. `_create_empty_exclusive_file` (`:447`) replaces `path.open("x")` with `os.open(..., O_WRONLY | O_CREAT | O_EXCL)` and `_fs._close`.
- The `os.scandir` scan at `locking.py:761` moves into a small function that is repeated as a whole.
- Not converted, and allowed by the AST test: `_fs.py:419` (`path.open("rb")` in `_win_read_regular_file`, reached only on Windows); the `read_text()` and `read_bytes()` reads of `/proc` and machine-ID files in `_fs.py` and `_liveness.py` (kernel and local system files, and PEP 475 covers their `open` and `read`); `os.path.realpath` and `os.getcwd`.
- In #9, the POSIX branch of `_fs._rename_file_exclusive_on_win32` (`_fs.py:346`) goes through `_retry_eintr` too. This is the one place where #9 conflicts with #8 (the retire rename, `locking.py:1823`).
- About 100 call sites in the reference implementation. The AST test below keeps the wiring from regressing.

### TypeScript (owner #11)

`typescript/src/fs.ts`:

- Add `export function withEintrRetry(fs: FsOps): FsOps`. It returns a plain object (the code and the tests spread `FsOps` objects, so not a `Proxy`). Non-function members are copied. Each function member except `close` runs in a loop while the thrown error's code is `EINTR`. `close` is called once and an `EINTR` from it is swallowed. `scanDir` wraps only the call that creates the iterable. Optional members are wrapped when present.
- Production wiring: `createDefaultFsOps()` (`fs.ts:642`) returns `withEintrRetry({...})`. Every production call goes through `defaultRuntimeOps`, so nothing else changes. Never wrap per call: `getRuntimeState(ops)` (`locking.ts:143`) keys its state on the `RuntimeOps` object.
- Test wiring: `createFaultRuntime()` (`tests/fault_helpers.ts:112`) returns `ops: { fs: withEintrRetry(syntheticFs), clock }`. Fault handlers normally spread over `rt.ops.fs`, which would replace the wrapped member, so the `eintr-*` handlers must inject through `createFaultRuntime({ fsOverrides })`, which is applied before the wrapper.
- This fixes #11 B6 without touching `readFdBounded` (`fs.ts:1031`).

### Rust (owner #12)

`rust/src/fs.rs`:

- `fn retry_eintr<T>(op: impl FnMut() -> io::Result<T>) -> io::Result<T>` (loop while `ErrorKind::Interrupted`).
- Raw calls inside `RealFs` composite methods use it: `libc::open` at `:872` (`O_PATH`), `:1099` (staged write), `:1180` (directory flush), `:1213` (bounded read); `libc::fsync` at `:759` (`fsync_fd_if_supported`). The read and write loops already repeat. After this change no `RealFs` composite can return `Interrupted`, which matters because a composite must never be repeated as a whole after a partial effect.
- `checked_close_guard` (`:1845`): `EINTR` gives `Ok(())`. `close` is not called again. `FdGuard::drop` is unchanged.
- `pub(crate) struct EintrRetry<'a>(pub &'a dyn FsOps)` implements `FsOps`. The methods that return `io::Result` are forwarded through `retry_eintr`: `lstat`, `stat`, `mkdir`, `mkdir_all`, `rmdir`, `unlink`, `rename`, `rename_file_for_retire`, `listdir`, `scan_dir_names`, `write_exclusive_file`, `fsync_dir_if_supported`, `read_regular_file`, `utime_now`, `fill_random_bytes`. The others are forwarded unchanged (`platform_os`, `access_wx`, `list_xattr_names`, `is_verified_local_filesystem`, `is_linux_smb_filesystem`, `parent_is_sticky`, `linux_overflow_uid`, `realpath`); inside `RealFs` any raw call they make goes through `retry_eintr` before the result is reduced to a `bool` or `Option`.
- For the single-call methods the wrapper is the production rule (`std::fs` does not repeat `rename`, `mkdir`, `rmdir`, `unlink` or `lstat`). For the composites it only ever acts on an `EINTR` injected by the test `FaultFs`, which models "no effect".
- `rust/src/locking.rs`: each `*_with_ops` entry point wraps the `fs` it receives (`let fs = &EintrRetry(fs);`): `acquire_xflock_with_ops` (`:3264`), `release_checked_with_ops` (`:2406`), `release_xflock_with_ops` (`:3405`), `with_xflock_with_ops` (`:3451`), `XfLock::try_release_with_ops` (`:258`), `XfLock::release_for_context_exit_with_ops` (`:310`). Double wrapping is harmless. `RealFs` and `FaultFs` then get the same rule.

### Tests

Python tests in `python/tests/test_xflock.py` (owner #8). They monkeypatch the `os` function to raise `InterruptedError`:

| Test | What it proves |
| --- | --- |
| `test_eintr_layer1_calls_are_reissued` | parametrized over publish rename, retire rename, `mkdir`, `rmdir`, `unlink`, `lstat`, `open`, `read`, `fsync`, `utime`: one `EINTR` without effect, then success; acquire and release behave as without the fault; the call ran twice; no restage |
| `test_eintr_after_applied_publish_rename_reconciles_by_own_token` | the rename is performed, then `InterruptedError` is raised; acquire returns the original token; exactly one stage directory was ever created |
| `test_eintr_after_applied_retire_rename_reconciles_by_receipt` | same for the retire rename; `release()` returns `True`; receipt and `<lock>` are gone |
| `test_eintr_from_close_is_success_and_close_is_issued_once` | `os.close` really closes, then raises `InterruptedError`; acquire succeeds; no second `os.close` on that descriptor |
| `test_layer1_calls_use_eintr_helpers` | AST check over `locking.py`, `_fs.py`, `_liveness.py`. Every reference to `os.rename`, `replace`, `mkdir`, `makedirs`, `rmdir`, `unlink`, `remove`, `lstat`, `stat`, `fstat`, `listdir`, `scandir`, `utime`, `readlink`, `access`, `listxattr`, `open`, `read`, `write`, `fsync` sits inside an argument of `_retry_eintr(...)` or `_retry_win_permission(...)`, or inside the `_fs` helpers. `os.close` appears only in `_fs._close`. No `Path` method `is_dir`, `exists`, `is_symlink`, `is_file`, `lstat`, `stat`, `unlink`, `rmdir`, `mkdir`, `rename`, `replace`, `touch`, `iterdir` or `open` is called outside those places, except in `_win_read_regular_file`. Ledger row: `excluded` (Python structure) |

Catalog faults (owner #9), handlers in #11 (`tests/fault_handlers_io.ts`) and #12 (`rust/src/locking/fault_tests.rs`):

| Fault id | Boundary and injected fault | Expected | `python_test` | `spec_ids` |
| --- | --- | --- | --- | --- |
| `eintr-calls-reissued` | each Layer 1 call fails once with `EINTR`, no effect | same result as without the fault; call issued twice | `test_eintr_layer1_calls_are_reissued` | `XF-PUB-01`, `XF-RET-01`, `XF-INS-04` |
| `eintr-publish-rename-applied` | `rename(stage, lock)` takes effect, then `EINTR`; the repeat returns `ENOENT` | acquired with the original token; no restage | `test_eintr_after_applied_publish_rename_reconciles_by_own_token` | `XF-PUB-02` |
| `eintr-retire-rename-applied` | `rename(owner, retire)` takes effect, then `EINTR`; the repeat returns `ENOENT` | release returns true; receipt and `<lock>` removed | `test_eintr_after_applied_retire_rename_reconciles_by_receipt` | `XF-RET-01` |
| `eintr-close-issued-once` | `close` of the staged owner file closes, then `EINTR` | acquire succeeds; `close` called once | `test_eintr_from_close_is_success_and_close_is_issued_once` | `XF-PUB-01` |

TypeScript also gets a unit test of `withEintrRetry` (every method repeats; `close` does not) and one production-wiring test on a real temporary directory: `vi.spyOn(fs, "readSync")` and `vi.spyOn(fs, "renameSync")` throw `EINTR` once and then call through, `vi.spyOn(fs, "closeSync")` closes and then throws `EINTR`; `acquireXflockSync` and `release` succeed. The spies work because `src/fs.ts` uses the default import of `node:fs`.

Rust also gets unit tests of `retry_eintr` and of `checked_close_guard_with` (`fs.rs:1834`) given a closure that returns `EINTR` (result `Ok`, one call). The Rust handler for `eintr-close-issued-once` is that unit test, because `close` sits inside the composite `write_exclusive_file`.

### Order and risks

- Order: #8 (matrix section, Python, Python tests), #9 (four catalog faults), #11 (wrapper, handlers), #12 (wrapper, raw sites, handlers), #13 (carry the matrix section through its matrix rewrite).
- #9 passes by itself: no port is active there, so the new faults need only their Python tests.
- Risk: the Python change is mechanical but wide (about 100 sites in the reference). The AST test and the existing suite are the control.
- Risk: a filesystem that returns `EINTR` forever spins. CPython and libuv already behave that way for the calls they repeat; a bound would be a second rule to specify and test.
- Risk: after `EINTR` from `close` with `fsync=False` on NFS, a later write-back error is not seen. Accepted: libuv forces this choice for TypeScript, the default is `fsync=True`, and a short record reads as `invalid`, which fails closed.
