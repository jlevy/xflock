---
type: is
id: is-01maphkkmcsvdw387wkfntvh3e
title: "Design: lost reply on the retire rename"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:07:59.371Z
updated_at: 2026-12-27T16:39:28.903Z
closed_at: 2026-12-27T16:39:28.903Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 2. Lost reply on the retire rename

Findings: #8 B4, #11 B11, #12 B9. The findings are correct: all three ports check the receipt only on some error branches and raise on the rest (`locking.py:1861` and `:1910`, `locking.ts:2318` and `:2362`, `locking.rs:2332` and `:2381`).

### Rule

After **any** error from the retire rename, the first thing the caller does is look for this attempt's receipt. A receipt named `retire-<attempt_id>.json` can exist only if this attempt's rename was applied, so finding it with the matching token is proof, whatever the errno was. Only when it is absent do the existing branches run. Every retry reuses the same `<attempt_id>` and repeats the check.

### Spec wording (owner #8)

Replace step 6 of "Normal retirement via sidecar receipt" in section 3.3 of `docs/xflock-spec.md` with:

```markdown
  6. **Reconcile any error from step 5:** An error reply does not prove that the rename
     was not applied (lost NFS `RENAME` reply, soft-mount timeout, interrupted SMB
     request). After **any** error from step 5, before retrying, falling back, or
     reporting the error, refresh any cached view of `.<name>.locktmp/` and then:
     - If `.<name>.locktmp/retire-<attempt_id>.json` exists as a regular file with
       matching `token`, this caller won: proceed to step 7 and return `true`.
     - Otherwise, after `ENOENT`, `ESTALE`, or macOS `EINVAL`: if
       `<lock>/owner-<token>.json` is still present, `.<name>.locktmp/` vanished
       concurrently: recreate it and retry boundedly from step 3; if it is absent, another
       actor already retired `<token>`: return `false`.
     - Otherwise handle the error as before (bounded retry of a transient denial, the
       [`XF-RET-02`] fallback, or reporting it).
     Every retry reuses the same `<attempt_id>` and repeats this check.
```

No new `XF-*` ID: the step stays under `XF-RET-01`.

Matrix: in #13's rewritten row 1, the "Error Handling and Retries" cell gains "the retire receipt is checked after every error (spec 3.3 step 6)". Do not touch row 1 in #8; it would only conflict with #13's rewrite.

### Per language

- Python (owner #8), `locking.py:_retire_lock` (`:1673`). Make these the first statements of the `except OSError as exc:` handler of the retire rename (`:1825`):

  ```python
  _fs._drop_stale_dir_cache(path.parent, locktmp, path)
  if _verify_retire_receipt(locktmp, retire_name, token=token):
      break
  ```

  Then remove what this makes redundant: the receipt check in the space-exhausted branch, and the `_drop_stale_dir_cache` call with its receipt check in the race branch. Keep the SMB branch's `_fs._revalidate_parent_dir(locktmp)` with its own check: that is a different refresh. Everything else in the handler is unchanged.
- TypeScript (owner #11), `locking.ts:retireLockGen` (`:2106`): the same at the top of the `catch` that follows `ops.fs.rename(...)` (`:2275`), with `dropStaleDirCache` (`fs.ts:1154`; the lock's parent, then `locktmp` and the lock path) and `verifyRetireReceiptGen` (`locking.ts:1870`); remove the same two redundant checks.
- Rust (owner #12), `locking.rs:retire_lock` (`:2095`): the same at the top of the `Err(err)` arm after `fs.rename_file_for_retire(...)` (`:2263`), with `drop_stale_dir_cache` (`fs.rs:624`) and `verify_retire_receipt` (`locking.rs:1866`); remove the same two redundant checks.

### Tests

- Extend, do not add: the existing fault `release-receipt-proves-release-after-error` and its Python test `test_release_is_not_lost_if_the_retire_rename_ran_but_reported_an_error` already cover `EACCES`, `EBUSY` and `ENOENT`. Add the parameters `(EIO, False)`, `(ETIMEDOUT, False)`, `(EROFS, False)`, `(ENOTDIR, False)`, `(EEXIST, False)`, `(ENOTEMPTY, False)` (owner #8). In #9, reword the catalog entry's `injected_fault` to "any errno". The TypeScript and Rust handlers of that fault iterate the same list (#11, #12).
- That test keeps passing for `(ENOENT, True)` (first receipt read fails): the handler falls through to the race branch, `confirm_loss()` returns `False`, and the loop top finds the receipt through `has_receipt()`. `calls["rename"] == 1` still holds.
- One new fault for the negative side:

| Fault id (owner #9) | Injected | Expected | `python_test` (owner #8) | `spec_ids` |
| --- | --- | --- | --- | --- |
| `retire-rename-failed-handle-retryable` | `rename(owner, retire)` fails with `EIO` and has no effect; local filesystem | the error is reported; the handle is not released; a second release on the same handle returns true | `test_retire_rename_failed_leaves_handle_retryable` | `XF-RET-01` |

The existing faults `lost-nfs3-retire-rename` and `full-disk-release-finds-own-rename-receipt` stay and must keep passing.

### Order and risks

- Order: #8 (spec, Python, tests), #9 (one new fault, one reworded), #11, #12, #13 (matrix row 1 phrase).
- Risk: none for safety. The check can only turn a wrongly reported failure into the true result. Cost: one extra receipt lookup on an error path.
- Residual, accepted: if the same outage also makes the receipt unreadable, release still raises, and a later `release()` uses a new `<attempt_id>` and reports `false`. Nothing is stranded. Closing it needs a per-handle attempt ID; file a bead, do not do it now.
