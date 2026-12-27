---
type: is
id: is-01maq7y6x06g6mfmqnq8jek24g
title: "SMB change for v0.1: patch of the tested Python version, part 2 of 2"
kind: task
status: closed
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maq7y67t5c2az5240jfz7564
review: null
created_at: 2026-12-25T18:38:15.456Z
updated_at: 2026-12-27T16:39:26.771Z
closed_at: 2026-12-27T16:39:26.771Z
close_reason: "Shipped in PR #16 (ec37fc0) across Python, Rust, and TypeScript: unified 2.0 s SMB not-a-dir recheck and non-inspecting Linux SMB waiter/release path (XF-INS-05)."
resolution: null
duplicate_of: null
---
Join both parts to get the output of `git diff -U1 974efb3 -- python/src` (apply with `git apply --unidiff-zero`).

```diff
@@ -2047,7 +1989,4 @@ class _AcquireState:
     stage_error: OSError | None = None
-    denied_while_absent: bool = False
-    smb_denied_since: float | None = None
     retried_after_absent: bool = False
     retried_after_empty: bool = False
-    rename_enoent_retries: int = 0
     restage_retries: int = 0
@@ -2056,4 +1995,8 @@ class _AcquireState:
     on_linux_smb: bool | None = None
-    smb_holder: str | None = None
-    smb_holder_seen_mono: float = 0.0
+    # Linux SMB only (`_inspect_as_waiter`): the mtime of the directory that `lstat` last showed
+    # at `<lock>`, and since when; the one that this acquire listed; the holder that it found.
+    seen_dir: int | None = None
+    seen_since: float = 0.0
+    listed_dir: int | None = None
+    holder: _protocol._LockInspection | None = None
 
@@ -2111,4 +2054,5 @@ def _build_timeout_error(
 ) -> LockTimeoutError:
+    """`insp` is `None` if this acquire has not looked at `<lock>`: the error names no holder."""
     if insp is None:
-        insp = _inspect_lock_path(state.path)
+        insp = _protocol._LockInspection(kind="unread", detail="lock path not inspected")
     verdict = _judge_holder_at_timeout(insp, state.path)
@@ -2132,3 +2076,3 @@ def _build_timeout_error(
 
-def _finish_acquisition(state: _AcquireState) -> XfLock:
+def _finish_acquisition(state: _AcquireState) -> XfLock | None:
     """
@@ -2136,3 +2080,11 @@ def _finish_acquisition(state: _AcquireState) -> XfLock:
     exception or interrupt before `acquire_xflock()` returns enters outer rollback.
+
+    First sets the timestamp of `<lock>/owner-<token>.json`, which a client asks the server
+    for. If the record is not there, this call does not hold the lock: a server that renames by
+    a handle can publish a stage that a pruner emptied after the handle was opened. Then it
+    gives the stage up, keeping its token for cleanup, and returns `None` to stage again.
     """
+    if not _fs._touch_owner_file_best_effort(state.path, _protocol._owner_filename(state.token)):
+        _abandon_vanished_stage(state)
+        return None
     state.stage_consumed = True
@@ -2141,3 +2093,2 @@ def _finish_acquisition(state: _AcquireState) -> XfLock:
     _maybe_prune_expired_sidecars(state)
-    _try_remove_empty_locktmp(state.path)
     return lease
@@ -2215,6 +2166,15 @@ def _rollback_token(path: Path, token: str, exc: BaseException, *, give_up_at: f
 
-def _inspect_as_waiter(state: _AcquireState) -> _protocol._LockInspection:
+def _inspect_as_waiter(state: _AcquireState) -> _protocol._LockInspection | None:
     """
-    Inspect `<lock>` during acquire. On Linux SMB mounts, do not read the record of a holder
-    first seen less than 2 s ago, unless the timeout is shorter or has passed.
+    Look at `<lock>` during acquire. Returns `None` if this call did not look (Linux SMB only).
+
+    Elsewhere a waiter looks at each contention, so that it takes over a dead holder at once.
+    On Linux SMB a listing makes the client keep `<lock>` open with a lease, and the holder's
+    release and the next publish then wait for the lease: stalls of 5 to 9 s, a false `ENOENT`
+    on the publish rename, and a kernel deadlock between a listing of `<lock>` and a rename onto
+    it on the same mount. So there a waiter lists `<lock>` only when `lstat` has shown the same
+    directory for `_SMB_LOOK_AFTER_S` of its waiting, once for each holder. After that, `lstat`
+    of the holder's record says whether it still holds, and the caller probes the holder's
+    process again. A publish replaces the directory, so its mtime tells two holders apart; its
+    file ID cannot, because the client stops using the server's IDs if it finds them unreliable.
     """
@@ -2222,16 +2182,24 @@ def _inspect_as_waiter(state: _AcquireState) -> _protocol._LockInspection:
         state.on_linux_smb = _fs._is_linux_smb_filesystem(state.path)
-
-    def defer_read(token: str) -> bool:
-        if (
-            token == state.token
-            or token in state.unsettled_tokens
-            or state.timeout < _SMB_READ_DELAY_S
-        ):
-            return False
-        now = time.monotonic()
-        if token != state.smb_holder:
-            state.smb_holder, state.smb_holder_seen_mono = token, now
-        return now < min(state.smb_holder_seen_mono + _SMB_READ_DELAY_S, state.deadline)
-
-    return _inspect_lock_path(state.path, defer_read=defer_read if state.on_linux_smb else None)
+    if not state.on_linux_smb:
+        return _inspect_lock_path(state.path)
+    if (holder := state.holder) is not None:
+        assert holder.owner_file is not None
+        with contextlib.suppress(OSError):
+            if stat.S_ISREG(_fs._retry_eintr(os.lstat, state.path / holder.owner_file).st_mode):
+                return holder
+        state.holder = None
+    seen = _lstat_lock_dir(state.path)
+    if isinstance(seen, _protocol._LockInspection):
+        return seen
+    now = time.monotonic()
+    if seen.st_mtime_ns != state.seen_dir:
+        state.seen_dir, state.seen_since = seen.st_mtime_ns, now
+        return None
+    if now - state.seen_since < _SMB_LOOK_AFTER_S or state.listed_dir == state.seen_dir:
+        return None
+    state.listed_dir = state.seen_dir
+    insp = _inspect_lock_path(state.path)
+    if insp.kind == "valid":
+        state.holder = insp
+    return insp
 
@@ -2255,4 +2223,4 @@ def _is_own_committed_inspection(state: _AcquireState, insp: _protocol._LockInsp
 def _recheck_smb_not_a_dir(
-    state: _AcquireState, insp: _protocol._LockInspection
-) -> _protocol._LockInspection:
+    state: _AcquireState, insp: _protocol._LockInspection | None
+) -> _protocol._LockInspection | None:
     """
@@ -2266,3 +2234,4 @@ def _recheck_smb_not_a_dir(
     if (
-        insp.kind != "not_a_dir"
+        insp is None
+        or insp.kind != "not_a_dir"
         or not _fs._is_linux_smb_filesystem(state.path)
@@ -2273,3 +2242,4 @@ def _recheck_smb_not_a_dir(
     while (
-        insp.kind == "not_a_dir"
+        insp is not None
+        and insp.kind == "not_a_dir"
         and not _fs._is_symlink(state.path)
@@ -2280,3 +2250,8 @@ def _recheck_smb_not_a_dir(
         insp = _inspect_as_waiter(state)
-    if insp.kind == "not_a_dir" and not _fs._is_symlink(state.path) and give_up == state.deadline:
+    if (
+        insp is not None
+        and insp.kind == "not_a_dir"
+        and not _fs._is_symlink(state.path)
+        and give_up == state.deadline
+    ):
         return _protocol._LockInspection(
@@ -2291,7 +2266,12 @@ def _try_commit_stage(
     state: _AcquireState,
-) -> tuple[
-    Literal["committed", "contended", "restage", "retry_now", "win_absent_sleep"],
-    _protocol._LockInspection | None,
-]:
-    """Run one atomic `os.rename(stage_dir, lock_path)` and classify its outcome."""
+) -> tuple[Literal["committed", "contended", "restage"], _protocol._LockInspection | None]:
+    """
+    Run one atomic `os.rename(stage_dir, lock_path)` and classify its outcome.
+
+    A refused rename is contention under the caller's deadline, whatever its error, while the
+    stage is in place: then this call does not hold the lock, and if the rename ran after all,
+    the next attempt finds the stage gone. Only `ENOENT` asks the stage at once, because a
+    stage that is gone fails every next attempt the same way. Raised at once: a refusal because
+    this user may not write the parent directory, and a missing parent.
+    """
     assert state.stage_dir is not None and state.stage_stat is not None
@@ -2300,91 +2280,21 @@ def _try_commit_stage(
         _fs._retry_eintr(os.rename, state.stage_dir, state.path)
-    except FileNotFoundError:
-        _fs._drop_stale_dir_cache(state.path.parent, _protocol._locktmp_dir(state.path))
-        if not _fs._is_dir(state.path.parent):
-            raise  # The rename may have run, so the outer cleanup checks.
-        committed = _reconcile_lost_rename(state.path, state.token, state.stage_stat)
-        if committed is not None:
-            return "committed", committed
-        if not _fs._exists(state.stage_dir):
+    except OSError as exc:
+        if isinstance(exc, FileNotFoundError) and not _stage_is_still_staged(state):
+            _fs._drop_stale_dir_cache(state.path.parent, _protocol._locktmp_dir(state.path))
+            if not _fs._is_dir(state.path.parent):
+                raise  # The rename may have run, so the outer cleanup checks.
+            committed = _reconcile_lost_rename(state.path, state.token, state.stage_stat)
+            if committed is not None:
+                return "committed", committed
             _abandon_vanished_stage(state)
             return "restage", None
-        if state.rename_enoent_retries < 3:
-            # Shared/virtualized mounts (such as 9p) can surface a transient `ENOENT` on
-            # `rename(stage, lock)` while both `<parent>` and `stage` remain intact.
-            state.rename_enoent_retries += 1
-            state.rename_attempted = False
-            if state.rename_enoent_retries > 1:
-                time.sleep(_fs._WIN_RETRY_POLL_S)
-            return "retry_now", None
         state.rename_attempted = False
-        raise
-    except NotADirectoryError as exc:
-        if _fs._is_linux_smb_filesystem(state.path):
-            # Linux CIFS/SMB3 (`cifs_rename2`) can return `ENOTDIR` on a contended
-            # directory-to-directory rename when the target dentry cache is stale or
-            # a reused server inode briefly collides with an unlinked regular file.
-            _fs._revalidate_parent_dir(state.path.parent)
-            insp = _recheck_smb_not_a_dir(state, _inspect_as_waiter(state))
-            if _is_own_committed_inspection(state, insp):
-                state.rename_attempted = True
-                return "committed", insp
-            if insp.kind != "not_a_dir":
-                state.rename_attempted = False
-                state.last_denied = exc
-                return "contended", insp
-        if _fs._exists(state.stage_dir):
-            state.rename_attempted = False
-        raise
-    except OSError as exc:
-        if isinstance(exc, FileExistsError) or exc.errno in {errno.ENOTEMPTY, errno.EEXIST}:
-            state.rename_attempted = False
-            return "contended", None
-        if isinstance(exc, PermissionError) and sys.platform == "win32":
-            # Audit A: inspect immediately instead of trapping inside a deadline spin loop.
-            win_insp = _inspect_as_waiter(state)
-            if _is_own_committed_inspection(state, win_insp):
-                return "committed", win_insp
-            state.rename_attempted = False
-            if win_insp.kind == "not_a_dir":
-                raise NotADirectoryError(f"{win_insp.detail}: {state.path}") from exc
-            state.last_denied = exc
-            if win_insp.kind == "absent":
-                return "win_absent_sleep", win_insp
-            return "contended", win_insp
-        is_smb_eio = _fs._is_linux_smb_transient_error(exc, state.path)
-        if _is_transient_denial(exc) or is_smb_eio:
-            if is_smb_eio:
-                _fs._revalidate_parent_dir(state.path.parent)
-            insp = _inspect_as_waiter(state)
-            if _is_own_committed_inspection(state, insp):
-                return "committed", insp
-            state.rename_attempted = False
-            if insp.kind == "absent":
-                if not isinstance(exc, PermissionError):
-                    state.last_denied = exc
-                    return "contended", insp
-                if _fs._is_linux_smb_filesystem(state.path):
-                    # Samba also refuses this rename while a process on this mount has the
-                    # previous `<lock>` open, so only a lasting refusal is a permission problem.
-                    now = time.monotonic()
-                    if state.smb_denied_since is None:
-                        state.smb_denied_since = now
-                    if now - state.smb_denied_since < _SMB_DENIED_GRACE_S:
-                        state.last_denied = exc
-                        return "contended", insp
-                    raise _with_cross_user_hint(exc, f"cannot publish lock {state.path}") from exc
-                if state.denied_while_absent:
-                    raise _with_cross_user_hint(exc, f"cannot publish lock {state.path}") from exc
-                state.denied_while_absent = True
-                return "retry_now", insp
-            if isinstance(exc, PermissionError) and _is_other_users_lock(
-                insp, state.stage_stat.st_uid
-            ):
-                raise _with_cross_user_hint(
-                    exc, f"cannot publish lock {state.path}: it belongs to uid {insp.uid}"
-                ) from exc
-            state.last_denied = exc
-            return "contended", insp
-        # Leave `state.rename_attempted = True` so outer cleanup reconciles ambiguous errors (EIO).
-        raise
+        if (
+            isinstance(exc, PermissionError)
+            and sys.platform != "win32"
+            and not _fs._retry_eintr(os.access, state.path.parent, os.W_OK | os.X_OK)
+        ):
+            raise _with_cross_user_hint(exc, f"cannot publish lock {state.path}") from exc
+        state.last_denied = exc
+        return "contended", None
     return "committed", None
@@ -2393,12 +2303,14 @@ def _try_commit_stage(
 def _handle_contention(
-    state: _AcquireState, insp: _protocol._LockInspection | None
-) -> tuple[Literal["committed", "retry_now", "sleep"], _protocol._LockInspection]:
-    """Handle one contention cycle after `os.rename()` did not commit."""
+    state: _AcquireState,
+) -> tuple[Literal["committed", "retry_now", "sleep"], _protocol._LockInspection | None]:
+    """
+    Handle one contention cycle after `os.rename()` did not commit. The result has no inspection
+    if this cycle did not look at `<lock>` (Linux SMB, see `_inspect_as_waiter`).
+    """
     assert state.stage_stat is not None
-    state.denied_while_absent = False
-    state.rename_enoent_retries = 0
     state.restage_retries = 0
+    insp = _recheck_smb_not_a_dir(state, _inspect_as_waiter(state))
     if insp is None:
-        insp = _inspect_as_waiter(state)
-    insp = _recheck_smb_not_a_dir(state, insp)
+        state.retried_after_absent = False  # `lstat` showed a directory.
+        return "sleep", None
 
@@ -2424,3 +2336,2 @@ def _handle_contention(
     state.retried_after_absent = False
-    state.smb_denied_since = None
 
@@ -2462,7 +2373,2 @@ def _handle_contention(
 
-    if insp.kind == "unread":
-        # `acquire_xflock()` does not time out on this result: past the deadline, the next
-        # inspection reads the record.
-        return "sleep", insp
-
     if insp.kind == "io_error":
@@ -2522,4 +2428,4 @@ def acquire_xflock(
     default (`fsync=True`), publishes it to `lock_path` in one atomic `os.rename()`,
-    refreshes `lock_path`'s mtime on commit, periodically prunes expired sidecars (skipped
-    when `timeout=0`), and removes `.<name>.locktmp/` whenever empty. The lock is not
+    refreshes the mtimes of `owner-<token>.json` and `lock_path` on commit, and periodically
+    prunes expired sidecars (skipped when `timeout=0`). The lock is not
     reentrant. For hot local state, prefer SQLite (WAL mode), another transactional
@@ -2588,16 +2494,15 @@ def acquire_xflock(
         while True:
-            if not _ensure_fresh_stage(state):
-                if (remaining := state.deadline - time.monotonic()) <= 0:
-                    raise _build_timeout_error(state, None) from None
-                if state.restage_retries > 0:
-                    time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
-                state.restage_retries += 1
-                continue
-
-            outcome, insp = _try_commit_stage(state)
-            if outcome == "committed":
-                return _finish_acquisition(state)
+            outcome: str = "restage"
+            insp: _protocol._LockInspection | None = None
+            if _ensure_fresh_stage(state):
+                outcome, insp = _try_commit_stage(state)
+                if outcome == "contended":
+                    outcome, insp = _handle_contention(state)
+                if outcome == "committed":
+                    if (lease := _finish_acquisition(state)) is not None:
+                        return lease
+                    outcome = "restage"
             if outcome == "restage":
                 if (remaining := state.deadline - time.monotonic()) <= 0:
-                    raise _build_timeout_error(state, None) from None
+                    raise _build_timeout_error(state, _inspect_as_waiter(state)) from None
                 if state.restage_retries > 0:
@@ -2608,14 +2513,3 @@ def acquire_xflock(
                 continue
-            if outcome == "win_absent_sleep":
-                if (remaining := state.deadline - time.monotonic()) <= 0:
-                    raise _build_timeout_error(state, insp) from None
-                time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
-                continue
-
-            action, insp = _handle_contention(state, insp)
-            if action == "committed":
-                return _finish_acquisition(state)
-            if action == "retry_now":
-                continue
-            if time.monotonic() >= state.deadline and insp.kind != "unread":
+            if time.monotonic() >= state.deadline:
                 raise _build_timeout_error(state, insp) from None
@@ -2631,3 +2525,2 @@ def acquire_xflock(
                 _remove_flat_dir(state.stage_dir, owner_file=_protocol._owner_filename(state.token))
-            _try_remove_empty_locktmp(state.path)
 
@@ -2645,4 +2538,4 @@ def release_xflock(lock_path: str | os.PathLike[str], *, token: str) -> bool:
     back to direct token-safe `unlink` if `.locktmp` cannot be created due to `ENOSPC`,
-    `EDQUOT`, `EACCES`, or `EPERM`), removes `<lock_path>` if empty, unlinks the receipt,
-    and removes `.<name>.locktmp/` if empty. Stale, duplicate, or wrong-token calls return
+    `EDQUOT`, `EACCES`, or `EPERM`), removes `<lock_path>` if empty, and unlinks the
+    receipt. Stale, duplicate, or wrong-token calls return
     `False` without touching any successor. If unexpected foreign entries remain inside
```
