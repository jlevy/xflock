---
type: is
id: is-01maq7y6jc2zkaa5z1qxhawg7g
title: "SMB change for v0.1: patch of the tested Python version, part 1 of 2"
kind: task
status: closed
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maq7y67t5c2az5240jfz7564
review: null
created_at: 2026-12-25T18:38:15.115Z
updated_at: 2026-12-27T16:39:26.757Z
closed_at: 2026-12-27T16:39:26.757Z
close_reason: "Shipped in PR #16 (ec37fc0) across Python, Rust, and TypeScript: unified 2.0 s SMB not-a-dir recheck and non-inspecting Linux SMB waiter/release path (XF-INS-05)."
resolution: null
duplicate_of: null
---
Join both parts to get the output of `git diff -U1 974efb3 -- python/src` (apply with `git apply --unidiff-zero`).

```diff
diff --git a/python/src/xflock/_fs.py b/python/src/xflock/_fs.py
index 81cf9fe..b89c795 100644
--- a/python/src/xflock/_fs.py
+++ b/python/src/xflock/_fs.py
@@ -859,5 +859,8 @@ def _touch_dir_nofollow(path: Path) -> bool:
 
-def _touch_owner_file_best_effort(path: Path, owner_name: str) -> None:
-    """Refresh `owner-<token>.json`'s timestamp best-effort before retirement."""
-    with contextlib.suppress(OSError):
+def _touch_owner_file_best_effort(path: Path, owner_name: str) -> bool:
+    """
+    Refresh the timestamp of `path/owner_name` (`owner-<token>.json`) best-effort, without
+    following a link. Returns `False` only if the file is not there.
+    """
+    try:
         if os.utime in os.supports_follow_symlinks:
@@ -866,2 +869,7 @@ def _touch_owner_file_best_effort(path: Path, owner_name: str) -> None:
             _retry_eintr(os.utime, path / owner_name, None)
+    except FileNotFoundError:
+        return False
+    except OSError:
+        pass
+    return True
 
diff --git a/python/src/xflock/locking.py b/python/src/xflock/locking.py
index 189b1e4..158f68d 100644
--- a/python/src/xflock/locking.py
+++ b/python/src/xflock/locking.py
@@ -13,4 +13,4 @@ lock at a directory path without OS advisory locks (`flock`/`fcntl`/`LockFileEx`
 Acquirers stage `.<name>.locktmp/stage-<token>/owner-<token>.json`, flush it by default
-(`fsync=True`), publish it to `lock_path` in one atomic `os.rename()`, and remove
-`.<name>.locktmp/` whenever empty (zero unlocked clutter). Releases and dead-owner
+(`fsync=True`), and publish it to `lock_path` in one atomic `os.rename()`;
+`.<name>.locktmp/` stays in place once created. Releases and dead-owner
 reclaims retire only `owner-<token>.json` into `.<name>.locktmp/retire-<attempt_id>.json`
@@ -118,9 +118,5 @@ _LOSS_RECHECKS = 2
 
-# How long a Linux SMB mount may refuse to publish a free lock before that is a permission error.
-_SMB_DENIED_GRACE_S = 2.0
-# On Linux SMB, killing a process while it opens a file can leave the file open on the server
-# until the share is unmounted, and an open record can refuse the rename that releases the
-# lock. Each process therefore reads a record only once, and a waiter does not read it at once.
-_SMB_READ_DELAY_S = 2.0
-_SMB_MAX_REMEMBERED_RECORDS = 256
+# On Linux SMB a waiter lists `<lock>` only once `lstat` has shown the same directory for this
+# long, and only once for each holder (see `_inspect_as_waiter`).
+_SMB_LOOK_AFTER_S = 1.0
 # Failed uses of `.<name>.locktmp` before a check for a phantom; ordinary races end sooner.
@@ -418,15 +414,2 @@ def _replace_phantom_locktmp(lock_path: Path) -> bool:
 
-def _try_remove_empty_locktmp(lock_path: Path) -> None:
-    """Best-effort atomic removal of `<parent>/.<name>.locktmp` when empty."""
-    locktmp = _protocol._locktmp_dir(lock_path)
-    try:
-        st = _fs._retry_eintr(os.lstat, locktmp)
-    except OSError:
-        return
-    if _fs._is_symlink_or_reparse_point(st) or not stat.S_ISDIR(st.st_mode):
-        return
-    with contextlib.suppress(OSError):
-        _fs._retry_eintr(os.rmdir, locktmp)
-
-
 def _try_rmdir_empty_lock(path: Path, *, retry_win_deadline: float | None = None) -> bool:
@@ -488,3 +471,2 @@ def _probe_fs_now(lock_path: Path) -> float:
                 _fs._retry_eintr(os.unlink, probe)
-        _try_remove_empty_locktmp(lock_path)
 
@@ -824,5 +806,2 @@ def _prune_expired_sidecars(
         log.debug("Could not scan %s for expired lock sidecars", locktmp)
-        return pruned_any
-
-    _try_remove_empty_locktmp(lock_path)
     return pruned_any
@@ -973,3 +952,2 @@ def _prepare_stage_dir(
                 _remove_flat_dir(stage_dir, owner_file=owner_name)
-        _try_remove_empty_locktmp(lock_path)
         raise
@@ -981,14 +959,2 @@ def _prepare_stage_dir(
 
-# Records read on Linux SMB mounts, by lock path and token. A record never changes, and no
-# token is used twice, so listing `<lock>` is enough to see that the holder is still the same.
-_smb_records: dict[tuple[str, str], bytes] = {}
-
-
-def _remember_smb_record(lock_path: Path, token: str, raw: bytes) -> None:
-    if (str(lock_path), token) not in _smb_records and _fs._is_linux_smb_filesystem(lock_path):
-        if len(_smb_records) >= _SMB_MAX_REMEMBERED_RECORDS:
-            _smb_records.clear()
-        _smb_records[str(lock_path), token] = raw
-
-
 def _is_other_object(a: os.stat_result, b: os.stat_result) -> bool:
@@ -1002,22 +968,9 @@ def _is_other_object(a: os.stat_result, b: os.stat_result) -> bool:
 
-def _inspect_lock_path(
-    lock_path: Path,
-    *,
-    raise_on_error: bool = False,
-    target_token: str | None = None,
-    defer_read: Callable[[str], bool] | None = None,
-) -> _protocol._LockInspection:
+def _lstat_lock_dir(
+    lock_path: Path, *, raise_on_error: bool = False
+) -> os.stat_result | _protocol._LockInspection:
     """
-    Inspect `lock_path` into `"absent"`, `"not_a_dir"`, `"empty"`, `"valid"`, `"unexpected"`,
-    or `"io_error"`. Returns `"unread"` for a held lock if its record was not read before and
-    `defer_read(token)` returns `True`.
-
-    Unified path-based implementation across POSIX, macOS, and Windows: refuses symlinks
-    and reparse points via `os.lstat`, reads `owner-<token>.json` through `_read_regular_file`
-    (`O_NOFOLLOW | O_NONBLOCK` on POSIX, `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT` on
-    Windows), and retries bounded in-flight transitions and Windows `STATUS_DELETE_PENDING`.
-    Operational `OSError`s (`EMFILE`, `EIO`, `EACCES`, `ETIMEDOUT`, etc.) produce `"io_error"`
-    so callers report `holder_state="unknown"` rather than advising deletion of a healthy lock.
+    `lstat` of `lock_path`: its result if it is a real directory, otherwise the inspection that
+    classifies it (`"absent"`, `"not_a_dir"`, or `"io_error"`). Lists nothing.
     """
-    st: os.stat_result | None = None
     for dp_attempt in range(_WIN_DELETE_PENDING_RETRIES):
@@ -1047,6 +1000,5 @@ def _inspect_lock_path(
             return _protocol._LockInspection(kind="io_error", detail=str(exc))
-    assert st is not None
-    dir_st: os.stat_result = st
-
-    if _fs._is_symlink_or_reparse_point(dir_st):
+    else:  # pragma: no cover - the last attempt returns or raises
+        raise AssertionError("unreachable")
+    if _fs._is_symlink_or_reparse_point(st):
         return _protocol._LockInspection(
@@ -1054,4 +1006,28 @@ def _inspect_lock_path(
         )
-    if not stat.S_ISDIR(dir_st.st_mode):
+    if not stat.S_ISDIR(st.st_mode):
         return _protocol._LockInspection(kind="not_a_dir", detail="lock path is not a directory")
+    return st
+
+
+def _inspect_lock_path(
+    lock_path: Path,
+    *,
+    raise_on_error: bool = False,
+    target_token: str | None = None,
+) -> _protocol._LockInspection:
+    """
+    Inspect `lock_path` into `"absent"`, `"not_a_dir"`, `"empty"`, `"valid"`, `"unexpected"`,
+    or `"io_error"`.
+
+    Unified path-based implementation across POSIX, macOS, and Windows: refuses symlinks
+    and reparse points via `os.lstat`, reads `owner-<token>.json` through `_read_regular_file`
+    (`O_NOFOLLOW | O_NONBLOCK` on POSIX, `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT` on
+    Windows), and retries bounded in-flight transitions and Windows `STATUS_DELETE_PENDING`.
+    Operational `OSError`s (`EMFILE`, `EIO`, `EACCES`, `ETIMEDOUT`, etc.) produce `"io_error"`
+    so callers report `holder_state="unknown"` rather than advising deletion of a healthy lock.
+    """
+    got = _lstat_lock_dir(lock_path, raise_on_error=raise_on_error)
+    if isinstance(got, _protocol._LockInspection):
+        return got
+    dir_st: os.stat_result = got
 
@@ -1169,19 +1145,3 @@ def _inspect_lock_path(
         bad_result: _protocol._LockInspection | None = None
-        remembered = _smb_records.get((str(lock_path), filename_token))
-        if remembered is not None:
-            raw = remembered
-        elif defer_read is not None and defer_read(filename_token):
-            return _protocol._LockInspection(
-                "unread",
-                dir_st.st_dev,
-                dir_st.st_ino,
-                dir_st.st_mtime,
-                owner_file=entry,
-                detail="record not read yet",
-                uid=dir_st.st_uid,
-                gid=dir_st.st_gid,
-            )
         for dp_attempt in range(_WIN_DELETE_PENDING_RETRIES):
-            if raw is not None:
-                break
             try:
@@ -1268,4 +1228,2 @@ def _inspect_lock_path(
         dir_st = live_after
-        if defer_read is not None or target_token is not None:
-            _remember_smb_record(lock_path, filename_token, raw)
         return _protocol._LockInspection(
@@ -1464,9 +1422,3 @@ def _format_timeout_message(
     if last_denied is not None:
-        if sys.platform == "win32" and isinstance(last_denied, PermissionError):
-            message += f"; transient permission error: {last_denied}"
-        else:
-            message += (
-                f"; the last attempt to publish the lock was refused with {last_denied}, which "
-                f"was treated as contention because the lock belongs to this user"
-            )
+        message += f"; the last attempt to publish the lock was refused with {last_denied}"
     return message
@@ -1490,2 +1442,17 @@ def _check_release_inspection(path: Path, insp: _protocol._LockInspection, *, to
 
+def _is_record_in_place(path: Path, owner_name: str) -> bool:
+    """
+    Whether `lstat` shows a real directory at `path` and a regular file `owner_name` in it.
+    Neither may be a symlink or a reparse point.
+    """
+    try:
+        for target, is_expected in ((path, stat.S_ISDIR), (path / owner_name, stat.S_ISREG)):
+            st = _fs._retry_eintr(os.lstat, target)
+            if _fs._is_symlink_or_reparse_point(st) or not is_expected(st.st_mode):
+                return False
+    except (OSError, ValueError):
+        return False
+    return True
+
+
 def _verify_retire_receipt(locktmp: Path, retire_name: str, *, token: str) -> bool:
@@ -1532,5 +1499,10 @@ def _finalize_lock_dir_after_retire(
     if `<lock>` cannot be removed solely because unexpected foreign entries remain inside it.
+
+    On Linux SMB a release that finds `<lock>` not empty returns at once without listing it:
+    a listing makes the client keep the directory open with a lease, which delays the next
+    publish and release, and it is usually a successor's lock by then. So foreign entries
+    left there are not reported; the next waiter that looks reports the lock as unexpected.
     """
     try:
-        st = _fs._retry_eintr(os.lstat, path)
+        st = _fs._lstat_dir_or_recheck_smb(path)
     except (FileNotFoundError, OSError):
@@ -1555,3 +1527,3 @@ def _finalize_lock_dir_after_retire(
         )
-        if not is_not_empty:
+        if not is_not_empty or _fs._is_linux_smb_filesystem(path):
             return
@@ -1565,23 +1537,6 @@ def _finalize_lock_dir_after_retire(
             return
-        foreign = [name for name in entries if not _fs._is_linux_smb_silly_rename(name, path)]
-        if not foreign:
-            # Ephemeral Linux CIFS/SMB `.__smb*` silly-rename placeholders vanish automatically
-            # once concurrent readers close their handles; retry `rmdir` briefly and leave any
-            # remaining empty-dir cleanup to waiters.
-            for _ in range(5):
-                if (remaining := effective_deadline - time.monotonic()) <= 0:
-                    return
-                time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
-                try:
-                    _fs._retry_eintr(os.rmdir, path)
-                    return
-                except FileNotFoundError:
-                    return
-                except OSError:
-                    continue
-            return
-        if any(_protocol._OWNER_FILE_RE.fullmatch(name) is not None for name in foreign):
+        if any(_protocol._OWNER_FILE_RE.fullmatch(name) is not None for name in entries):
             # A successor legitimately acquired `<lock>` right after our retirement.
             return
-        shown = sorted(foreign)
+        shown = sorted(entries)
         listed = ", ".join(repr(n) for n in shown[:10])
@@ -1608,3 +1563,3 @@ def _retire_via_direct_unlink(
     directly unlink our exact token-named `<lock>/owner-<token>.json`, then attempt
-    `rmdir(<lock>)` and clean up empty `.<name>.locktmp/`.
+    `rmdir(<lock>)`.
 
@@ -1667,3 +1622,2 @@ def _retire_via_direct_unlink(
     )
-    _try_remove_empty_locktmp(path)
     return True
@@ -1682,5 +1636,5 @@ def _retire_lock(
     Moves `<lock>/owner-<token>.json` to `.<name>.locktmp/retire-<attempt_id>.json`,
-    removes `<lock>` when empty, unlinks the receipt, removes `.<name>.locktmp/` when
-    empty, and returns `True` iff this caller won. Token-named paths eliminate ABA races
-    across remounts and inode reloads without `(st_dev, st_ino)` release binding. Falls
+    removes `<lock>` when empty, unlinks the receipt, and returns `True` iff this caller
+    won. Token-named paths eliminate ABA races across remounts and inode reloads without
+    `(st_dev, st_ino)` release binding. Falls
     back to direct token-safe `unlink` + `rmdir` if `.<name>.locktmp/` cannot be created
@@ -1701,2 +1655,5 @@ def _retire_lock(
         loss_rechecks = 0
+        # The name of the record carries the token, so the retire rename itself checks that this
+        # token still holds the lock. Before each attempt, release inspects `<lock>` only if
+        # `lstat` does not show a real directory with the record as a regular file in it.
 
@@ -1733,4 +1690,4 @@ def _retire_lock(
 
-        try:
-            while True:
+        while True:
+            if not _is_record_in_place(path, owner_name):
                 try:
@@ -1765,163 +1722,148 @@ def _retire_lock(
 
-                # Best-effort timestamp refresh and lock-dir check before creating `.locktmp/`
-                # so `.locktmp/` sits empty for zero intervening syscalls before `os.rename()`.
-                if not touched:
-                    _fs._touch_owner_file_best_effort(path, owner_name)
-                    touched = True
-                try:
-                    _fs._retry_win_permission(
-                        functools.partial(
-                            _fs._require_real_dir,
-                            path,
-                            f"refusing to release lock path {path}: not a directory",
-                        ),
-                        deadline=effective_deadline,
-                    )
-                except FileNotFoundError:
-                    if has_receipt():
-                        break
-                    if not confirm_loss():
-                        continue
-                    return False
-                except OSError as exc:
-                    if (
-                        _fs._is_linux_smb_transient_error(exc, path)
-                        and (remaining := effective_deadline - time.monotonic()) > 0
-                    ):
-                        _fs._revalidate_parent_dir(path.parent)
-                        time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
-                        continue
-                    raise
+            # Best-effort timestamp refresh and lock-dir check before creating `.locktmp/`
+            # so `.locktmp/` sits empty for zero intervening syscalls before `os.rename()`.
+            if not touched:
+                _fs._touch_owner_file_best_effort(path, owner_name)
+                touched = True
+            try:
+                _fs._retry_win_permission(
+                    functools.partial(
+                        _fs._require_real_dir,
+                        path,
+                        f"refusing to release lock path {path}: not a directory",
+                    ),
+                    deadline=effective_deadline,
+                )
+            except FileNotFoundError:
+                if has_receipt():
+                    break
+                if not confirm_loss():
+                    continue
+                return False
+            except OSError as exc:
+                if (
+                    _fs._is_linux_smb_transient_error(exc, path)
+                    and (remaining := effective_deadline - time.monotonic()) > 0
+                ):
+                    _fs._revalidate_parent_dir(path.parent)
+                    time.sleep(min(_fs._WIN_RETRY_POLL_S, remaining))
+                    continue
+                raise
 
-                try:
-                    locktmp = _ensure_locktmp_dir(path)
-                except OSError as exc:
-                    if exc.errno in _SPACE_EXHAUSTED_ERRNOS or exc.errno == errno.ESTALE:
-                        return release_in_place()
-                    is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
-                    if (
-                        _is_transient_denial(exc) or is_smb_eio
-                    ) and time.monotonic() < effective_deadline:
-                        if is_smb_eio:
-                            _fs._revalidate_parent_dir(path.parent)
-                        else:
-                            _try_remove_empty_locktmp(path)
-                        time.sleep(
-                            min(
-                                _fs._WIN_RETRY_POLL_S,
-                                max(0.0, effective_deadline - time.monotonic()),
-                            )
+            try:
+                locktmp = _ensure_locktmp_dir(path)
+            except OSError as exc:
+                if exc.errno in _SPACE_EXHAUSTED_ERRNOS or exc.errno == errno.ESTALE:
+                    return release_in_place()
+                is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
+                if (
+                    _is_transient_denial(exc) or is_smb_eio
+                ) and time.monotonic() < effective_deadline:
+                    if is_smb_eio:
+                        _fs._revalidate_parent_dir(path.parent)
+                    time.sleep(
+                        min(
+                            _fs._WIN_RETRY_POLL_S,
+                            max(0.0, effective_deadline - time.monotonic()),
                         )
-                        continue
-                    if exc.errno in _LOCKTMP_FALLBACK_ERRNOS:
-                        return release_in_place()
-                    raise
+                    )
+                    continue
+                if exc.errno in _LOCKTMP_FALLBACK_ERRNOS:
+                    return release_in_place()
+                raise
 
-                try:
-                    rename_tried = True
-                    _fs._rename_file_exclusive_on_win32(path / owner_name, locktmp / retire_name)
-                except OSError as exc:
-                    # No errno proves that the rename did not run, but this attempt's receipt
-                    # proves that it did, so look for that before anything else. A failed rename
-                    # also makes an NFS client cache our owner file as missing, so refresh
-                    # <lock> as well as `.locktmp` before looking.
-                    _fs._drop_stale_dir_cache(path.parent, locktmp, path)
-                    if _verify_retire_receipt(locktmp, retire_name, token=token):
-                        break
-                    if exc.errno in _SPACE_EXHAUSTED_ERRNOS:
+            try:
+                rename_tried = True
+                _fs._rename_file_exclusive_on_win32(path / owner_name, locktmp / retire_name)
+            except OSError as exc:
+                # No errno proves that the rename did not run, but this attempt's receipt
+                # proves that it did, so look for that before anything else. A failed rename
+                # also makes an NFS client cache our owner file as missing, so refresh
+                # <lock> as well as `.locktmp` before looking.
+                _fs._drop_stale_dir_cache(path.parent, locktmp, path)
+                if _verify_retire_receipt(locktmp, retire_name, token=token):
+                    break
+                if exc.errno in _SPACE_EXHAUSTED_ERRNOS:
+                    return release_in_place()
+                is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
+                is_smb_enotdir = isinstance(
+                    exc, NotADirectoryError
+                ) and _fs._is_linux_smb_filesystem(path)
+                if _is_transient_denial(exc) or is_smb_eio or is_smb_enotdir:
+                    if is_smb_eio or is_smb_enotdir:
+                        _fs._revalidate_parent_dir(locktmp)
+                        if _verify_retire_receipt(locktmp, retire_name, token=token):
+                            break
+                    if is_smb_eio:
+                        # Do not unlink the record in place here. If a handle to it leaked,
+                        # the delete stays pending inside `<lock>` and nobody can remove
+                        # that directory. The rename works once the server gives up on
+                        # the handle, so keep trying.
+                        if smb_rename_eio_retries == 0:
+                            effective_deadline = now_mono + _SMB_LEAKED_HANDLE_WAIT_S
+                            if retry_deadline is not None:
+                                effective_deadline = min(effective_deadline, retry_deadline)
+                        smb_rename_eio_retries += 1
+                        _fs._revalidate_parent_dir(path.parent)
+                    elif is_smb_enotdir:
+                        _fs._revalidate_parent_dir(path.parent)
+                    if (
+                        sys.platform != "win32"
+                        and exc.errno in _LOCKTMP_FALLBACK_ERRNOS
+                        and _fs._exists(locktmp)
+                        and not _fs._retry_eintr(os.access, locktmp, os.W_OK | os.X_OK)
+                    ):
                         return release_in_place()
-                    is_smb_eio = _fs._is_linux_smb_transient_error(exc, path)
-                    is_smb_enotdir = isinstance(
-                        exc, NotADirectoryError
-                    ) and _fs._is_linux_smb_filesystem(path)
-                    if _is_transient_denial(exc) or is_smb_eio or is_smb_enotdir:
-                        if is_smb_eio or is_smb_enotdir:
-                            _fs._revalidate_parent_dir(locktmp)
-                            if _verify_retire_receipt(locktmp, retire_name, token=token):
-                                break
-                        if is_smb_eio:
-                            # Do not unlink the record in place here. If a handle to it leaked,
-                            # the delete stays pending inside `<lock>` and nobody can remove
-                            # that directory. The rename works once the server gives up on
-                            # the handle, so keep trying.
-                            if smb_rename_eio_retries == 0:
-                                effective_deadline = now_mono + _SMB_LEAKED_HANDLE_WAIT_S
-                                if retry_deadline is not None:
-                                    effective_deadline = min(effective_deadline, retry_deadline)
-                            smb_rename_eio_retries += 1
-                            _fs._revalidate_parent_dir(path.parent)
-                        elif is_smb_enotdir:
-                            _fs._revalidate_parent_dir(path.parent)
-                        else:
-                            _try_remove_empty_locktmp(path)
+                    if (remaining := effective_deadline - time.monotonic()) <= 0:
+                        raise
+                    # Back off to 0.25 s while a refusal on SMB lasts.
+                    pause = _fs._WIN_RETRY_POLL_S * min(max(smb_rename_eio_retries, 1), 25)
+                    time.sleep(min(pause, remaining))
+                    continue
+                if _is_locktmp_race_error(exc) or (
+                    sys.platform == "win32" and isinstance(exc, FileExistsError)
+                ):
+                    # Guard #1 & #4: without a receipt, re-inspect <lock>.
+                    fresh = _inspect_lock_path(path, raise_on_error=True, target_token=token)
+                    if _check_release_inspection(path, fresh, token=token):
+                        vanish_retries += 1
+                        _fs._revalidate_parent_dir(path.parent)
+                        # On SMB, refused renames can extend the time limit. Missing-file
+                        # errors in between must not end the release before that.
                         if (
-                            sys.platform != "win32"
-                            and exc.errno in _LOCKTMP_FALLBACK_ERRNOS
-                            and _fs._exists(locktmp)
-                            and not _fs._retry_eintr(os.access, locktmp, os.W_OK | os.X_OK)
+                            vanish_retries >= _LOCKTMP_RACE_RETRIES
+                            and time.monotonic() >= effective_deadline
                         ):
-                            return release_in_place()
-                        if (remaining := effective_deadline - time.monotonic()) <= 0:
-                            raise
-                        # Back off to 0.25 s while a refusal on SMB lasts.
-                        pause = _fs._WIN_RETRY_POLL_S * min(max(smb_rename_eio_retries, 1), 25)
-                        time.sleep(min(pause, remaining))
+                            raise OSError(
+                                errno.ENOENT,
+                                f"lock administration directory {locktmp} vanished during "
+                                f"release; lock {path} is still held (retry the release)",
+                                str(locktmp),
+                            ) from exc
+                        if vanish_retries > _SMB_PHANTOM_AFTER_RETRIES:
+                            _replace_phantom_locktmp(path)
+                        _locktmp_retry_backoff(vanish_retries - 1)
                         continue
-                    if _is_locktmp_race_error(exc) or (
-                        sys.platform == "win32" and isinstance(exc, FileExistsError)
-                    ):
-                        # Guard #1 & #4: without a receipt, re-inspect <lock>.
-                        if vanish_retries == 0:
-                            # The listing may be stale. Open the record once to make sure.
-                            _smb_records.pop((str(path), token), None)
-                        fresh = _inspect_lock_path(path, raise_on_error=True, target_token=token)
-                        if _check_release_inspection(path, fresh, token=token):
-                            vanish_retries += 1
-                            _fs._revalidate_parent_dir(path.parent)
-                            # On SMB, refused renames can extend the time limit. Missing-file
-                            # errors in between must not end the release before that.
-                            if (
-                                vanish_retries >= _LOCKTMP_RACE_RETRIES
-                                and time.monotonic() >= effective_deadline
-                            ):
-                                raise OSError(
-                                    errno.ENOENT,
-                                    f"lock administration directory {locktmp} vanished during "
-                                    f"release; lock {path} is still held (retry the release)",
-                                    str(locktmp),
-                                ) from exc
-                            if vanish_retries > _SMB_PHANTOM_AFTER_RETRIES:
-                                _replace_phantom_locktmp(path)
-                            _locktmp_retry_backoff(vanish_retries - 1)
-                            continue
-                        if not confirm_loss():
-                            continue
-                        log.debug(
-                            "Retire race re-inspection returned False for %s token=%s: "
-                            "exc=%r kind=%s token_seen=%s",
-                            path,
-                            token,
-                            exc,
-                            fresh.kind,
-                            fresh.token,
-                        )
-                        return False
-                    raise
-                break
-
-            leftover_error: ForeignEntriesLeftoverError | None = None
-            try:
-                _finalize_lock_dir_after_retire(
-                    path, owner_name=owner_name, effective_deadline=effective_deadline
-                )
-            except ForeignEntriesLeftoverError as exc:
-                leftover_error = exc
+                    if not confirm_loss():
+                        continue
+                    log.debug(
+                        "Retire race re-inspection returned False for %s token=%s: "
+                        "exc=%r kind=%s token_seen=%s",
+                        path,
+                        token,
+                        exc,
+                        fresh.kind,
+                        fresh.token,
+                    )
+                    return False
+                raise
+            break
 
-            _unlink_retire_receipt(locktmp, retire_name)
-            _try_remove_empty_locktmp(path)
-            if leftover_error is not None:
-                raise leftover_error
-            return True
+        try:
+            _finalize_lock_dir_after_retire(
+                path, owner_name=owner_name, effective_deadline=effective_deadline
+            )
         finally:
-            _try_remove_empty_locktmp(path)
+            _unlink_retire_receipt(locktmp, retire_name)
+        return True
 
```
