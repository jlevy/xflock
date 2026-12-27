---
type: is
id: is-01maq7y57vcgwwme1ge9p45wvf
title: "Study: false ENOENT and stalls of the publish rename on SMB (2: rule, sources, usage run)"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
review: null
created_at: 2026-12-25T18:38:13.755Z
updated_at: 2026-12-27T16:39:27.474Z
closed_at: 2026-12-27T16:39:27.474Z
close_reason: "Completed on 2026-12-25; v0.1 filesystem-scope decisions landed in PR #16 (ec37fc0), PR #17 (0e3fe92), and the v0.1 release docs refresh (xf-v60c). Post-v0.1 follow-ups remain tracked under xf-kw0u (xf-qk1x, xf-xdi3, xf-vhii)."
resolution: null
duplicate_of: null
---
Record of a study, kept here because its files lived only in a temporary work folder (`<scratch>`). It is evidence, not a rule: the specification, the code and xf-1ton decide where they differ.

The last edits of this text were not reviewed: its agent stopped on a usage limit. Sections 5 and 6 led to the rule in xf-ntc6.

First part: xf-6q8g.

## 5. How xflock's use of SMB provokes this, and what I would try

What the lock does per poll, and what it costs on Samba 4.22+ **[S]** unless marked:

| xflock step | Client and server effect |
| --- | --- |
| `rename(stage, <lock>)` on every poll (rename-first) | Server opens the destination, breaks every other client's handle lease on `<lock>` and below the source, and waits for each (on the parent only for handles opened with delete access, which cached handles are not); then refuses with ACCESS_DENIED if any other handle is open on `<lock>` (`has_other_nonposix_opens`, `source3/smbd/close.c:267`) |
| the same rename while it waits | The server's internal open of `<lock>` stays open during the wait; a `rmdir` by the holder in that time is pending until the wait ends (4.5) |
| the same rename, refused with EACCES or EEXIST while the client thinks `<lock>` exists | Client retries up to 3 times after closing its deferred handles, then sends an `rmdir(<lock>)` of its own, then renames again (`cifs_rename2`, `inode.c:2559` to 2666). One `rename()` call can be up to 6 requests that each wait on the server |
| `listdir(<lock>)` by every waiter, to find the record name | Client opens `<lock>` with a read and handle lease and keeps it 30 s; a second mount therefore usually holds a handle on `<lock>` that the holder's `rmdir` must break and that makes the delete pending |
| `_drop_stale_dir_cache`: `utime` and `listdir` of the parent | Client caches the parent with a lease; from then on it trusts what it knows about the children (4.1). The step turns on the cache that it is meant to drop |
| release: retire rename, then `rmdir(<lock>)`; next holder renames a new directory to the same name | Every hold deletes and recreates one name. Each delete is "pending" while any client has the directory open, and during that time the name answers ENOENT to `lstat` on other mounts and DELETE_PENDING to a rename |
| `unlink` of a file that is still open elsewhere | Linux 7.0 renames it to `.__smbNNNN` in the same directory and deletes it on close (`cifs_rename_pending_delete`, `inode.c:1788`, `__cifs_unlink`, `inode.c:1932`). Such a name appeared in `.locktmp` **[M]**; it is a foreign entry there until its handle closes |

Measured size of it: 710 lease breaks for 160 holds by 4 workers in the default arm, against 0
with leases off **[M]**.

Contention is not needed for this. One uncontended cycle of the Python port makes these calls
(traced on a local disk, commit 35d8dcd) **[M]**:

```
acquire: mkdir .locktmp; mkdir stage; open, fsync owner file; open, fsync stage; lstat stage;
         rename stage -> <lock>; lstat <lock>; utime <lock>; lstat .locktmp; rmdir .locktmp
release: lstat <lock>; listdir <lock>; lstat <lock>; open owner file; utime owner file;
         mkdir .locktmp; rename owner file -> .locktmp/retire; lstat <lock>; rmdir <lock>;
         unlink retire; lstat .locktmp; rmdir .locktmp; lstat .locktmp
```

So every hold creates and removes `.locktmp` twice and `<lock>` once, all under one parent, and
the holder lists `<lock>` just before it changes and removes it. On SMB with directory leases
that listing makes the holder's own client take a lease on `<lock>`, which the rename of the
record then breaks (the rename names no parent lease key **[A]**), and each create and remove
in the parent breaks the lease of every client that has the parent cached. The holder knows
its token, so it could rename the record by name without listing; and `.locktmp` could stay.
Both are for the study to weigh against what the listing and the removal protect.

What I would try, cheapest first. None of it is tested unless marked.

1. **No code.** Document the limit and the two settings, and run CI with one of them
   (section 9). Both removed all three effects in one run **[M]**. `nohandlecache` is the one a
   user of the lock controls; the server setting is the one an administrator controls.
2. **Do not list the parent on Linux SMB in `_drop_stale_dir_cache`.** `utime(parent)` alone
   sends a request and takes no lease. This is a one-line condition where the function already
   knows the file system, and it removes the reason why `lstat(<lock>)` stays wrong. Needs the
   comparison run with the default arm to show whether it shortens the pending deletes.
3. **Do not list `<lock>` on every poll.** A waiter needs the record only to probe the holder's
   liveness, to build the timeout message, and to recognize its own commit. It could rename
   first, and on ENOTEMPTY or EEXIST sleep and rename again, reading the record every second or
   so. Fewer leases on `<lock>` mean fewer breaks for the holder's `rmdir`. This now exists as
   the variant of section 13 (commit 7b64388) and, without the look at the first contention,
   as V2 of section 14.
4. **Poll with a request that breaks no lease.** A SET_INFO that is neither rename nor delete
   returns before the lease checks (`smbd_smb2_setinfo_lease_break_fsp_check`,
   `if (!rename && !delete_on_close) return;`), and an attribute-only open is not delayed by a
   breaking lease (`is_lease_stat_open`). XF-PUB-02 already uses "set the timestamp" as the
   check a client does not answer from its cache. A waiter could probe `<lock>` that way and
   send the rename only when the probe says the name is gone. It changes the timestamps of
   `<lock>` and needs write access to it; check both against the spec before trying.
5. **Release without deleting on the hot path**: rename `<lock>` away into `.locktmp` and remove
   it there. The rename of a directory still runs the lease checks on the source and below, so
   this may gain nothing; I would measure before designing.
6. **A file instead of a directory as the lock object.** File leases worked in the run: 975 to
   1480 breaks per kill test in the `nohandlecache` arm, all matched, no stall **[M]**. This is
   a different protocol and outside what I was asked to judge.

I would not try: a retry counter of any size for the ENOENT (the state is bounded by 30 to 60 s
client timers and a 35 s server timer, not by milliseconds), or detecting the server version.

## 6. The rule for the false ENOENT

### 6.1 Rule

After `rename(stage, <lock>)` fails with ENOENT, in this order:

```
refresh the cached view of the parent and of .locktmp          (unchanged)
if the parent of <lock> is not a directory:    raise the ENOENT    (unchanged)
if <lock> holds a record with our token:       committed           (unchanged)
if the stage is gone, by the check that the client does not answer from cache
   (set its timestamp):                        abandon it, restage (check changed, see below)
otherwise: the rename did not run, it was refused:
   rename_attempted = false; remember the error; outcome "contended"   (new)
```

"Contended" is the existing path: inspect `<lock>`, sleep with the poll interval, try again,
until the caller's deadline; the timeout error names the last refusal. Nothing new is waited
for and no new timer exists.

Removed: the counter `rename_enoent_retries`, its reset, its sleep and its raise.

One check changed: "stage gone" used `lstat`, which a client may answer from cache; it now uses
the existing `_stage_is_still_staged`, which XF-PUB-02 already requires for the same question
at rollback. With `lstat`, part 5 of the changed test fails.

### 6.2 Why nothing simpler

- Raising at once is the reported bug.
- A larger retry count is a guess about a state that ends on timers of 30 to 60 s.
- Treating every ENOENT as contention without the parent check would wait until the deadline
  on a missing parent, which today fails at once with a clear error; without the token check it
  would lose a commit whose reply was lost; without the stage check it would poll forever with
  a stage that a pruner removed.
- The wide rule of message E is judged in 6.6.

### 6.3 Changes per port

Counts are source lines added and removed, from `git show --numstat`.

| Port | Function | Change | Lines | States |
| --- | --- | --- | --- | --- |
| Python | `_try_commit_stage`, `_AcquireState`, `_handle_contention` | as above | +6 −13 | −1 field, −1 sleep site, −1 raise site |
| TypeScript | `tryCommitStageGen`, `AcquireState`, `handleContentionGen`, `acquireXflockGen` | `isPathExisting(ops, stageDir)` becomes `isStageStillStaged(ops, state)`; retry block and `throw err` become `state.renameAttempted = false; state.lastDenied = err; return { outcome: "contended", insp: null }` | +5 −13 | same |
| Rust | `try_commit_stage`, `AcquireState`, `handle_contention` | `fs.lstat(&stage_dir).is_err()` becomes `!stage_is_still_staged(state, fs)`; retry block and `Err(LockError::io(err))` become `state.rename_attempted = false; state.last_denied = Some(err); Ok(CommitOutcome::Contended(None))` | +5 −13 | same |

Status: Python only on 81e1cde is commit 8f02f47 (the one asked for). The three-language
source change exists as 24c1efd (on the diagnostic commit c4e98bc) and 3a66bee (on f5243aa)
from before the instruction not to port further; both lack the TypeScript and Rust handlers for
the new catalog fault, and the TypeScript handler of the changed fault still expects ENOENT.

### 6.4 Safety of the rule (message C, item 3)

- **Cannot publish twice.** The rule adds no rename. It only chooses what follows a rename that
  failed. Before each later attempt the code checks for its own record at `<lock>`, as before.
- **Cannot lose a stage that was published.** "Committed" is tested before "contended", with a
  listing of `<lock>` for the own token (`_reconcile_lost_rename`; TypeScript and Rust have the
  same order). If the listing is served from a stale cache and misses the own record, the next
  poll's rename fails with ENOENT because the stage moved, the stage check then says "gone",
  and `_abandon_vanished_stage` hands the token to the rollback that looks for it at `<lock>`
  (XF-PUB-05). That path existed before and is unchanged.
- **Cannot wait without a deadline.** Every branch of `_handle_contention` returns `sleep` or
  `retry_now` to the loop of `acquire_xflock`, which checks the deadline on each turn; the
  "absent" branch raises the timeout error itself. `timeout=0` gives `LockTimeoutError` on the
  first refusal, where it gave `FileNotFoundError` before.
- **If the stage really is gone**: the timestamp check fails, the stage is abandoned and a new
  one is made. Restaging repeats under the caller's deadline, with a sleep from the second time
  on (`acquire_xflock`), as before.
- **Endless loop**: none; the loop is the ordinary wait.
- **9p**: its short ENOENT goes the same way and succeeds on the next poll, about 10 ms later
  than with the immediate retry.
- **NFS lost reply**: handled by the token check, unchanged.
- **Real missing parent**: raises at once, unchanged.

How long the wait lasts with the rule depends on what keeps `<lock>` open (4.5). None of it
has run against a server.

- The cached handle of the waiter's own mount (the reading of kill-6): the acquirer's ordinary
  handling of an empty `<lock>` sends `rmdir(<lock>)`, and that call drops the mount's cached
  handle before it asks the server **[S]** (`smb2_rmdir`). I expect the wait to end there within
  one or two inspections **[A]**.
- The server's internal open of another client's parked rename (the reading of kill-1): nothing
  the waiter does ends it. The wait lasts as long as that request is parked: 7 s in kill-1
  **[M]**, at most the 35 s limit **[S]**.
- A cached handle on a mount where nobody polls: that client's timer (6.5).

### 6.5 What the rule does not solve

- The stalls (4.2, 4.3) and the throughput. A caller still waits 5 to 9 s, sometimes 35 s and
  more, for a lock that is free.
- The mixed-language failures until TypeScript and Rust have it.
- A pending delete whose handle belongs to a mount where nobody polls: the caller waits for
  that client's timer, up to about 60 s, or its own deadline.
- A pending delete held by the server's internal open of a parked rename (4.5): the caller
  waits until that request ends, 5 to 9 s or up to 35 s. The rule turns the error into that
  wait; it does not shorten it.
- A caller with `timeout=0` fails for as long as the state lasts.
- The retire rename, if it meets the same status through the destination's parent (4.1, last
  row of the table). Unproven that it does.

### 6.6 The wide rule of message E

"After any rename error: (a) own token: committed; (b) stage gone: restage; (c) lock visibly
held: wait; (d) lock absent or empty and the error is not EEXIST or ENOTEMPTY: retry until about
2 s after the first such error or the deadline, then raise."

Prototype in Python (patches 02 and 03, results in `enoent/wide-run1.txt` and
`enoent/wide-run2.txt`): the pure rule changes the source by +66 −176 and fails 35 of 389 lock
tests; a variant that keeps the prompt "not a directory" error fails 29. None of the failures
is an overlap or a lost lock. About 30 pinned outcomes change per language: a regular file or
symlink at the lock path no longer fails at once, ambiguous I/O errors no longer fail fast, and
the number of sleeps on EBUSY changes.

Answers to the four questions:

1. **Is 2 s enough for (d)?** No. The state ends on the client's 30 s cache timer (checked
   every 30 s), on a lease break, or on the server's 35 s limit **[S]**; calls of 35 to 43 s
   were measured **[M]**. With the caller's deadline as the bound, (d) for ENOENT is the narrow
   rule.
2. **A real permission error or a missing parent under the wide rule**: both would be retried
   for 2 s and then raised. Today the parent check raises at once, and a cross-user lock is
   refused with a specific message. Two seconds of silence for an error that cannot heal is a
   loss, and a grace clock is a new state.
3. **Does (b) decide on fresh information?** Only with the timestamp check, as in the narrow
   rule; an `lstat` or a listing can be answered from the cache (4.1).
4. **Retire rename and blocked worker**: the retire rename is a different question (whose
   record is it) and should not share a rule with the publish. The blocked worker is the stall,
   which no rule about errors reaches.

Verdict: the direction is right for ENOENT and that part is the narrow rule. The rest does not
hold as written; it trades five states for one clock and about 30 changed outcomes per
language. Further merges are possible one by one (for example folding `denied_while_absent`
and `smb_denied_since` into the same "refused while absent" wait), each with its tests. That
is a decision for the owner after the study, not part of this fix.

## 7. Spec, catalog and tests

- **XF-PUB-02**, sentence to add after "...such as setting its timestamp.":
  "If the commit fails with `ENOENT` while the parent of `<lock>` and `stage-<token>` are both
  in place, the rename was refused, not lost: the acquirer MUST treat the attempt as contention
  under the caller's deadline and MUST NOT report `ENOENT`."
- **`conformance/fs-policy-matrix.md`, row 1** (directory publish), sentence to add: "On the
  Linux SMB client with Samba 4.22 or later, a rename onto a `<lock>` whose removal the server
  has not finished fails with `ENOENT` (`STATUS_DELETE_PENDING`); the stage is untouched."
- **Catalog** (`conformance/faults/catalog.json`): new fault
  `publish-refused-while-server-deletes-previous-lock` (`linux_smb`, XF-PUB-01 and XF-PUB-02);
  changed text of `commit-rename-transient-enoent-revalidates-and-retries` (a lasting ENOENT
  ends in the timeout error, and a stage that only the cache still shows is restaged).
- **Client model for the unit test**: `rename(stage, <lock>)` raises ENOENT while a flag is
  set; `lstat(<lock>)` raises ENOENT (other mount) or succeeds (same mount); the stage and its
  parent are real and untouched. Clearing the flag ends the pending delete. The test asserts
  that the acquire waits and then succeeds, and that with the flag left set it ends in
  `LockTimeoutError` naming the refusal. Python:
  `test_acquire_waits_while_the_server_still_deletes_the_previous_lock` with helper
  `_leave_lock_delete_pending`, and the changed
  `test_commit_rename_transient_enoent_revalidates_and_retries`.
- **Fail before, pass after, on 81e1cde** **[M]** in my worktree: with the head's
  `locking.py` both tests fail, the first with the kill test's exact text
  (`FileNotFoundError: [Errno 2] No such file or directory: '.../stage-...' -> '...'`); with
  the rule both pass. Files: `enoent/test-before-head.txt`, `enoent/test-after-head.txt`.

## 8. Facts read in the sources

Sources are under `<scratch>/enoent/`: `samba-src/`
(4.23.6), `samba-4.19.5/`, `linux-src/` (v7.0), fetched from gitlab.com/samba-team/samba and
gitlab.com/linux-kernel/stable. File names there have `/` replaced by `_`. "Used" says whether
the fact carries a conclusion above.

### 8.1 Samba 4.23.6

| File, function, line | Fact | Used |
| --- | --- | --- |
| `source3/include/local.h:131` | `OPLOCK_BREAK_TIMEOUT 35` | 4.3 |
| `source3/smbd/smb2_negprot.c:418` | Offers `SMB2_CAP_DIRECTORY_LEASING` if the client asks and `lp_smb3_directory_leases()` | precondition |
| `source3/smbd/open.c:2609` | A lease request on a directory is ignored when the option is off ("Ignoring disabled DirectoryLease request") | leases-off arm |
| smb.conf(5) of 4.23.6 | `smb3 directory leases` yes, no, auto; default auto, which is on unless clustered. "Enabling smb3 directory leases implicitly enables strict rename" | remedy |
| `source3/smbd/smb2_setinfo.c:128`, `smbd_smb2_request_process_setinfo` | A SET_INFO that must wait is queued with `defer_time` 0: no interim response, the client just waits ("Windows never sends async interim responses if a rename triggers a lease break") | why calls block |
| `smb2_setinfo.c:403`, `smbd_smb2_setinfo_lease_break_check` | Order: destination check, destination parent check, check of the handle itself; then `smbd_do_setfilepathinfo` | 4.1 |
| `smb2_setinfo.c:574` to 720, `smbd_smb2_setinfo_rename_dst_check` and its `_done` | Only for rename. Destination missing: nothing. No overwrite: `OBJECT_NAME_COLLISION`. Else opens the destination (`state->dstfsp`, `FILE_READ_ATTRIBUTES`, `INTERNAL_OPEN_ONLY`, no lease); open error other than not-found fails the rename; waits for handle leases on it with `dstfsp` still open, and closes it only after the wait; then ACCESS_DENIED if `has_other_nonposix_opens` | 4.1, 4.5, 5 |
| `smb2_setinfo.c:785`, `smbd_smb2_setinfo_rename_dst_parent_check` | Waits for handle leases on the destination's parent (`SEC_STD_DELETE`); parent delete-pending: `DELETE_PENDING`; a delete-access open on the parent: `SHARING_VIOLATION` | 4.1 last row |
| `smb2_setinfo.c:464`, `smbd_smb2_setinfo_lease_break_fsp_check` | Returns at once unless rename or delete-on-close. For those: waits for handle leases on the object, and for a rename also below it (`recursive`) | 5, try 4 |
| `source3/smbd/smb2_oplock.c:1552` to 2018, `delay_for_handle_lease_break_*` | For each other lease with H: sends a break to remove H, then waits on the share mode record; re-checks on every change; frees the share mode lock while waiting. Comment: "This could potentially end up looping for some if a client aggressively reaquires H-leases on the file, but we have a timeout" | 4.3, 5 |
| `smb2_oplock.c:1597`, `delay_for_handle_lease_break_fn` | Which opens a rename or delete waits for. Skipped: the requester's own lease (same client GUID and lease key); entries whose access mask does not intersect the one asked; leases without H; entries of dead processes. For the others it sends a break to the lease without H. An open without any lease is never waited for | 4.5 |
| `smb2_oplock.c:1692`, `delay_for_handle_lease_break_fsp_done` | Timeout becomes ACCESS_DENIED, logged at level 0 as "share_mode_watch_recv returned NT_STATUS_IO_TIMEOUT" | 4.3 |
| `smb2_oplock.c:1799` to 1838, `delay_for_handle_lease_break_below_check` | For the rename of a directory. With `strict rename`: walks every open below it in all smbd processes (`opens_below_forall`) and breaks their handle leases. Without: only `file_find_subpath`, this process's own opens, no breaks ("This will also not do h-lease breaks") | 4.5 |
| `smb2_oplock.c:300` to 366, `lease_timeout_handler` | Level 1: "lease break timed out for file %s -- replying anyway", then `downgrade_lease(..., SMB2_LEASE_NONE)`: the whole lease is taken away, the handle stays open | 4.3, 4.5 |
| `smb2_oplock.c:194`, `get_lease_type` | The lease state of an open is read from the lease database (`leases_db_get`, current state), not from the open's own entry | context |
| `smb2_oplock.c:1305`, `contend_dirleases`; `smb2_oplock.c:1257`, `do_dirlease_break_to_none`; called from `open.c:4335`, `4343`, `5247` | Does nothing unless `lp_smb3_directory_leases()`. A change in a directory (`NOTIFY_ACTION_DIRLEASE_BREAK`, for example a new subdirectory) sends a break to none to every lease on the parent that has R or H, except the lease whose key the changing open gave as parent lease key and entries of dead processes. I did not read the full list of changes that call it | 4.5 |
| `source3/smbd/open.c:3078`, `check_and_store_share_mode` | Delete-on-close set: `DELETE_PENDING` for every open | 4.1 |
| `open.c:343`, `check_parent_access_fsp` (line 406 to 412) | `DELETE_PENDING` for creating in a delete-pending parent, only with `check parent directory delete on close` (default off) | not used |
| `close.c:1309`, `open.c:410`, `open.c:3105`, `smb2_setinfo.c:877`, `931` | The only places in the files fetched that produce `NT_STATUS_DELETE_PENDING` (close.c: for change notifications; open.c:410: the row above; open.c:3105: `check_and_store_share_mode`; smb2_setinfo.c: the destination's parent). `smb2_oplock.c`, `smb2_reply.c`, `smb2_create.c`, `files.c`, `smb2_trans2.c`, `smb2_close.c` have none | 4.1, 4.5 |
| `open.c:2383`, `delay_for_oplock`, label `grant` (line 2476 to 2548) | What an open is granted. A lease request gets what it asks, except: nothing with kernel oplocks, without R or W, or for W and WH alone; no R while byte range locks exist; no W if other opens forbid it; nothing for R without W unless `allow_level2`; and no H if another open has an oplock (`state.got_oplock`) | 4.5 |
| `open.c:1941`, `try_lease_upgrade` | A second open with a lease key the server already has: the stored state is raised only if the request is a superset of it, was granted in full, and no break is in progress. Otherwise the open joins the lease as it is | context |
| `open.c:2168`, `delay_for_oplock_fn` | An open that need not break a lease is still delayed while that lease is breaking; pure attribute opens are exempt; a second attempt is delayed by any breaking lease | 4.3 |
| `open.c:2672`, `defer_open`; `open.c:3004`, `schedule_defer_open` | A delayed open watches the share mode record and is retried on change, limit 70 s | 4.3 |
| `open.c:2929`, `open.c:3990` | Retry timers of 200 ms (SMB1 sharing violation) and 1 s (kernel oplocks, EINTR). Not our case | led nowhere |
| `open.c:5192` to 5225, `open_directory` | `FILE_DELETE_ON_CLOSE` at open sets `initial_delete_on_close` | context |
| `source3/smbd/smb2_close.c:347` to 372 | A close with `initial_delete_on_close` also waits up to 35 s for handle leases | context |
| `source3/smbd/close.c:231` to 280, `has_other_nonposix_opens` | Counts every other open of the object from any process, except stale ones and POSIX opens | 5 |
| `close.c:303`, `has_delete_opens` | Reports delete-access opens and delete pending | 4.1 |
| `source3/smbd/smb2_reply.c:1516` to 1548, `rename_internals_fsp` | Without replace and existing destination: `OBJECT_NAME_COLLISION`. Destination open in this process: ACCESS_DENIED ("Target file open"). `file_find_di_first` sees only this smbd process | 4.1 |
| `smb2_reply.c:1888` | `have_file_open_below` in the rename of a directory. Not read further | led nowhere |
| `source3/smbd/smb2_server.c:2141` to 2162, `smbd_smb2_request_pending_queue` | A request in the middle of a compound may not go async unless it is a CREATE; SET_INFO avoids that with `defer_time` 0 | context |
| `smb2_server.c:3350`, `3455` (`compound_create_err`) | After a failed CREATE the related requests of the compound fail with the same status | reading of the trace |
| `smb2_server.c:1249` to 1288, 4290 to 4307 | A break notification must be acknowledged by TCP within 6 retransmission times of 0.2 to 1 s. Looked at for the 5 to 9 s; no link found | led nowhere |
| `source3/lib/g_lock.c:1053`, `1117` | Lock waiter retries after `5 + generate_random() % 5` seconds if not woken | 4.2 |
| `source3/locking/share_mode_lock.c:935`, `3196`, `3354`, `3498` | Share mode lock is `g_lock_lock(..., G_LOCK_WRITE, 3600 s)`, synchronous | 4.2 |
| `smb2_oplock.c:800`, `oplock_timeout_handler` | The same 35 s limit for oplocks, logged at level 0 | not used |
| `source3/lib/dbwrap/dbwrap_watch.c` | Fetched, not read; it holds the wake-up logic that 4.2 asks about | open |
| `source3/smbd/smb2_create.c`, `files.c`, `smb2_trans2.c`, `globals.h`, `include/smb.h` | Fetched; searched only for the names above, nothing else used | led nowhere |

### 8.2 Samba 4.19.5

| File | Fact | Used |
| --- | --- | --- |
| `source3/smbd/smb2_setinfo.c` | No `rename_dst_check`, no `delay_for_handle_lease_break` | 4.1 |
| `source3/smbd/smb2_negprot.c:385` | Offers `SMB2_CAP_LEASING` only; no directory leasing | precondition |
| `source3/param/loadparm.c`, `smb2_server.c` | No `directory_leases` parameter and no `DIRECTORY_LEASING` anywhere in the files fetched | precondition |
| `source3/smbd/smb2_reply.c:1570` to 1598 | Same in-process "Target file open" check, then the rename. A rename onto an empty directory that another smbd has open would go through to `rename(2)` | why the old image passed **[A]** for the last sentence |

### 8.3 Linux 7.0 client (`fs/smb/client`, `fs/smb/common`)

| File, function, line | Fact | Used |
| --- | --- | --- |
| `fs/smb/common/smb2status.h` | `DELETE_PENDING` 0xC0000056, `OBJECT_NAME_NOT_FOUND` 0xC0000034, `OBJECT_PATH_NOT_FOUND` 0xC000003A: ENOENT. `ACCESS_DENIED` 0xC0000022: EACCES. `SHARING_VIOLATION` 0xC0000043: EBUSY. `OBJECT_NAME_COLLISION`: EEXIST. `DIRECTORY_NOT_EMPTY` 0xC0000101: ENOTEMPTY. `NO_MORE_FILES` 0x80000006: ENODATA | 3, 4.1 |
| `connect.c:2698` to 2709 | Directory handles are cached only if the server offers directory leasing and neither `nohandlecache` nor `dir_cache_timeout=0` is set. With Samba 4.19.5 nothing was cached | precondition |
| `misc.c:131`, `cached_dir.c:134` | Without the cache `tcon->cfids` is NULL and `open_cached_dir` returns EOPNOTSUPP | nohandlecache arm |
| `fs_context.c:1765` | Mount options `nohandlecache` and `handlecache` | remedy |
| `smb2ops.c:891`, `2862` | The share root is cached at mount (`open_cached_dir` with an empty path); `smb2_query_info_compound` also opens the cached handle of its path | context |
| `file.c` | A closed file keeps its handle for `closetimeo` (1 s here) and is closed early on a lease break or by `cifs_close_all_deferred_files`. Read in an earlier pass, not re-checked **[A]** | context |
| `cifsglob.h`, `smb2file.c`, `smb2transport.c`, `smb2maperror_test.c` | Fetched, nothing used | led nowhere |
| `cifsfs.c:120` | `dir_cache_timeout` 30 s, module parameter, writable | 4.1 |
| `cifsfs.c:161` | Writing to module parameter `drop_dir_cache` drops all cached directories | possible tool |
| `cached_dir.c:26`, `find_or_create_cached_dir` | Lookup by path string. An entry that is being opened or dropped gives "not cached" for that call | context |
| `cached_dir.c:134`, `open_cached_dir` | Sends CREATE (read data, read attributes) with a new lease key chosen by the client, plus QUERY_INFO. Asks with `SMB2_OPLOCK_LEVEL_II` (line 151 and 175). Keeps the handle if the lease has at least read caching; a hit renews `last_access_time` | 4.1, 4.5 |
| `smb2ops.c:4204` to 4214, `map_oplock_to_lease` | `LEVEL_II` becomes a lease request for read and handle caching; `EXCLUSIVE` read and write; `BATCH` all three | 4.5 |
| `cached_dir.c:661`, `cached_dir_lease_break` | On a break: unlist, queue a close. No acknowledgement | 4.3 |
| `cached_dir.c:758`, `cfids_laundromat_worker` | Every `dir_cache_timeout` seconds closes entries unused for that long | 4.1 |
| `cached_dir.c:474`, `drop_cached_dir_by_name` | Called by `smb2_rmdir` (`smb2inode.c:1176`), `smb2_rename_path` for the source (`smb2inode.c:1338`), `cifs_rename2` for a replaced directory (`inode.c:2630`), and `smb2inode.c:1621` | 4.1, 6.4 |
| `readdir.c:1084` to 1224, `cifs_readdir` | Opens the cached handle; serves a complete cached listing without a request; otherwise drops its reference, opens an ordinary search handle, and opens the cached handle again to fill the cache | 4.1, 5 |
| `inode.c:2685`, `cifs_dentry_needs_reval` | No revalidation if: the inode is marked delete pending; it has a read lease; or the parent is cached and the child's attributes are newer than that. Only then `acdirmax` and `acregmax` | 4.1 |
| `dir.c:846`, `cifs_d_revalidate` | A negative entry stays valid while the parent's listing is fully cached; otherwise it is dropped for create and rename targets and after 1 s | 4.1 context |
| `dir.c:735`, `cifs_lookup` | The same shortcut at lookup, only with `nocase` | not used |
| `smb2inode.c:950`, `smb2_query_path_info` | Uses the cached handle only for the share root; other paths send CREATE(read attributes) + QUERY_INFO + CLOSE | 4.1 |
| `smb2inode.c:461`, `case SMB2_OP_RENAME` | `ReplaceIfExists = 1` | 4.1 |
| `smb2inode.c:1170`, `smb2_rmdir` | Drops the own cached handle, then CREATE(DELETE) + SET_INFO(disposition) + CLOSE | 4.1, 6.4 |
| `smb2inode.c:1185`, `smb2_unlink` | CREATE with `CREATE_DELETE_ON_CLOSE` + CLOSE | context |
| `inode.c:2494`, `cifs_rename2` | EACCES: up to 3 more tries after `cifs_close_all_deferred_files`. Target known and EACCES or EEXIST: `cifs_rmdir(target)`, and EEXIST or ENOTEMPTY from that replaces the error; else rename again. After a successful rename over a directory: marks the old inode delete pending | 5 |
| `inode.c:2332`, `cifs_rmdir` | On success marks the inode delete pending and clears its link count | context |
| `inode.c:1788`, `1932`, `2033`; `smb2inode.c:1605` to 1612 | Unlink of a busy file renames it to `.__smb%04X` in the same directory and deletes it on close (`rename_pending_delete`) | 5 |
| `transport.c:1027` to 1045, `compound_send_recv`; `smb2maperror.c:84` | The answers of a compound are checked in order, stopping at the first error; `smb3_cmd_err` is emitted there | reading of the trace |
| `smb2misc.c:600`, `smb2_is_valid_lease_break` | Looks for an open file with the lease, a pending open, then a cached directory; otherwise traces `smb3_lease_not_found` and the caller logs "No task to wake" (`connect.c:1403`) | 4.3 |
| `transport.c:640`, `wait_for_response` | Waits without a time limit, killable | why calls block |
| `smb2pdu.c`, `__SMB2_close` | An interrupted close is retried by a worker (`smb2_handle_cancelled_close`) | context |
| `trace.h` | Events `smb3_cmd_err`, `smb3_slow_rsp` (only with `CONFIG_CIFS_STATS2`), `smb3_lease_break_enter`, `smb3_lease_not_found` | diagnostics |
| `cifs_debug.c` | `/proc/fs/cifs/open_dirs` lists cached directories; `/proc/fs/cifs/Stats` has per-command times with STATS2 | diagnostics |

## 9. Diagnostics, CI and time limits

**Permanent diagnostics (brief item 5), in commit c4e98bc, already on the PR branch as
7534136.** Each worker of the harness records its last 40 file system calls; a call of 1 s or
more is printed at once (`slow-call: time pid seconds call name outcome`), and an `X` line
carries the last calls. That alone showed the cause here: `lstat` ok and rename ENOENT side by
side. Cost: the class `_RecentCalls`, 16 lines in `devtools/verify_network_fs.py`. The server now logs at
level 1 and prints its version and the effective `smb3 directory leases`.

**CI for the limit (message F).** Not prepared as a patch; proposal:

- The gating job `smb-loopback` sets `SMB_DIR_LEASES: "no"` in the `env` of its two test steps
  ("Test SMB 3.0 ... (Python)" gets an `env:` block with that line; the mixed step gets the line
  next to `XFLOCK_IMPL: mixed`). `loopback.sh` reads it since 7534136 and prints the effective
  value. `SMB_MOUNT_OPTS: nohandlecache` would do instead; the server setting is the one I would
  gate on, because it leaves almost no lease breaks at all (7 to 14 per kill test against 975 to
  1480 with `nohandlecache`) **[M]**.
- The job `smb-directory-leases` showed the default and both remedies and passed whatever they
  gave. The coordinator removed it from the branch in faec4c2; `loopback.sh smb compare` is
  still there (state of 35d8dcd) and can be run by hand, and `smb usage` reuses its parts. At
  35d8dcd the gating job sets neither `SMB_DIR_LEASES` nor `SMB_MOUNT_OPTS`, so it still runs
  on the defaults.
- `docs/network-fs-qa.md` and the notes get the limit: Samba 4.22 or later with the Linux
  client and default settings makes a contended lock slow (stalls of 5 to 9 s, sometimes 35 s
  and more) and, until the rule ships, can raise a false "No such file or directory"; set
  `smb3 directory leases = no` on the server or mount with `nohandlecache`.

**Time limits (brief item 6).** The first failure, "a worker still blocked after 10 s", was a
stall of the kinds in 4.2 and 4.3: workers wait 5 to 9 s routinely and up to 43 s **[M]**.
The limits of f5243aa (45 s for the kill test on SMB) are large enough for the 35 s timer plus
one 5 to 9 s retry, and the run confirms a stop of 39.7 s; the longest single call was 43 s,
so 45 s has almost no margin. The 15 s limit of
`_release_driver_hold` is not, as job 160140927213 showed. With directory leases off in the
gating job the stops were about 0.1 s **[M]**, so the limits there can return to short values
and a real hang shows again. Keep the long limits only in the job that shows the default.

## 10. Urgency (brief item 7)

- Safety: none of this breaks mutual exclusion.
- Merge of #8 to #13: not a correctness reason to hold them. In practice the SMB job fails in 8
  of the 9 runs I have on the new image, so they cannot go green until the gating job sets the
  option. That is a one-line workflow change with the documentation sentence.
- First release: hold it for two things. The limit must be documented, because a user of a
  current Samba with default settings gets a lock that is slower by a factor of about 20 to 100
  **[M]** (overlap test 92 s against 2 s; 13 to 44 holds against 977 to 1528). And the false ENOENT needs the rule or what the study puts in its place, in all
  three languages, because the answer also comes with leases off (4 to 24 times per kill test)
  and only the length of each episode keeps the present three retries sufficient.

## 11. Open points

1. Where smbd loses the wake-up that costs 5 to 9 s (4.2).
2. Which handle keeps `<lock>` delete-pending in a given failure (4.1, link 5). Section 4.5
   gives a reading for kill-1 (the server's internal open of a parked rename) and for kill-6 (a
   client handle whose lease timed out); both are inferred from times, not seen. Kill-3 is not
   analysed. And the observation in 4.5 that I cannot explain stands: `lstat` and `listdir` of
   `<lock>` succeed on the failing worker's mount between the refused renames.
3. Why some lease breaks are not matched and the handle then stays for 35 s (4.3).
4. Whether the retire rename meets `DELETE_PENDING` through `.locktmp` (4.1).
5. Which SMB command is slow on the wire: `smb3_slow_rsp` gave nothing.
6. The comparison ran once. The 5 to 9 s pattern is also in job 160156390668.
7. Whether tries 2 and 3 of section 5 shorten the pending deletes with default settings.
8. The Ubuntu kernel may differ from `v7.0` in the files read.
9. The rule ran against a real server only inside the variant of section 13 (one run); the
   Python tests model the client.
10. Whether the problems show in ordinary use (one mount, light load) or only under the kill and
    overlap tests: one run of section 13 says only under heavy contention on two mounts and
    after a killed holder. One run of 40 s per workload is not a rate.

## 12. What I ran, and where things are

Worktree `<scratch>/E1` (mine, now detached at 6b5e0f3).
All commits are local; the earlier ones are no longer ancestors of its HEAD and are also kept
as patch files.

| Commit | Base | Content |
| --- | --- | --- |
| 6b5e0f3 | 515f9c9 | V4 of section 14: the sidecar stays in the ordinary cycle (+3 −4) |
| 515f9c9 | 8e977d7 | V3 of section 14: a release that does not list `<lock>` (+66 −33) |
| 8e977d7 | 60198d8 | V2 of section 14: no look at the first contention, one rule for a refused publish (+53 −53) |
| 60198d8 | 974efb3 | corrected variant patch file of the usage job (+7 −4); the same change as 376359a on 5a3bcef |
| 5a3bcef | 35d8dcd | the usage diagnostic of section 13 (+509 −2); on the PR branch as 319c085 |
| 7b64388 | 35d8dcd | the variant that the diagnostic measures, corrected: `python/src/xflock/locking.py` +31 −17 |
| 30f7a4c | 35d8dcd | first version of that variant, with the fault described in section 13; superseded |
| 8f02f47 | 81e1cde | the rule in Python, tests, catalog (+145 −23) |
| c4e98bc | 81e1cde | `loopback.sh smb compare`, harness call trace, workflow job, QA sentence (+195 −8); cherry-picked by the coordinator as 7534136 |
| 24c1efd | c4e98bc | the rule in three languages, tests, catalog |
| 3a66bee | f5243aa | the same on the brief's base |

Patches in `<scratch>/enoent/patches/`: `10-smb-compare-diagnostic.patch`,
`11-narrow-enoent-rule-on-81e1cde.patch` (three languages), `12-python-only-enoent-rule-on-81e1cde.patch`,
`02-...` and `03-...` (wide rule prototypes), `01-...` (rule on f5243aa),
`20-smb-usage-diagnostic-on-35d8dcd.patch` (5a3bcef and 376359a),
`21-variant-rename-poll-on-35d8dcd.patch` (7b64388), and as patches of `python/src/xflock`
against 974efb3: `30-v2-no-first-look.patch`, `31-v3-release-without-listing.patch`,
`32-v4-sidecar-stays.patch` (the steps alone: `31-v3-step-over-v2.patch`,
`32-v4-step-over-v3.patch`).

Checks, all in E1:

| Check | Result |
| --- | --- |
| Two rule tests on the head's source | 2 failed, with the kill test's error text |
| Same with the rule (8f02f47) | 2 passed |
| `devtools/lint.py --check` on 8f02f47 and c4e98bc | passed, 0 errors |
| `pytest python/tests` on 8f02f47 | 634 passed, 8 skipped |
| `make python-check` on 24c1efd | 634 passed, 8 skipped, lint passed |
| `devtools/check_spec_coverage.py` | OK, 45 of 45, 114 faults |
| `devtools/check_test_mapping.py` | fails: TypeScript and Rust have no handler for the new fault (expected) |
| Rust `cargo test --lib` on 24c1efd | 102 passed, 1 failed (`tier3_every_catalog_fault_is_handled`, expected) |
| TypeScript `tsc --noEmit`, `vitest run` on 24c1efd | tsc clean; 287 passed, 4 failed (3 missing handler, 1 expects ENOENT; expected) |
| `python/tests/test_docs_and_workflows.py` with the new job | 64 passed |
| Dry run of `smb compare` with stand-ins for smbd, mount and the harness | all three arms and the table, exit 0 |
| CI run 51804907873 | diagnostic job passed and gave section 3; regular SMB job failed with the ENOENT |

Not done: TypeScript and Rust fault handlers (stopped on instruction); the CI and documentation
change of section 9; any change to the spec files.

## 13. The usage diagnostic (added on the coordinator's request)

Question: are the SMB problems remote corner cases, or do they show in ordinary use?
Commit 5a3bcef adds the job `smb-ordinary-use` and `devtools/netfs/loopback.sh smb usage`. On
Samba defaults with two cifs mounts it runs five workloads of 40 s, Python only, each for two
source trees and each with a server and mounts of its own:

| Workload | Processes | Pause between uses | Hold | Poll |
| --- | --- | --- | --- | --- |
| a | 1 on one mount | up to 20 ms | 10 ms | default 50 ms |
| b | 4 on one mount | up to 0.3 s | 20 ms | default |
| c | 2 on each of two mounts | up to 1.9 s (about one use a second) | 50 ms | default |
| d | 2 on each of two mounts | up to 6 ms | 4 ms | 10 ms, as the overlap test |
| e | as c, one process killed and replaced every 5 s | as c | 50 ms | default |

The two trees: the branch head, and the head with `devtools/netfs/usage-variant.patch`
(commit 7b64388). The variant has the rule of section 6 with one reordering and one addition:

- After ENOENT the stage is asked first (`_stage_is_still_staged`). If it is in place, the
  attempt is contention; the parent and `<lock>` are looked at only if the stage is gone. The
  outcomes are those of 6.1; a poll during a pending delete costs the rename and two
  timestamp changes instead of two listings and several `lstat`.
- A waiter inspects `<lock>` at the first contention of an acquire, then at most once a second,
  and at the deadline. Between two looks a refused rename only leads to the poll sleep.
  Exception: while a refusal "denied while absent" is being timed (`smb_denied_since`, Linux
  SMB), every poll inspects, as at the head.

Unchanged in this variant: the inspections that the commit step does itself after EACCES,
EPERM, EBUSY, EIO or ENOTDIR, at every such poll; and everything a holder does.

**A fault in the first version of the variant (30f7a4c), which is the patch file in 319c085 on
the PR branch [M].** A rename refused with EACCES while `<lock>` looks absent starts a time of
2 s; only an inspection that finds the lock ends it, and a second such refusal after 2 s raises
`PermissionError` "cannot publish lock". The first version skipped those inspections. In a
scripted check (local disk made to look like SMB, another process holding the lock, one such
refusal every 0.7 s, timeout 4 s) the head ends in `LockTimeoutError` after 4.00 s, the first
version in `PermissionError` after 2.12 s, the corrected one in `LockTimeoutError` after 4.00 s.
`smb_denied_since` is the only field of `_AcquireState` that is read on a path the variant does
not skip and reset only on a path it skips. Script:
`<scratch>/enoent/usage/check_denied_clock.py`.
The run below used the first version and has `errors=[]` in all ten rows, so the fault did not
show in it.

The same 2 s time exists at the head and can run out there too, without any skipped
inspection: two refusals "EACCES while absent" more than 2 s apart with only "absent"
inspections between them raise the permission error, and a pending delete of 5 to 43 s seen
from the other mount gives exactly such inspections **[A]**. None of the job logs I have
contains "cannot publish lock" **[M]**. V2 of section 14 removes that time.

Per run the job prints: acquires; errors by type; time to acquire and to release as
median/99th percentile/worst; overlaps; kills; file system calls by name and outcome; each call
of a second or more; the client's failed SMB commands and lease breaks; the server's lease
break timeouts. It is red only for overlaps, a crashed worker or a missing result.

Checked without a server **[M]**: lint and the workflow tests pass; all workloads run for both
trees on a local directory with no overlap and no error; the full pipeline runs with
stand-ins for the server and the mounts. On the variant the Python suite gives 631 passed,
8 skipped, 2 failed; both failures pin what the variant changes on purpose (ENOENT after four
attempts; a read of the record at every poll off SMB). A waiter of the variant takes over the
lock of a killed holder 0.53 s after the kill on a local disk, the head after 0.03 s.

**The run: job 160180873496 at 319c085, kernel 7.0.0-1024-azure, Samba 4.23.6, defaults [M].**
Log: `<scratch>/smb-study/logs/usage-160180873496.log`,
cleaned copy `<scratch>/enoent/usage/usage-run1.txt`.
No run had an error of any type or an overlap.

| Workload | Tree | Acquires | Acquire ms (median/p99/worst) | Release ms | Calls of 1 s or more (worst) | Lease breaks (unmatched) | Listings |
| --- | --- | --- | --- | --- | --- | --- | --- |
| a | head | 1211 | 5.3/22.9/128.2 | 6.9/8.1/151.2 | 0 | 2422 (0) | 1211 |
| a | variant | 1240 | 5.2/5.8/9.3 | 6.8/7.7/10.3 | 0 | 2480 (0) | 1240 |
| b | head | 748 | 5.9/232.6/298.0 | 6.8/10.4/13.5 | 0 | 1600 (0) | 1202 |
| b | variant | 740 | 5.9/243.4/433.3 | 6.7/10.2/14.1 | 0 | 1555 (0) | 1037 |
| c | head | 165 | 5.8/146.4/198.8 | 7.3/9.4/9.4 | 0 | 360 (0) | 203 |
| c | variant | 165 | 5.8/133.7/134.0 | 7.2/8.1/8.3 | 0 | 344 (0) | 187 |
| d | head | 70 | 22.8/16078.6/16078.6 | 9.5/9014.3/9014.3 | 24 (9.0 s) | 310 (10) | 274 |
| d | variant | 200 | 23.2/9072.0/25076.8 | 8.3/8012.5/9004.9 | 23 (9.0 s) | 600 (6) | 418 |
| e | head | 95 | 5.9/9147.6/9147.6 | 7.2/9.4/9.4 | 8 (9.0 s) | 281 (0) | 168 |
| e | variant | 157 | 6.0/117.5/149.7 | 7.4/9.6/11.2 | 0 | 333 (1) | 178 |

Readings:

- Ordinary use shows no stall and no error in this run: one process, four processes on one
  mount, and four processes on two mounts at 20 % load (a, b, c). The worst acquire there is
  0.43 s, and that is waiting for the holder.
- The stalls of 5 to 9 s need heavy contention on two mounts (d, both trees) or a killed
  process (e, head). In d all four processes are stuck in the same seconds, one stall after
  the other, for the whole run; the head got 70 holds in 40 s.
- The two rows of e are not the same experiment: of the 7 kills, 2 hit a holder in the head's
  run and none in the variant's (`killed_holding`). The 8 slow calls of the head may come from
  that and not from the code.
- The variant did not remove the stalls in d (23 slow calls against 24). It got about three
  times the holds, with a worst acquire of 25 s.
- The false ENOENT was rare: `cmd=17 0xc0000056` twice in d for the head, once seen by Python
  in d and once in e, each absorbed by the three retries. One run of 40 s per cell.
- With one process on one mount there are still 2 lease breaks per hold, all matched: the
  client's own leases, broken by its own next operation (section 5).

How I would read the result:

- Workloads a and b have one mount. If they already show calls of 5 to 9 s or errors, the
  problems do not need two clients and are not remote corner cases.
- Workload c is the ordinary shared case. Stalls or errors there at 20 % load decide the
  question the owner asked.
- The variant should remove the `FileNotFoundError` in every workload. If the variant still
  shows it, the rule is wrong or the client reports ENOENT in a way I have not seen.
- If the variant's waits and lease breaks in d and e are not clearly below the head's, then
  listing `<lock>` while waiting is not what costs the time, and the cause is in what every
  cycle does (section 5): the next thing to try is there, not in the waiter.
- Workload a should show the same lease breaks for both trees, because the variant changes
  nothing in an uncontended cycle. That is the control.

One run of 40 s per cell is a small sample: the stalls come in bursts, so only large
differences count.
