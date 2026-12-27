---
type: is
id: is-01maq7y4xkgpm2mv28gkfhj3gd
title: "Study: false ENOENT and stalls of the publish rename on SMB (1: facts and causes)"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
review: null
created_at: 2026-12-25T18:38:13.427Z
updated_at: 2026-12-27T16:39:27.466Z
closed_at: 2026-12-27T16:39:27.466Z
close_reason: "Completed on 2026-12-25; v0.1 filesystem-scope decisions landed in PR #16 (ec37fc0), PR #17 (0e3fe92), and the v0.1 release docs refresh (xf-v60c). Post-v0.1 follow-ups remain tracked under xf-kw0u (xf-qk1x, xf-xdi3, xf-vhii)."
resolution: null
duplicate_of: null
---
Record of a study, kept here because its files lived only in a temporary work folder (`<scratch>`). It is evidence, not a rule: the specification, the code and xf-1ton decide where they differ.

The last edits of this text were not reviewed: its agent stopped on a usage limit. Sections 5 and 6 led to the rule in xf-ntc6.

# Publish rename ENOENT and stalls on SMB: decision and facts

Written 2026-12-25 for the coordinator and for the SMB study that follows.
Each claim carries one of three marks:

- **[M]** measured in CI run 51804907873 (job 160156390793, head 7534136) or in a named job log,
- **[S]** read in a source file, cited with file, function and version,
- **[A]** assumed or inferred; not checked.

Versions: server Samba 4.23.6 (`2:4.23.6+dfsg-1ubuntu2.8`, tag `samba-4.23.6`), earlier image
Samba 4.19.5 (tag `samba-4.19.5`); client Linux 7.0 (`7.0.0-1024-azure`, sources read at tag
`v7.0`, so the Ubuntu kernel may differ in detail **[A]**).
Mount options of the tests: `vers=3.0,cache=strict,actimeo=1,closetimeo=1,soft,nounix,serverino`,
second mount with `nosharesock`.

## 1. Summary

1. There are three separate effects, and all three need Samba 4.22 or later with its default
   `smb3 directory leases = auto` together with the Linux client's directory handle cache to
   become visible. With either `smb3 directory leases = no` on the server or `nohandlecache` on
   the client, one CI run showed none of them: 12 of 12 kill tests passed with 977 to 1528 holds
   and no call slower than 1 s, against 3 of 6 failed, 13 to 44 holds and 137 slow calls with the
   defaults **[M]**. That is one run; it has not been repeated.
2. **False ENOENT** (the reported failure). Samba 4.22+ opens the destination of a rename before
   it renames. While another handle keeps a removed `<lock>` open, that open answers
   `STATUS_DELETE_PENDING`, Linux reports ENOENT, and the stage is untouched **[S]**. The trace
   shows this status on the rename in every arm **[M]**. It exists without directory leases too
   (4 to 24 times per kill test), only short enough there that three retries hide it **[M]**.
3. **Stalls of 5 to 9 s.** 114 of the 137 slow calls took 5, 6, 7, 8 or 9 whole seconds **[M]**.
   That is the retry timer of Samba's cross-process lock, `5 + generate_random() % 5` seconds in
   `g_lock.c` **[S]**. A waiter for a share mode lock inside smbd was not woken and retried on its
   timer. Why the wake-up is lost is not established **[A]**.
4. **Stalls of 35 s and more.** `OPLOCK_BREAK_TIMEOUT` is 35 s **[S]**. The server logged 2 lease
   breaks that timed out and 3 requests that gave up waiting, and the client reported 7 lease
   breaks it could not match **[M]**.
5. No safety risk was seen: `overlaps=0` in every run. The effects are a spurious error and lost
   time.
6. The rename rule (section 6) fixes effect 2 only. It is on 81e1cde in Python as commit 8f02f47
   in my worktree, not ported further, as instructed.
7. xflock provokes the lease traffic by what it does on every poll (section 5). The cheapest
   honest answer is a documented limit with the server or mount setting as the remedy; the study
   should weigh the protocol changes listed there.
8. A CI job that measures ordinary use, for the branch head and for a variant whose waiters do
   not list `<lock>` at every poll, is on the PR branch as 319c085 and ran once (section 13):
   no error of any type in ten runs of 40 s; no call of 1 s or more with one mount or at light
   load on two mounts; stalls of 5 to 9 s only under heavy contention on two mounts, and after
   a holder was killed.

## 2. What failed

| Head | Job | Result | Source |
| --- | --- | --- | --- |
| e4330f3 | (first report) | kill test: a worker still blocked after 10 s | `work/smb-fail.log` |
| f5243aa | (brief) | kill test: `FileNotFoundError` on the publish rename | `work/smb-fail2.log` |
| 1a28128 | 160111913867 | same ENOENT | `work/smb-fail3.log` |
| d94152b | 160124984088 | passed, kill tests with 38 and 13 holds | `work/smb-d941.log` |
| b5f6a9b | 160128916522 | same ENOENT, holds=17, stop_ms=13006 | `work/smb-fail4.log` |
| (fifth) | | same ENOENT, holds=18, oracle 86.7 s for 160 holds | `work/smb-fail5.log` |
| 5357677 | 160140927213 | mixed oracle: `driver did not reply within 15.00s` | `work/smb-fail6.log` |
| 81e1cde | 160145606216 | mixed kill test: driver `parent_not_found` (the same ENOENT) | `enoent/logs/job-160145606216.log` |
| 7534136 | 160156390668 | mixed kill test: Rust driver `No such file or directory (os error 2)` | `enoent/logs/job-160156390668.log` |

All nine are on the new image. Of the SMB jobs I have logs for on that image, 8 failed and 1
passed; 6 failures are the ENOENT **[M]**. On the old image (Samba 4.19.5) none of the 42
two-mount kill tests in the job logs I fetched (`enoent/logs/`) failed this way **[M]**. The image changed in commit 6073a8f (`ubuntu-24.04`
to `ubuntu-26.04`). The publish path did not change between d94152b (pass) and b5f6a9b (fail).
The failure is a matter of chance: with the defaults 3 of 6 kill tests failed in one run
(section 3), and a job runs two of them on two mounts, so a job passes now and then.

Regression check asked in message A: the helpers of e4330f3 and f5243aa behave the same in my
comparison (`enoent/f1cmp/`), so neither the F1 commits nor the change of the kill-test time
limits causes the error. The longer time limits uncover it only in the sense that a run that
used to stop at "worker still blocked" now goes on to the ENOENT.

In job 160140927213 the leaked handle that an earlier step makes on purpose cannot matter for
the mixed oracle: smbd was restarted (second "smbd version ... started" at 14:38:01) and the
mounts are new **[M]**.

## 3. The comparison run

`devtools/netfs/loopback.sh smb compare` (commit c4e98bc in my worktree, 7534136 on the PR
branch) starts smbd and the mounts three times and runs the two-mount overlap test (160 holds)
and six two-mount kill tests in each arm. Cleaned log:
`<scratch>/enoent/compare-run1.txt`; per-test trace counts:
`<scratch>/enoent/compare-run1-traces.txt`.

| Arm | Overlap test | Kill tests: holds | Failed | stop_ms | Calls of 1 s or more |
| --- | --- | --- | --- | --- | --- |
| default (`smb3 directory leases = Auto`) | 92 s | 31, 13, 26, 30, 44, 22 | 3 of 6 (ENOENT) | 114 to 39656 | 137 |
| `smb3 directory leases = no` | 2 s | 1203 to 1528 | 0 of 6 | 100 to 113 | 0 |
| client `nohandlecache` | 2 s | 977 to 1523 | 0 of 6 | 97 to 991 | 0 |

Client trace, failed commands per test (`cmd` 5 CREATE, 6 CLOSE, 14 QUERY_DIRECTORY, 17
SET_INFO, 18 OPLOCK_BREAK) **[M]**:

| Test | Lease breaks (unmatched) | `cmd=17 0xc0000056` DELETE_PENDING | `cmd=5 0xc0000056` | `cmd=17 0xc0000022` ACCESS_DENIED | `cmd=17 0xc0000101` NOT_EMPTY |
| --- | --- | --- | --- | --- | --- |
| default oracle | 710 (3) | 0 | 14 | 106 | 1716 |
| default kill-1 FAIL | 336 (1) | 98 | 96 | 78 | 596 |
| default kill-2 pass | 173 (1) | 0 | 0 | 46 | 242 |
| default kill-3 FAIL | 333 (0) | 96 | 83 | 94 | 574 |
| default kill-4 pass | 291 (1) | 6 | 8 | 108 | 498 |
| default kill-5 pass | 357 (0) | 2 | 7 | 68 | 724 |
| default kill-6 FAIL | 254 (1) | 56 | 59 | 36 | 396 |
| leases-off kill-1..6 | 7 to 14 (0) | 4 to 24 | 4 to 16 | 4542 to 5418 | 28086 to 29184 |
| nohandlecache kill-1..6 | 975 to 1480 (0) | 8 to 20 | 5 to 14 | 1980 to 2326 | 28148 to 29334 |

Readings:

- A traced failure of `cmd=17` means that the CREATE before it in the same compound was
  answered without error: the client checks the answers of a compound in order and stops at the
  first failed one (`compound_send_recv`, `fs/smb/client/transport.c:1027` to 1045; the event is
  emitted from `map_smb2_to_linux_error`, `smb2maperror.c:84`) **[S]**. So in each
  `cmd=17 status=0xc0000056` the source was opened and the SET_INFO was refused **[M]**.
  The label "after a failed open" of my report script can therefore never appear; it should be
  removed from `smb_client_trace_report`.
- The three failed tests have 56 to 98 such answers in 22 to 31 holds; the passing default tests
  have 0 to 6 **[M]**.
- With leases off or `nohandlecache` the answer still comes, about once per 100 holds, and the
  tests pass: the present code retries three times within about 20 ms, and each episode is
  shorter than that **[M]** for the counts, **[A]** for the duration.
- The number of NOT_EMPTY answers in the overlap test is the same in all arms (1646 to 1716), so
  the work done is the same; the default arm only loses time **[M]**.
- The two remedies are not the same on the wire. With `nohandlecache` the server still breaks
  about one lease per hold (975 to 1480 per kill test), all matched by the client and without a
  stall; with the server setting 7 to 14 **[M]**. My reading **[A]**: with directory leases on,
  a rename of the stage also breaks the handle lease of the record file inside it, which the
  same client still holds for `closetimeo`.
- No `smb3_slow_rsp` event appeared in any arm, also not for the calls of 35 s. Either the
  kernel is built without `CONFIG_CIFS_STATS2` or the event could not be enabled; the script
  does not say which. So the run does not show which SMB command was slow on the wire **[M]**.

Slow calls in the default arm, rounded to seconds **[M]**:
1 s: 4, 2 s: 8, 3 s: 2, 5 s: 26, 6 s: 13, 7 s: 29, 8 s: 40, 9 s: 6, 20 s: 1, 25 s: 1, 31 s: 1,
35 s: 3, 38 s: 1, 43 s: 2.
Calls that began together end together, on both mounts, and the common durations are exact
whole seconds (5.0, 8.0, 8.0, 6.0, ...) **[M]**.
Every kind of call is in the list: `rename`, `rmdir`, `listdir`, `mkdir`, `utime`, `open`,
`fsync`.

Server log at level 1, default arm **[M]**:

```
3  delay_for_handle_lease_break_fsp_done: share_mode_watch_recv returned NT_STATUS_IO_TIMEOUT
1  lease break timed out for file compare-default-3128/xflock-sigkill-a1b265ff97.lock -- replying anyway
1  lease break timed out for file compare-default-3128/.xflock-sigkill-2b94076956.lock.locktmp/.__smb0001 -- replying anyway
```

The other two arms have no such line **[M]**.

Last calls of the first failing worker (default kill-1, pid 3352, mount `smba`), repeated three
times before it gave up **[M]**:

```
rename stage-... ENOENT 0.0
lstat .locktmp ok; utime .locktmp ok; utime <parent> ok; listdir <parent> ok; utime <parent> ok; listdir <parent> ok
lstat <lock> ok 0.0
listdir <lock> ok 0.001
lstat <lock> ok 0.0
rename stage-... ENOENT 0.0
```

On the same mount, in the same millisecond, `lstat(<lock>)` and `listdir(<lock>)` succeed and
`rename(stage, <lock>)` says ENOENT. Only the rename reached the server's check; the other two
were answered by the client (section 4.1).

What would have refuted the two hypotheses, and did not happen: the three arms equally slow
(then directory leases are not what costs the time); the ENOENT failure in an arm without
cached directory handles (then the cache is not what makes it last); a failing run without
`cmd=17 status=0xc0000056`, or with `cmd=5 status=0xc0000034` in its place (then the stage or
its path was missing, or the error was made in the client).

In default kill-4, two processes renamed the same record `owner-....json` and both got ENOENT
after 35.0 s, and a `listdir(<lock>)` took 35.0 s **[M]**. So the retire rename can meet the
same answers, and a listing can wait for a lease break.

## 4. Causes

### 4.1 False ENOENT

Chain, with what supports each link:

1. The Linux client sends a rename as CREATE(source, DELETE) + SET_INFO(FileRenameInformation,
   `ReplaceIfExists = 1`) + CLOSE **[S]** `fs/smb/client/smb2inode.c`, `smb2_compound_op`,
   `case SMB2_OP_RENAME` (line 461 to 467).
2. Samba 4.23.6 runs `smbd_smb2_setinfo_lease_break_check` before every rename. Its first step,
   `smbd_smb2_setinfo_rename_dst_check` (`source3/smbd/smb2_setinfo.c:574`), opens the
   destination if it exists (`SMB_VFS_CREATE_FILE`, `FILE_OPEN`, `FILE_READ_ATTRIBUTES`,
   `INTERNAL_OPEN_ONLY`). If that open fails with anything but `OBJECT_NAME_NOT_FOUND`, the
   rename fails with that status **[S]**.
3. Any open of an object with delete-on-close set answers `NT_STATUS_DELETE_PENDING` **[S]**
   `source3/smbd/open.c:3078`, `check_and_store_share_mode` (line 3103 to 3106), reached from
   `open_directory` through `open_ntcreate_lock_add_entry`.
4. Linux maps `STATUS_DELETE_PENDING` (0xC0000056) to `-ENOENT` **[S]**
   `fs/smb/common/smb2status.h:319`. `cifs_rename2` passes an ENOENT from the rename on
   unchanged **[S]** `fs/smb/client/inode.c:2494`.
5. A directory is delete-pending from the holder's `rmdir` until the last handle on it closes
   **[S]** (`smb2_rmdir` sends CREATE(DELETE) + SET_INFO(disposition) + CLOSE,
   `fs/smb/client/smb2inode.c:1170`). The handles that keep it open are the other clients'
   cached directory handles, a listing in flight, or the server's own internal open of a parked
   rename **[A]** for which one it was in a given failure.
6. Samba 4.19.5 has no such destination open: its `smb2_setinfo.c` has no
   `rename_dst_check` and no `delay_for_handle_lease_break` (0 matches) **[S]**. It answered
   "Target file open" with ACCESS_DENIED for an open by the same smbd, and otherwise went on to
   the rename **[S]** `source3/smbd/smb2_reply.c`, `rename_internals_fsp` (4.19.5 line 1590 to
   1598).

Why it lasts with directory leases, and why the client does not see it:

- After a listing the client keeps the directory open with a lease for 30 s after its last use
  (`dir_cache_timeout`), and every use renews it **[S]** `fs/smb/client/cached_dir.c`,
  `open_cached_dir` and `cfids_laundromat_worker`.
- While the parent directory is cached, the client does not revalidate a child whose attributes
  it fetched after that: `cifs_dentry_needs_reval` returns false **[S]**
  `fs/smb/client/inode.c:2685` (line 2704 to 2709). `actimeo=1` does not limit this.
  xflock's cache refresh lists the parent (`_drop_stale_dir_cache`), which creates exactly that
  cached handle. So `lstat(<lock>)` keeps saying "exists" **[M]** for the result, **[S]** for
  the reason.
- A listing of a directory whose content is cached is served from the cache without a request
  **[S]** `fs/smb/client/readdir.c`, `cifs_readdir` (line 1084 to 1112).
- The server breaks a lease when the directory's content changes or when a rename or delete
  needs the handle (section 8). A directory that is merely delete-pending changes nothing in
  its parent, so nothing tells the client **[A]**.

What ends the state **[S]** for the mechanisms, **[A]** that these are all:
the client's own `rmdir(<lock>)` or `rename` of it drops its cached handle first
(`drop_cached_dir_by_name` in `smb2_rmdir` and `smb2_rename_path`); a lease break that the
client matches; the laundromat, 30 s after the last use, checked every 30 s, which never comes
while a process on that mount keeps listing `<lock>` (4.5); the end of the parked rename whose
internal open holds the directory (4.5), at the latest the server's 35 s limit.

Ranking of the candidates I started with:

| Candidate | Verdict | Why |
| --- | --- | --- |
| Destination delete-pending, rename refused | **Cause, high confidence** | Source chain above; `cmd=17 status=0xc0000056` measured, 56 to 98 times in each failed test; appears with the server version that added the check; `lstat` ok and rename ENOENT on one mount in one millisecond |
| Stage really gone (pruned, or cached view of it stale) | Ruled out for these failures | The CREATE of the source succeeded in the same compound; a missing source would give `cmd=5 status=0xc0000034` and no `cmd=17` line |
| Parent of `<lock>` missing | Ruled out | The worker's own `utime` and `listdir` of the parent succeed between the attempts |
| Rename ran and the reply was lost | Ruled out | No reconnect in the logs; the stage is still there; the present code checks for its own record first |
| Client-local ENOENT without a server answer | Ruled out | The server's status is in the trace |
| Destination's parent delete-pending (`rename_dst_parent_check`) | Not for the publish; possible for the retire rename into `.locktmp` **[A]** | `.locktmp` is removed when empty; the two 35 s retire renames in kill-4 fit, unproven |

Whether the rename may have run: no. `rename_dst_check` returns the error before
`smbd_do_setfilepathinfo` is called **[S]**.

### 4.2 Stalls of 5 to 9 s

- Measured: 114 slow calls of 5, 6, 7, 8 or 9 s in the default arm, none in the other arms.
- Source: `source3/lib/g_lock.c`, `g_lock_lock_send` (line 1053 to 1056) and
  `g_lock_lock_retry` (line 1117 to 1119): a waiter that is not granted the lock watches the
  record with an end time of `timeval_current_ofs(5 + generate_random() % 5, 0)` and retries
  when woken or when that time passes. The share mode lock of a file or directory is such a
  lock, taken synchronously with a 3600 s limit: `source3/locking/share_mode_lock.c:935`.
  smbd serves one connection per process, so a process that waits there serves nothing **[S]**
  for the code, **[A]** that this is the wait in question.
- The match of five values is the evidence. I did not find where the wake-up is lost.
  Candidates **[A]**: requests parked for a lease break and deferred opens watch the same
  record as lock waiters, and a wake-up may reach the wrong one; or a process holds the lock
  across a step that the directory-lease code added.
- What would settle it: smbd at `log level = 10` for one default kill test (the functions print
  "Waiting for h-lease breaks on ...", "Delaying fsp", "Breaking h-lease on", "watch_recv
  returned"), or `smbstatus -L` and `pstack` of both smbd during a stall.

### 4.3 Stalls of 35 s

- `#define OPLOCK_BREAK_TIMEOUT 35` **[S]** `source3/include/local.h:131`.
- A rename or delete waits that long for other clients' handle leases:
  `delay_for_handle_lease_break_send`, called from `smb2_setinfo.c` lines 500, 668, 833 and
  `smb2_close.c:365`; on timeout the request fails with ACCESS_DENIED
  (`delay_for_handle_lease_break_fsp_done`, `source3/smbd/smb2_oplock.c:1692`) **[S]**.
- A lease whose break is not answered is taken away after the same time: `lease_timeout_handler`
  (`smb2_oplock.c:300`), "lease break timed out for file %s -- replying anyway" **[S]**, seen
  twice **[M]**.
- While a lease is breaking, any other open of that object that is not a pure attribute open is
  delayed: `delay_for_oplock_fn`, `source3/smbd/open.c:2168` (line 2294 to 2297) **[S]**. That
  explains a `listdir` of 35.0 s **[M]**.
- The Linux client never acknowledges a directory lease break. It removes the cached entry and
  queues a close (`cached_dir_lease_break`, `cached_dir.c:661`); the close is the answer **[S]**.
  If it cannot find the lease it does nothing and logs "No task to wake, unknown frame
  received" (`smb2_is_valid_lease_break`, `smb2misc.c:600`; `connect.c:1403`) **[S]**. 7 such
  breaks in the default arm **[M]**. Why the handle then stays open for 35 s is not established;
  in kill tests a killed process is a likely owner **[A]**.

### 4.4 Is the slowdown the same cause as the ENOENT

They share the precondition (directory leases granted and used) and differ in mechanism: the
ENOENT is a status code that Samba 4.22 added; the stalls are waits inside smbd. Turning
directory leases off removes the stalls and shortens the pending deletes; it does not remove
the status code **[M]**.

### 4.5 What a second reading of the run and of the sources adds

These points came after the sections above were written. They sharpen 4.1 and correct two of
its guesses.

**The server itself keeps `<lock>` open while a rename onto it waits [S].**
`smbd_smb2_setinfo_rename_dst_check` (`smb2_setinfo.c:574` to 720) opens the destination
(`state->dstfsp`, `FILE_READ_ATTRIBUTES`, `INTERNAL_OPEN_ONLY`, no lease), then waits for the
other clients' handle leases on it, and closes `dstfsp` only after that wait. A delete does not
wait for an open that has no handle lease (`delay_for_handle_lease_break_fn`,
`smb2_oplock.c:1597`: entries without H are skipped); it is set and stays pending until that
open closes. So one poller whose rename is parked on `<lock>` makes the holder's `rmdir`
pending, and every other poller then gets `DELETE_PENDING` for as long as the first one is
parked.

**Failure kill-1 fits that, with the 5 to 9 s timer as the reason for the length [M] for the
times, [A] for the chain.** From 15:12:44 to 15:12:51 the `rename` of pid 3359 and a
`listdir(<lock>)` of pid 3350 were both stuck for 7.0 s. The failing stage of pid 3352 was made
at 15:12:44, and its four renames got ENOENT at once inside that window. At 15:12:51 the rename
of pid 3359 returned success. Reading: the smbd that served 3359 sat in the timer of 4.2 with
its internal open of `<lock>`; the holder's `rmdir` became pending; when the timer ended, the
internal open closed, the directory went away, and the parked rename itself succeeded. In this
failure the long pending delete is a consequence of the stall, not of a client cache.

**Failure kill-6 fits a timed-out lease break [M] for the facts, [A] for the chain.** Two
renames staged at 15:15:22 returned ENOTEMPTY at 15:16:05 after 43.0 s (35 + 8), four `mkdir`
of `.locktmp` returned at the same second after 19.7 to 37.5 s, and the server logged "lease
break timed out" for exactly this lock directory. On that timeout the server takes the whole
lease away: `lease_timeout_handler` calls `downgrade_lease(..., SMB2_LEASE_NONE)`
(`smb2_oplock.c:300` to 366) **[S]**. The handle stays open without a lease, the client still
treats it as a valid cached directory, and from then on every `rmdir` of that directory is
pending until the client lets go. Right after 15:16:05 a worker and the harness's own recovery
acquire both failed with ENOENT, with `listdir(<lock>)` and `lstat(<lock>)` succeeding on that
mount.

**A poller keeps such a handle alive [S].** Each hit in `open_cached_dir` sets
`last_access_time`, and `cfids_laundromat_worker` closes only entries unused for
`dir_cache_timeout`. A process that lists `<lock>` every 10 ms therefore never lets the 30 s
timer fire. Without the rule the state can last as long as someone polls on that mount; the
35 s and 60 s bounds of 4.1 hold only where nobody does.

**The client asks for read and handle caching on a cached directory [S]**:
`open_cached_dir` uses `SMB2_OPLOCK_LEVEL_II` (`cached_dir.c:151`, `175`), which
`map_oplock_to_lease` turns into `READ | HANDLE` (`smb2ops.c:4204` to 4214). Samba grants what
is asked unless another open holds an oplock (`delay_for_oplock`, label `grant`, `open.c:2476`
to 2548). One condition there I did not trace: a lease with R and without W needs
`allow_level2` (a client capability flag and `level2 oplocks`); the lease breaks of the run show
that directory leases are granted **[M]**. So a new cached handle has H and a delete asks for
it; a handle without H exists only after a timed-out break, as above. An earlier draft guessed
"a read-only lease"; that guess is withdrawn.

**One observation I cannot explain.** On the failing worker's own mount `lstat(<lock>)` and
`listdir(<lock>)` succeed between the failing renames, the listing in about 1 ms **[M]**.
Reading 1: both come from the client's cache; then that mount has a cached handle on `<lock>`,
and I cannot say how the delete got past the handle lease of it (in kill-6 the timed-out break
explains it; in kill-1 and kill-3 no break timed out). Reading 2: 1 ms is long for a cached
answer; if the listing went to the server, a client open of `<lock>` succeeded while the
server's own open of the same name failed, and I found no code that allows this. Level 10 logs
of smbd or a packet capture of one failing test would settle it.

**A change of content breaks other clients' directory leases to none [S]**:
`contend_dirleases` (`smb2_oplock.c:1305`) and `do_dirlease_break_to_none`
(`smb2_oplock.c:1257`) send a break
to none to every other lease on the parent directory that has R or H, except the lease whose
key the changing open named as its parent lease key. Creating, renaming or removing a stage in
`.locktmp`, the record in `<lock>`, or `<lock>` in the parent each do that. From memory of
the break code, not re-read **[A]**: a read-only lease is taken away without waiting for an
answer, and a lease with H has to be given up by the client.

**With directory leases Samba also checks every open below a renamed directory [S]**:
`delay_for_handle_lease_break_below_check` (`smb2_oplock.c:1799` to 1838). With `strict rename`
(implied by directory leases) it walks all opens below the directory in all smbd processes and
breaks their handle leases; without it, it only looks at this process's own opens and refuses
the rename if there is one. The stage holds the record file, which the same client keeps open
for `closetimeo` after writing it. That is the "about one break per hold" of the
`nohandlecache` arm, and a likely source of the ACCESS_DENIED answers that the client hides by
closing its deferred handles and retrying (`cifs_rename2`) **[A]** for the attribution.

**Other failed commands in the run [M]**, none of them explained further:

| Command and status | Where | Count |
| --- | --- | --- |
| `cmd=5 0xc0000056`, open of a delete-pending object | failed default tests | 96, 83, 59: about one per refused rename, which fits pollers on the mount where `<lock>` looks absent |
| `cmd=17 0xc0000034`, SET_INFO answered "name not found" | leases-off kill-3, nohandlecache kill-4 | 2 and 4: a second way to ENOENT on a rename or delete; the tests passed |
| `cmd=14 0xc0000128`, listing on a closed handle (EBADF) | only the two fast arms | 0 to 3 per kill test, 15 in all |
| `cmd=18 0xc0000034`, lease break answer for a lease the server no longer has | 4 tests | 1 each |
| `cmd=6 0xc0000101`, CLOSE answered "not empty" | all | 1 to 4 per default test, 37 to 74 per fast kill test: an `rmdir` whose directory got an entry before the close |
| `cmd=6 0xc0000034` | all | up to 9 per default test, 20 to 44 per fast kill test |
| `cmd=5 0xc0000043`, sharing violation | default kill-4 | 1 |
| `cmd=14 0x80000006`, end of a listing | all | about 9.5 listings per hold reach the server in every arm (296 for 31 holds, 11950 for 1217) |

The last row says that the client's listing cache almost never answers a listing here: the
directories change too often. The cache costs the leases and saves nothing.
