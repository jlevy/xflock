---
type: is
id: is-01maq7xpb4c0d1vgdjsp1mp3kt
title: "Study: SMB and Windows (designs, experiments, causes)"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
review: null
created_at: 2026-12-25T18:37:58.500Z
updated_at: 2026-12-27T16:39:27.458Z
closed_at: 2026-12-27T16:39:27.458Z
close_reason: "Completed on 2026-12-25; v0.1 filesystem-scope decisions landed in PR #16 (ec37fc0), PR #17 (0e3fe92), and the v0.1 release docs refresh (xf-v60c). Post-v0.1 follow-ups remain tracked under xf-kw0u (xf-qk1x, xf-xdi3, xf-vhii)."
resolution: null
duplicate_of: null
---
Record of a study, kept here because its files lived only in a temporary work folder (`<scratch>`). It is evidence, not a rule: the specification, the code and xf-1ton decide where they differ.

Superseded points: the clock rule ("fix b") and the exclusive rename for stages ("fix a") are not needed, because every port prunes only while it holds the lock (XF-PRN-05). The run on Windows that the text calls for was made: CI job 160191217011. A later ablation showed that the stalls come mostly from listing `<lock>` in the release, not only in the waiter; see xf-4n3p.

---- designs ----

# Candidate designs (SMB and Windows study)

Status: first cut, written before the source reading and the experiments are complete.
Each candidate is judged for SMB (Samba, Windows servers; Linux cifs and Windows clients)
and for Windows local disks. The NFS study should check each one against NFS and 9p (FUSE and virtiofs are out of
scope). Marks: [claim] = from memory of sources or documentation, not yet
checked in the trees or run here.

## What any design must respect on SMB and Windows

- Every change to the name space is made through an open handle: rename and delete are
  "open the object, then act on the handle". The name is resolved at the open, and the
  action applies to the object, wherever it is by then. Only a create (mkdir, exclusive
  create, rename or link ONTO a name) is decided by the server on the target name. [claim]
- A delete only marks the object. The name stays, "delete pending", until the last handle
  on the object is closed, and until then the name can neither be opened nor created
  again. Linux reports that state as ENOENT, Windows as access denied. [claim]
- A directory cannot be renamed onto an existing directory (Windows), and not while a file
  below it is open (Windows always; Samba for opens of the same client). [claim]
- A client that has opened an object may hold a lease on it (files: Linux and Windows
  clients; directories: Linux 6.1+ against Windows servers, Azure Files, Samba 4.22+).
  A rename or delete of that object by somebody else first recalls the lease, and the
  server waits for the answer. A handle leaked by a killed process never answers. [claim]

So the questions for each candidate are: which objects do processes other than the owner
open, which names are deleted and created again, and which handle-based operation has a
source that somebody else may also act on.

## A. Current protocol, with rules (baseline)

`rename(stage-T/ -> <lock>)`; release `rename(<lock>/owner-T.json -> sidecar/retire-A.json)`,
`rmdir(<lock>)`, `unlink(receipt)`, `rmdir(sidecar)`. Waiters lstat, list and read `<lock>`
at every poll.
- Waiters open `<lock>` and the record at every poll: leases on both, so each release has
  to recall them; `<lock>` is delete pending while any waiter still has it open.
- `<lock>` and the sidecar are deleted and created again in every cycle.
- Other processes rename a stage (pruning): see "Possible loss of exclusion" below.

## B. Same files, quiet waiters

As A, but a waiter polls only with the publish rename, lists and reads `<lock>` once per
holder (and at timeout), and the sidecar is never removed.
- Removes the per-poll leases and the sidecar races. One open of `<lock>` and of the
  record per waiter and holder remains, so every group of A can still occur, less often.

## C. Record outside the lock directory

`<lock>` holds only an empty entry `owner-T` (the handle for the token-named release). The
record `rec-T.json` lives in the sidecar, which is permanent; it is written before the
publish and removed after the release. Waiters never open `<lock>` or anything in it: they
poll with the publish rename, and find the holder among the records (the one whose
`<lock>/owner-T` exists, or simply: try to retire each record whose process is dead).
- `<lock>` is opened by its owner only: no lease on it, no delete pending from xflock.
- Record files are still opened by others, so their removal can meet a lease (off the
  path that decides the lock, but it can delay the return of a release).
- Publish, release and their decisions are unchanged, so NFS behaviour is unchanged.

## D. As C, and the record is a name

The owner's identity is in the name of an empty entry in the permanent sidecar, e.g.
`own-T.<pid>.<start>.<scope hash>...`; no file is written or read at all.
- No process opens a file, so no file lease, no deferred close, no leaked file handle,
  no fsync of a record, no JSON on the lock path. The stage holds no file, so nothing
  below it is open when it is renamed (Windows scanners, Samba same-client rule).
- Costs: a fixed grammar instead of an extensible record; the host name only as a hash
  (plus a short label for messages); long names (Windows path length).

## E. Baton: one object, renamed (`free` <-> `held-T`) in a permanent lock directory

Never deletes or creates a name on the deciding path. Release and acquire are one rename each.
- REJECTED for SMB and Windows [claim, experiment planned]: the acquire is decided by the
  SOURCE name, and renames are handle-based, so two clients that both open `free` can both
  rename it: two holders. (The repository already documents this for two releases on NTFS.)
- NFS: a failed lookup of `free` can be answered from the client's cache.

## F. Generations: never use a name twice (`<lock>/g000123/` born by rename)

`<lock>` is permanent; generation n+1 is published only after n is released (release =
token-named rename inside `g<n>` that leaves it non-empty). Old generations are removed later.
- No name is created twice: no delete pending on a target, no "empty directory in the way".
- Waiters must list to find the latest generation and to see its release (a publish attempt
  no longer proves that the lock is free). Needs clean-up of old generations and a
  permanent directory. More states than today.

## G. Link, exclusive create, symlink, bare mkdir

- Hard link or exclusive create of a file: no token-named release (ABA), record not complete
  at birth for create; no hard links on FAT, exFAT, Azure Files.
- Bare `mkdir(<lock>)`: decided on the target and needs no source handle, which is the
  safest shape on SMB; but the directory is born empty, and nobody can tell a starting
  owner from a dead one. Still to examine: mkdir with the token in a second step.

## H. Release by renaming `<lock>` away

Frees the name at once even if others have it open. REJECTED: the source is the fixed name,
so a delayed release moves a successor's live lock (ABA). Only `rmdir` removes "if empty".

## I. Support SMB less

- I1: refuse cifs/smb mounts with a clear error.
- I2: no reading of records on SMB, so no reclaim after a crash there.
- I3: require settings: client `nohandlecache` (no directory handles kept), `nolease`,
  or server `smb3 directory leases = no`. A library cannot set them, only check or document.
  Second choice: users will not change server settings.

## Possible loss of exclusion in A (to be confirmed by experiment)

Pruning renames another process's `stage-T` to `clean-X` after 300 s without a refresh.
If the stage's owner was only suspended and publishes at that moment, then on SMB and on
Windows the pruner's rename, being handle-based, can apply to the directory after it has
become `<lock>`: the live lock is moved away and removed, and a second process acquires.
POSIX path-based rename cannot do this. Needs: a stage older than the retention whose
owner still runs, and the two renames within the same instant.

## RESULT on the baton (E here, D2 in nfs-study): rename by handle, shown by experiment

Shown (exp/e1_baton.py, raw SMB2 over two connections, Samba 4.23.6 and 4.19.5, same result):

    open A OK open B OK
    file: rename A ->held.A: OK | rename B ->held.B (delay 0.000s): OK
    file: directory now: ['held.B']
    dir: owner publish: OK | pruner rename by handle (delay 0.000s): OK
    dir: directory now: ['clean-X', 'held.B']

Two clients open `free.P` (access DELETE, share read+write+delete), A renames it to `held.A`,
B then renames its handle to `held.B`: both get success, and the baton ends as `held.B`. So
"rename(free.P -> held.T) wins iff free.P still exists" does NOT hold on SMB: the name is
resolved at the open, the rename acts on the object. The same moves a published `<lock>` away
when a pruner opened the stage before the publish (second pair of lines).

What the Linux client sends (read: fs/smb/client/smb2inode.c smb2_rename_path,
smb2_compound_op, Linux 7.0): one compound CREATE (access DELETE, share read+write+delete,
no way to ask for less) + SET_INFO FileRenameInformation with ReplaceIfExists=1 + CLOSE.
The server holds nothing between the open and the rename. With two Linux mounts racing
(exp/race_rename.py, 150 rounds each, files and directories, both Samba versions) both
renames never succeeded together: Samba renames by the name stored in the handle
(source3/smbd/smb2_reply.c rename_internals_fsp -> renameat), and the second smbd learns the
new name only through a message that it reads after its compound. So Linux+Samba is safe
by timing, not by rule. Clients that send open and rename as two requests (Windows, the
raw client above) are not, and a Windows server or local NTFS renames by handle by
definition ([MS-FSA] 2.1.5.15.11 acts on Open.Link; CI patch for a run on Windows follows).

Variants that keep the idea:
- Open without share-delete so that the second open fails: Windows programs can
  (CreateFileW without FILE_SHARE_DELETE, as the ports already do for the retire rename).
  The Linux client cannot (share mode is fixed to all three). So no.
- A TARGET that decides, with a name both contenders derive from the old token:
  * rename of a file onto `held-after.P`: NO on Linux cifs, the client always sends
    ReplaceIfExists=1, so the second contender replaces the first one's file. `renameat2`
    with RENAME_NOREPLACE is only checked in the client's cache before the request.
  * hard link of the contender's own file onto `held-after.P` (ReplaceIfExists=0): decided
    on the target by the server. Who won is then only visible as "same file" (file id);
    no hard links on FAT, exFAT, Azure Files SMB.
  * mkdir of `held-after.P`: decided on the target, but anonymous (no owner in the name).
  * rename of the contender's non-empty DIRECTORY (its name inside carries token and owner
    facts) onto `held-after.P`: decided on the target on every server (a non-empty
    directory is never replaced: Samba DIRECTORY_NOT_EMPTY, Windows ACCESS_DENIED), and
    the owner is known at birth. This is today's publish with a target name that is never
    used twice (candidate F). Lost answer: the contender's own source name is gone iff it
    won, which it can test with a mutation on that token-bearing name.


---- interim result ----

# SMB study: interim result for v0.1 (16:20 UTC)

Marks: [E] shown by experiment here, [S] read in source, [A] assumed.
Experiments: `exp/e1_baton.py`, `exp/e4_prune_linux.py`, `exp/race_rename.py`, `exp/proto.py`;
servers Samba 4.23.6 and 4.19.5 with the CI smb.conf; Linux 7.0 cifs client in QEMU, two mounts.

## 1. Is there a serious problem?

No reason found to take SMB out of v0.1. One real hole, narrow, with a small fix.

**Pruning can take a published lock away where rename acts on the handle.** A pruner opens an
expired `stage-T`, the owner publishes it, the pruner's rename then moves `<lock>` to `clean-X`
and deletes it; the name is free while the owner still believes it holds.
- [E] Samba 4.19.5 and 4.23.6, client that sends open and rename as two requests (what a
  Windows client does): owner's publish OK, pruner's rename by handle OK, result
  `['clean-X']`, no `<lock>`. Same for two renames of one file (both succeed, second wins).
- [S][A] Windows servers and local NTFS: rename acts on the handle by definition; the port
  already says so for the retire rename (`_rename_file_exclusive_on_win32` docstring). No
  Windows machine here; a small CI job will decide (patch follows).
- [E] Linux client on Samba: not reproduced. Open, rename and close travel in one compound;
  600 races of two mounts on one source (files and directories, both versions) never gave two
  winners, and 8 rounds with the pruner's rename held back by a directory lease on 4.23.6
  always ended with one winner and ENOENT for the other. [S] The loser renames by the old
  name: the winner holds the share mode lock across rename and notification, and a smbd that
  waits for that lock puts other messages back for later (`rename_internals_fsp`,
  `g_lock_lock`, `messaging_dispatch_rec`, 4.23.6). Safe by ordering, not by rule.
- Needed besides: a stage older than the retention (300 s) whose owner is alive, that is an
  owner stalled for more than 225 s (suspend) or clocks apart by that much, and the publish
  inside the pruner's gap between open and rename (microseconds locally, one round trip on a
  share). Remote, but it is "two holders", so fix it.
- Smallest fix, two parts. (a) Windows code path: the pruner renames the stage through a
  handle opened without share-delete, as the retire rename already does; then pruner and
  publisher exclude each other at the open, by rule. (b) All platforms: an acquirer whose
  stage was not refreshed for retention/2 by its own clock drops it and stages again, never
  publishes it. What stays: Linux client on a Windows server, with clocks apart by more than
  150 s. State it as an assumption on clocks.

**Stuck for good, stolen live lock otherwise:** not seen. Stalls end after 5 to 9 s or 35 s;
the false ENOENT is transient. [S] A leaked server handle on `<lock>` (process killed during
an open that the server had deferred) keeps the name delete-pending on 4.23.6 until that
client unmounts; with the change below waiters no longer open `<lock>` at each poll.

## 2. Smallest change against stalls and false ENOENT: confirmed

[E] Linux 7.0 client, Samba 4.23.6 default settings, 4 processes on two mounts, hold 1 ms,
same files and calls as today, only the waiter differs:

| waiter | holds/s | calls of 1 s or more | false ENOENT on publish |
| --- | --- | --- | --- |
| looks at `<lock>` before each attempt (lstat, listdir, read) | 12 | 10 (5 to 8 s) | 1435 |
| only tries the publish rename | 50 | 0 | 0 to 2 |
| same, 8 processes, 40 s | 33 | 0 | 1 |
| looks once per acquire, right after the first failure | 18 | 6 (5 to 6 s) | 5 |
| looks at most every 2 s / every 0.5 s per process | 40 / 48 | 0 / 0 | 3 / 6 |

- [S] Today's loop already tries the rename first; the cost is `_inspect_as_waiter` after
  every failed attempt (every 50 ms). Only the listing creates the directory lease
  (`cifs_readdir` -> `open_cached_dir`); lstat does not.
- [E] The 5 to 9 s stalls also occur on Samba 4.19.5 when waiters look (2 in 24 s, on the
  open of the record, plus EIO on the retire rename), so they are not new with directory
  leases; 4.23.6 adds the false ENOENT and makes them frequent. A waiter that stays away
  from `<lock>` had none on either version. Not yet done: why the wake-up is lost in g_lock,
  and whether upstream knows it.
- The change: after ENOTEMPTY/EEXIST from the publish rename, sleep and retry; inspect only
  when the same lock has been there for about 2 s, then at most every few seconds, and at the
  deadline. Never look right after a failure: that is when the holder releases (row 4).
  Never remove the sidecar. One rule for a failed publish rename: if my stage still exists,
  I did not get the lock, whatever the errno; retry until the deadline.
- [E] Errors a quiet waiter still gets from the publish rename: ENOTEMPTY (held); ENOTDIR
  (146 to 955 per run, made by the client, which holds `<lock>` as a regular file for a
  moment; no request is sent); EACCES and ENOENT about once per run. On release, rmdir gives
  ENOTEMPTY when the successor has already published over the empty directory.
- Rules that should go or shrink (to be checked line by line): the 2 s read delay and the
  remembered records become the general rule; the ENOTDIR recheck, the EACCES grace and the
  three ENOENT retries become the one rule; the phantom sidecar handling goes with "never
  remove the sidecar". The filter for `.__smb*` names and the wait for a leaked handle stay.
- Size today, lines that name SMB or cifs: Python 125, Rust 113 (plus 72 in fault tests),
  TypeScript 114; the branches around them are several times that. A mount can be recognized
  with one call: statfs type on Linux (already in `_fs.py`), drive type on Windows,
  `f_fstypename` on macOS.

## 3. Outlook only

The baton (one file renamed from `free.P`) is out for SMB and Windows: [E] both contenders
win. A design must decide on the target name, as today's publish does. Details in designs.md.


---- later notes: Windows run, g_lock, list of renames ----

# Working notes for the answers to the coordinator (input for report.md)

## Windows CI result (job 160191217011, commit pushed by the coordinator as 9b9d0b8)

NTFS and \\localhost alike: hole-steps shown; hole-race both succeeded in 1826 and 1998 of 2000
rounds, published lock gone in 875 and 592; fix-steps excluded in both orders; fix-race 0 of 2000.

## Samba and fix (a): logs/e5-fix-a.txt (exp/e5_fix_a.py), shown by experiment

4.19.5 and 4.23.6, two raw clients: pruner opens stage with DELETE, share read+write -> owner's
open (DELETE, share all) SHARING_VIOLATION; pruner's rename OK; owner's open afterwards
OBJECT_NAME_NOT_FOUND. Owner's handle first -> pruner's open SHARING_VIOLATION; publish OK.

## g_lock lost wake-up: logs/glock-stall-excerpt.txt (from run/s423d/log/log.guest)

smbd 19349: SET_INFO rename onto the.lock (mid 908) -> delay_for_handle_lease_break: H lease on
the.lock is held by a handle of the same smbd (own client's cached directory handle) ->
asynchronous watcher instance 62 on the record of the.lock, break message to itself.
Then process_oplock_break_message -> initial_break_processing needs the same record: locked by
19377 -> synchronous g_lock_lock, nested event context, watcher instance 63.
19377 unlocks: "Will alert first waiter 19349:62" -> in 19349's nested loop
dbwrap_watched_msg_filter "Got instance 62, expected 63" (4 times). Nobody wakes 63.
8.0 s later: "Watcher 19349:63 cleared at position 2 from 3", g_lock_lock_retry:
watch_recv returned NT_STATUS_IO_TIMEOUT -> retry -> lock free.
Upstream: bugzilla.samba.org is not reachable from this session (host not allowed). Search
snippets only: bug 15125 (2022, "only notify the first waiter") introduced the scheme;
15767 "Deadlock between two smbd processes" names g_lock_lock_simple_fn; not confirmed the same.

## Renames and deletes whose source two processes can name (line numbers at 974efb3)

1 stage-<T> dir: owner's publish vs pruner's rename to clean-<id>.
  publish: py locking.py:2300 os.rename; rs locking.rs:2990 fs.rename (MoveFileExW flags 0);
  ts locking.ts:2849 renameNoReplace (fs.ts:909, MoveFileExW replace).
  prune: py :669; rs :767; ts :919. No share mode exclusion in any. THE HOLE.
2 stage-<T>: two pruners. Same calls. Second moves clean-1 to clean-2. Garbage only.
3 stage-<T> + record: owner's rollback (_remove_flat_dir py :557/:559; rs :610/:620;
  ts :748/:757) vs pruner. Garbage only.
4 <lock>/owner-<T>.json: retire rename by holder, reclaimers, release_xflock(token).
  py :1822 _rename_file_exclusive_on_win32 (exclusive); rs :2267 rename_file_for_retire ->
  win_rename_file_exclusive_for_retire fs.rs:643 (exclusive); ts :2324 renameNoReplace (plain;
  documented limit in xflock-notes.md: two releases of one token can both return true).
5 same record, direct unlink path: py :1622; rs :2029; ts :2094. Plain in all. Both can
  report success; the object is T's record under any name, no lock is lost.
6 <lock> dir: rmdir by releaser, reclaimers, waiters (py :444, :1542-1576; rs :498,
  :1927-1957; ts :665, :2000-2042). By handle too, but only an empty directory goes, and a
  published lock is never empty.
7 retire-<id>.json: retirer's unlink (py :1524; rs :1909; ts :1972) vs pruner (py :721;
  rs :823; ts :991). Garbage.
8 clean-<id> + record: py :630/:632; rs :720/:727; ts :854/:864. Garbage, given that a
  clean-<id> is never a published lock, which is what (a) guarantees.
9 sidecar: mkdir, rmdir when empty, rename fresh -> sidecar (py :340/:361/:412/:429;
  rs :389/:414/:464/:480; ts :563/:624/:648). rmdir removes an empty one only.
10 empty expired stage: rmdir (py :660; rs :755; ts :902). Fails once the record is in.

## Fix (b), rule text (draft)

An acquirer MUST NOT publish a stage unless less than half the retention time has passed since
it created or last touched that stage, by its monotonic clock and by its wall clock; a wall
clock that reads earlier than at that touch counts as too long. It checks before the publish
rename and again after the rename has returned: if the first check fails it discards the stage
and prepares a new one; if the second fails it releases the lock it has just published and
starts again.

Clock readings are taken before the call that sets the mtime (mkdir of the stage, utime).
Python time.monotonic() + time.time(); Node performance.now() + Date.now(); Rust Instant +
SystemTime (duration_since Err = stepped back). No new dependency.
Sound if clocks that stamp the stage and judge it disagree by less than R/2. R = 1 h makes
that 30 min. Today's code reads the clock after staging (locking.py:2099, :2105).
