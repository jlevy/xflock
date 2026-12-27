---
type: is
id: is-01maq7y5jbms7npd45x67ek4ty
title: "Study: NFS and 9p (designs, what the client caches)"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01mapwevp3wa2j41yfq9tfwt9y
review: null
created_at: 2026-12-25T18:38:14.091Z
updated_at: 2026-12-27T16:39:27.482Z
closed_at: 2026-12-27T16:39:27.482Z
close_reason: "Completed on 2026-12-25; v0.1 filesystem-scope decisions landed in PR #16 (ec37fc0), PR #17 (0e3fe92), and the v0.1 release docs refresh (xf-v60c). Post-v0.1 follow-ups remain tracked under xf-kw0u (xf-qk1x, xf-xdi3, xf-vhii)."
resolution: null
duplicate_of: null
---
Record of a study, kept here because its files lived only in a temporary work folder (`<scratch>`). It is evidence, not a rule: the specification, the code and xf-1ton decide where they differ.

Decision taken from it: xf-1ton. The proposal to drop the timestamp refresh was tested and not taken, see the bead about the NFS timeout.

---- one page for v0.1 ----

# nfs-study: one page for v0.1 (interim, 25 Dec, before the full report)

Marks: [S] read in source (Linux 7.0 tree, place given), [C] read in xflock code,
[R] real run (CI job log), [A] assumed or reasoned, not yet shown by an experiment.
No experiment of my own has run yet: this container's kernel has no NFS and no 9p.

## 1. Is there a serious problem on NFS with today's protocol? No.

- Two holders: none found. The take is one RENAME of a non-empty directory onto `<lock>`,
  decided by the server; the client sends it whatever it has cached (fs/nfs/dir.c
  nfs_rename, nfs_neg_need_reval) [S]. Every removing step names the token or removes
  "only if empty", so a request that the server runs twice (lost reply, server restart)
  cannot hit a successor [A, from the protocol]. After an error a process takes the lock
  as its own only if it reads its own token in the record (_reconcile_lost_rename) [C].
  CI: 0 overlaps on v3, v4.1, v4.2, Linux 7.0 [R].
- Stolen live lock: none found. A reclaim retires the record by its token-bearing name;
  a stale view can only make it fail with ENOENT [C, A].
- Stuck for good: only outside what v0.1 should support (soft mounts; see 5).

## 2. What the Linux 7.0 directory delegations really did

Two separate causes, both in the kernel, both hit by "remove a directory and create it
again under the same name" (`<lock>` every cycle, the sidecar when empty):
a. Our CI layout. Both mounts are one NFS client (`nosharecache` only splits the
   superblock). The server never recalls a delegation for a change made by the same
   client (fs/nfsd/nfs4state.c nfsd_breaker_owns_lease), and the client asks nothing
   while it holds one (fs/nfs/inode.c:1393; fs/nfs/dir.c:1803, also on the ESTALE retry
   and on exclusive create) [S]. So one mount keeps a stale view with no time limit, and a
   waiter there cannot see a dead owner's record. Real users get this layout only by
   mounting one export twice on one host with `nosharecache` or with different options
   (fs/nfs/super.c nfs_compare_super) [S]. Most stale-view rules came from this layout.
b. A real gap between two hosts. A removed or replaced directory's own delegation is not
   recalled; only its parent's is (fs/namei.c vfs_rmdir:5340, vfs_rename:6014-6028), yet
   the client trusts the name of a delegated directory (fs/nfs/dir.c
   nfs_set_verifier_locked, nfs_clear_verifier_directory) [S]. A client that got a
   delegation on the emptied directory just before its removal keeps the dead directory.
   On `<lock>` this only spoils what a waiter reads (it sees "empty"); the take is still
   retried on the wire at every poll, and a reclaim is done by a process on the owner's
   own host, whose cache its own operations keep right [A]. On the sidecar it is worse:
   `mkdir(stage)` inside a dead `.locktmp` fails for as long as the delegation lasts [A]
   (today the timestamp rule repairs it; CI shows that only for layout a).

## 3. Smallest change

Keep `.<name>.locktmp` once it exists (planned as R1). Then no directory that another
host works in is ever removed, and 2b is left with reads of `<lock>` only.
Nothing else in the protocol has to change for NFS in v0.1.

## 4. NFS rules that can go, and what stays

- With the kept sidecar (no CI change): the vanished-sidecar retries and back-off
  (64 tries, `_LOCKTMP_RACE_*`, most of `_ensure_locktmp_dir`, `_try_remove_empty_locktmp`,
  the "rmdir to force revalidation" trick, the stale-sidecar branches in release and
  staging): roughly 100 to 150 Python lines by function sizes [estimate], 11 faults and about 24
  Python tests (count from R1); Rust and TypeScript in proportion. New code: none.
- If the loopback job stops testing "one client, two mounts" (turn directory delegations
  off there with the existing `DIR_DELEGATIONS` switch, or mount `b` from a second network
  namespace): the timestamp setting that refreshes a view, which is two places:
  `os.utime` in `_revalidate_parent_dir` and `_touch_dir_nofollow` in
  `_drop_stale_dir_cache`, with their sentence in XF-INS-01, and `stale_cache_fuzz.py`
  (115 lines). The call sites stay (lines that name these helpers: 47 in Python, 45 in
  Rust, 47 in TypeScript) and keep "list the parent", which is plain NFS attribute caching.
  Corrected 16:45 UTC: an earlier version of this page also named
  `_touch_owner_file_best_effort` and the touches in `_stage_is_still_staged`. They are
  not view refreshes: the first starts the age of a receipt (XF-RET step 4), the second
  asks the server whether the own stage still exists after an unclear commit (XF-PUB-02).
  Both stay, and so does the touch of `<lock>` after a publish (age anchor, XF-PRN-03).
  This is optional for v0.1: it is not a safety matter. It also changes the mtime of a
  held `<lock>`: the one failing NFS test in the job log of PR #8
  (test_plain_timeout_checks_only_its_stage[unreadable], mtime moved by 2 ms) asserted
  that mtime; the assertion existed for one commit (706b5da) and was removed in 858d459.
- Stays, because NFS forces it: an error does not say whether the operation ran
  (check own token after publish, receipt after retire, EEXIST on own `mkdir(stage)`);
  ESTALE or ENOENT while reading `<lock>` means "changing, look again"; errors at close;
  "earlier boot means dead" only on local disks (cloned machine ids, not NFS behaviour).
- Later, not for v0.1 (needs a protocol change): receipts, the clock probe, pruning by
  age, JSON and fsync on the lock path, a waiter reading `<lock>` at every poll.

## 5. What is in, planned, not supported

- In: NFS v3, v4.1, v4.2 over TCP, `hard` (the default), any cache times; Linux nfsd as
  server [R]. v4.0: same paths, not run in CI [A]. `nolock`: no effect, xflock takes no
  file locks [C]. `nocto`: only reads get older (up to 60 s), nothing else [S, A].
- Planned (not tested): other servers (ONTAP, EFS, Ganesha), macOS as NFS client.
- Not supported: `soft` and `softerr` (an operation can take effect after its error: a
  lock can stay held by a process that was told "failed"; no second holder) [S, A];
  exports with `async`; gateways that show an object store as NFS; one export mounted
  twice on one host as separate superblocks (2a), unless the timestamp rule is kept.
- 9p: not supported in v0.1. Today it is only in the manual QEMU lab, not in CI, and it
  costs one rule of its own (three retries for ENOENT on the publish rename, cause never
  found). Users: WSL2 for Windows drives, QEMU shares, `minikube mount`. I have no
  evidence that it is reliable under concurrent use from several machines [A]. Keep the
  check that recognizes it; drop the retry and the lab scenarios.

## 6. SMB

From the NFS side this design needs no NFS-only protocol step, and the publish is
decided on the target name, which is what smb-study requires. smb-study showed by
experiment that the baton (my D2) gives two holders on SMB, so it is out. One point for
smb-study: pruning another process's stage by rename is safe on NFS (by path), not by
handle.

## 7. One cheap check to refuse a mount

Linux: yes. `statfs` type alone is not enough, because 9p reports the server's type
(fs/9p/vfs_super.c:207) [S]; the file system column of `/proc/self/mountinfo`, which the
code already reads (`_linux_mount_fstype`), names `nfs`, `nfs4`, `cifs`, `smb3`, `9p`,
`fuse.*`, `virtiofs`, and the same line carries `soft`. macOS: `statfs` gives the type
name (`f_fstypename`), not `soft`. So: refuse by type with a clear error; `soft` can be
refused on Linux only.

## Known limits on NFS for v0.1

1. A waiter on Linux 7.0 can read `<lock>` as empty while it is held (2b): its timeout
   message may name no holder. Acquisition is not affected.
2. Reclaim only on the dead owner's host, same boot, same pid namespace (as today).
3. When a host that holds a delegation is unreachable, others' operations in that
   directory wait until the server's lease ends (90 s by default) [A].
4. 2a, 2b and "only reads are affected" are read from source. To show them: one CI run
   with mount `b` in a second network namespace. I can write that job as a patch.

To stop now: adding rules that only the one-host loopback layout on Linux 7.0 demands,
without checking them against 2a.


---- designs ----

# nfs-study: candidate designs (working notes, version 1)

Scope: NFS v3 and v4.x first; 9p only as far as xflock claims it today.
FUSE and virtiofs are out of scope (owner's decision) and no design below is shaped by
them.
Status: read from Linux 7.0 source unless marked otherwise; experiments follow.
Written for smb-study to check against SMB and Windows. Please mark each candidate with
"works / breaks on SMB because ...".

Status on 2026-12-25, 16:50 UTC:

- Decided for v0.1 (coordinator): D1, today's protocol with a kept sidecar. `soft` mounts
  and 9p are not supported.
- D2 (baton) is rejected: smb-study showed by experiment that two SMB clients can both
  rename the same source successfully, so a rename decided on the source is not
  "exactly one wins" there.
- The target-decided chain that the coordinator asked about is not worked out further.
  What I had derived is in "Notes for later" at the end.

## What the NFS client and server force on any design (fs/nfs, fs/nfsd, fs/namei.c)

- R1. (Corrected: "always" was too strong.) A call that creates a name (mkdir, a rename
  onto a name, exclusive create) is decided by the server, with one exception: `mkdir`
  over a name whose cached directory is delegated answers EEXIST from the cache
  (fs/nfs/dir.c nfs_do_lookup_revalidate: the delegated check comes before LOOKUP_EXCL).
  A call that removes a name (unlink, rmdir, the source of a rename) is sent if the client
  believes that the name exists; if it trusts a cached "absent", it answers ENOENT itself
  (nfs_neg_need_reval revalidates only by the parent's verifier). For xflock: the take
  and the owner's own removals are always decided by the server; staging in a removed
  sidecar and a cleanup by another client can be answered from a stale cache.
  Reads by path (lstat, and every path component of any call) are answered from the
  dentry cache for up to acdirmax (60 s by default), both "exists" and "does not exist".
  `listdir(D)` revalidates D itself (close-to-open GETATTR), so a listing of a directory
  that still is the same directory is fresh; a path walk through a name that another
  client deleted and recreated is not.
- R2. A mutation can run on the server and still report an error (reply lost, request
  sent again, reply cache gone after a server restart; soft mounts; 4.1 sessions do not
  survive a server restart in Linux nfsd). So: after an error the state is unknown, and
  any mutation may run twice with other clients' operations in between.
- R3. Linux 7.0 directory delegations (4.1+, on by default): a dentry that points to a
  delegated directory is trusted without any check, even on the ESTALE retry
  (fs/nfs/dir.c nfs_do_lookup_revalidate), but the server recalls a directory's
  delegation only when its *content* changes, not when the directory itself is removed
  or replaced by rename (fs/namei.c vfs_rmdir, vfs_rename break only the parent).
  And a client's own change never recalls its own delegation (fs/nfsd/nfs4state.c
  nfsd_breaker_owns_lease), so two mounts of one export on one host (our CI layout,
  `nosharecache`) keep stale views of each other for as long as the delegation lasts.
  Consequence: a directory that other clients look into must not be removed or replaced.
- R4. rename has no "no replace" flag on NFS (nfs_rename returns EINVAL for any flag).

## Criteria that follow

- C1. Each state change is one server-side atomic operation.
- C2. Each state change is safe when executed twice with anything in between
  (conditional on a name that can never come back).
- C3. After an error, the truth is found by a mutation on a token-bearing name, not by a
  read and not by link count, dev/ino or mtime.
- C4. No name is looked up before it exists, except by its creator, and no name is
  reused. Then no positive or negative dentry cache can give a wrong answer.
- C5. No directory that others look into is removed or replaced (R3).
- C6. Reads only cost time when stale, never a decision.

## Candidates

### D0. Today (xflock/v1.0)
`rename(stage-T/, <lock>)` decides; release moves `owner-T.json` to a receipt in the
sidecar and removes `<lock>`. Meets C1, C2. Breaks C4 and C5 for `<lock>` and
`.<name>.locktmp` (both removed and recreated), and uses reads for decisions after a
lost reply (C3). Nearly all NFS rules in the code are there to repair that.

### D1. Today, trimmed
Same layout. Sidecar is never removed. All cache poking (utime, listing the parent,
"is it local?") goes; inspection is advisory; "rename says taken, inspection says free"
means "held by unknown, keep polling". Owner facts could move into the entry name.
Still breaks C4/C5 for `<lock>`: on NFS a waiter can see a stale lock directory for up
to 60 s, and with Linux 7.0 delegations for much longer; the lost-reply check "did my
publish land?" has to walk through the reused name `<lock>` and so still needs a cache
refresh rule. Keeps the blind take (rename onto a fixed name goes to the server on
every poll).

### D2. Baton (lead candidate from the NFS side)
`<lock>/` is a permanent directory, created once together with one empty file, the
baton, by `rename(init-T/, <lock>)` (same publish as today, but once in the life of the
lock, and idempotent: every initializer wants the same result).
State is the baton's name, nothing else:
  `free.<token>`                         unlocked
  `held.<token>.<owner facts>`           locked by that owner
Take:     `rename(<lock>/free.P, <lock>/held.T...)`   wins iff free.P still exists
Release:  `rename(<lock>/held.T..., <lock>/free.T)`    wins iff I still hold
Reclaim:  `rename(<lock>/held.X..., <lock>/held.T...)` wins iff X is still the holder
Wait:     `listdir(<lock>/)`, one call; never open, stat or read anything.
After any error on a take: `rename(held.T..., free.T)` (undo by name), then list again.
Owner facts (machine id, boot id, pid namespace, pid, start time) are in the name
(about 100 ASCII characters), so there is no owner file, no stage, no sidecar, no
receipt, no fsync, no pruning and nothing left behind by a crash except the baton
itself. Human-readable details can go in an optional `info.<token>.json` that no
decision reads.
Meets C1 to C6: all names are unique for ever, the directory and the baton inode never
change, nothing is deleted (so no silly rename, no delete-pending, no stale handle).
Costs: the lock directory stays for good (existence no longer means "held"); a take
needs the current name, so a stale *listing* delays a handoff (not on NFS with default
options; yes with `nocto`, with 9p cache modes meant for one client, and maybe on
Windows SMB clients, whose directory cache lives 10 s: smb-study please check); a name
of about 100 characters (Windows long paths).
Questions to smb-study: (a) is a rename of a never-opened empty file inside one
directory atomic and "exactly one wins" on SMB and local NTFS/ReFS/exFAT, and what does
the loser get; (b) can anything on Windows hold the baton open and block the rename
(scanner, indexer), and for how long; (c) how fresh is a directory listing on Windows
and Linux SMB clients after another client renamed an entry; (d) name length limits.

### D3. Hard link plus link count (classic NFS lock file)
`link(rec-T, <lock>)`, winner checks `st_nlink == 2`. Record is atomic with the take.
Rejected from the NFS side: release is `unlink(<lock>)` on a fixed name, which is not
conditional; a replayed REMOVE after a server restart deletes the next holder's lock
(breaks C2). The link count check reads cached attributes (breaks C3).

### D4. mkdir or exclusive create of a fixed name
Blind take, always on the wire. Rejected: owner record is not atomic with the take
(a crash in between leaves a lock nobody can identify), and release is again an
unconditional remove of a fixed name (breaks C2).

### D5. Symbolic link whose target is the record
Atomic record with the take, readlink is one call. Rejected: unconditional remove as in
D3/D4; needs privileges on Windows; SMB support is irregular.

## Rules that stay in every candidate (inherent)

- An error from a mutation does not say whether it ran (R2).
- Hard mounts for NFS; with `soft`/`softerr` an operation can still run after its error.
- Mounts whose caches assume one client (9p cache=loose/fscache) cannot be supported.
- "Owner from an earlier boot is dead" stays limited to file systems verified as local;
  this is about cloned machine ids, not about how the file system behaves.

## Notes for later: a design where the target name decides (not worked out further)

The coordinator asked for a variant in which the next holder's name follows from the
previous token (for example `held-after.P`) and is taken by renaming a prepared directory
onto a name that must not exist. These points are derived by reasoning only [assumed]:

- A call that only tests its target can be blocked by the holder in one way: the holder
  occupies the target name. So either that name is vacated and occupied again (today's
  fixed name `<lock>`), or release is a marker that only ever gets added, and takers read
  it to find the next target (a chain of generations).
- Clean-up in a chain: a name at the top level that follows from the predecessor cannot
  be removed safely. A taker that once saw "P released" and is then delayed for any time
  can create the removed name again, which starts a second chain and gives two holders.
  A safe clean-up needs the slot inside the predecessor's directory, and the removal of
  that directory must start with a rename that takes it away, so that a late taker fails.
  smb-study's candidate F has this hole as written.
- The winner's token cannot be part of the slot's name, because all contenders must aim
  at the same name. A waiter then needs two listings to find the current state, or a hint
  that is not atomic.
- A take is no longer blind: the taker must know the current generation from a read, so
  a stale listing delays the handoff. In the fixed-name design a stale view never delays
  the take itself.
- After a lost reply the simplest rule is: on any error from the take, create my own
  release marker (an idempotent mkdir) and start over with a new token. No read is needed.

Compared with D1 and with smb-study's B, C and D (fixed name, quiet waiters): the fixed
name has fewer states and blind takes on the wire. Its cost is that `<lock>` is removed
and made again, which only spoils what a waiter reads (rule R3).
