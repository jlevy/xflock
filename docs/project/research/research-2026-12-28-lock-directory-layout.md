# Research: Where the Staging Directory Should Live

**Date:** 2026-12-28 (last updated 2026-12-28)

**Author:** Claude (LLM), for review by the project owner

**Status:** Ready for the owner’s decision

## Overview

Today a lock at `job.lock` uses two entries in the caller’s directory: `job.lock/`, which
exists only while the lock is held, and a hidden sibling, `.job.lock.locktmp/`, which holds
staged records and release receipts and is never removed.

The question is whether the staging area should move inside the lock directory, so that one
lock is one directory.
That is not a rename of a path.
It changes what the existence of `job.lock` means, and it breaks on-disk compatibility with
every released version: 0.1.0, 0.1.1, and 0.2.0, which was published on 2026-12-28.
The change is therefore a candidate for `v0.3.0`. The project is days old and has few users, so
a break costs less now than later.

This document maps the full proposed design, its pros and cons, and what a working
prototype in all three languages showed in CI.

## Questions to Answer

1. Can staging live inside the lock directory at all?
2. Does the changed layout keep every guarantee of the protocol?
3. Does it work on every platform and file system that CI covers?
4. Is it faster or slower, and for whom?
5. What do users gain and lose?
6. What does the transition from released versions take?

## Scope

Included: the on-disk layout and the parts of the protocol, API, documentation, and tests
that follow from it.

Not included: the `f01` record, token grammar, liveness rules, and retry policies, which stay
as they are.
Not tested: macOS and Windows as SMB clients, SMB between several machines, and managed cloud
drives. CI covers none of them for either layout.

## Findings

### Why Staging Cannot Simply Move Inside

A lock is taken by `rename(stage-<token>/, <lock>/)`. Exclusion comes from that rename
failing when `<lock>/` is not empty.
If the stage is inside `<lock>/`, the target is never empty and the rename always fails, with
`ENOTEMPTY`, even without contention.

So the rename needs a target one level down.
The user’s path becomes a permanent directory, and a directory with a fixed name inside it,
here `held/`, is what comes and goes.

A plain file cannot take the place of `held/`: a rename onto an existing file replaces it
without an error on POSIX, so it does not exclude.

### Proposed Design

```text
<parent>/job.lock/                          created on first use, never removed by xflock
<parent>/job.lock/held/owner-<token>.json   present exactly while the lock is held
<parent>/job.lock/stage-<token>/            a waiter's unpublished record
<parent>/job.lock/retire-<id>.json          receipt of a release in flight
<parent>/job.lock/clean-<id>/               an expired entry that a pruner detached
```

An idle lock is an empty directory, or on Linux SMB a directory with the marker file only.

| State on disk | Meaning |
| --- | --- |
| `job.lock/` absent | Unlocked, never used or cleaned up |
| `job.lock/` without `held/` | Unlocked |
| `job.lock/held/` empty | Unlocked or in transition |
| `job.lock/held/` with one `owner-<token>.json` | Held |
| `job.lock/held/` with anything else | Invalid; never taken over |
| `job.lock/owner-<token>.json` | Held by a client of 0.2 or earlier |

**Acquire:**

1. `mkdir job.lock/` if it is missing.
2. `mkdir job.lock/stage-<token>/`, then write and flush the record in it.
3. List `job.lock/` once for a record of an earlier version (see
   [Locks of Earlier Versions](#locks-of-earlier-versions)).
   If there is one, remove the stage and fail.
   On Linux SMB, do this only until the marker file `job.lock/.xflock` is there.
4. `rename(job.lock/stage-<token>, job.lock/held)`. This is the atomic step.
5. Set the timestamp of the record by path, which proves that it is there (`XF-PUB-05`).
6. Prune expired entries, as the holder.

**Release:**

1. `rename(job.lock/held/owner-<token>.json, job.lock/retire-<id>.json)`.
2. `rmdir(job.lock/held)`.
3. `unlink(job.lock/retire-<id>.json)`.

The other rules:

- `job.lock/` and `held/` must be real directories, not links.
- Only names that match the strict protocol patterns are ever pruned.
  Any other name in `job.lock/` is ignored, and does not block the lock.
- Inspection creates nothing.
- `lock_path` in the API stays `job.lock`.
- On Linux SMB, `held/` is never listed, as `<lock>/` is not today (`XF-INS-05`).

### How the Guarantees Carry Over

| Guarantee | Today | Proposed |
| --- | --- | --- |
| Mutual exclusion | Rename onto a non-empty `job.lock/` fails | Rename onto a non-empty `held/` fails |
| Release cannot hit a successor | Release names the token’s own file | Same |
| Lost reply to acquire | Is `stage-<token>` still there? | Same |
| Lost reply to release | Is this caller’s receipt there? | Same |
| Emptied stage published late | Caught by `XF-PUB-05` | Same |
| Pruning cannot race a publish | Only the holder prunes | Same, and now exact: one work directory serves one lock |
| Never confuse a crash with a live owner | Liveness contract | Unchanged |

### Locks of Earlier Versions

A client of 0.2 or earlier and a client of the new layout look at different paths, so without a
check both can hold the same lock.
Two interleavings do it: the old client holds `job.lock/owner-A.json` and the new client
publishes `held/` beside it, or the old client renames its stage over the idle, empty
`job.lock/`. A 10 s run of three 0.1.1 clients and three clients of a prototype on local ext4
showed 2 overlaps without a check and none with it.

The owner decided that the versions need not work together, because there are few users yet.
So the check only has to give a clear error.
Step 3 of acquire lists `job.lock/` once.
If an old record is there, acquire fails at once, without waiting and without taking the lock
over:

> lock `<path>` is held by xflock 0.2 or earlier (`<path>/owner-<token>.json` names its process),
> and this version cannot share a lock with it: stop every program that uses xflock 0.2 or
> earlier on this lock, delete `<path>/owner-<token>.json` if it is still there, upgrade those
> programs to xflock 0.3 or later, and run this again

The check is sound because an old client can publish only onto an absent or empty `job.lock/`,
and the new client’s stage keeps the directory non-empty from before the listing until `held/`
exists.

On a Linux SMB mount, listing the lock directory for each stage stalls other clients (see
[Results in CI](#results-in-ci)).
There, a clean listing is followed by the creation of an empty, permanent file,
`job.lock/.xflock`.
From then on the directory is never empty, so an old client can never publish onto it, and later
stages only look for that file.

In the other direction, an old client that finds the new layout in use times out with its
existing error about an unexpected entry.
That text is in released code and cannot change.

### Other Users in `/tmp`

In a sticky, world-writable directory such as `/tmp`, another local user can create the work
directory first.
Whoever owns that directory can rename or remove what is inside it, and so can cause two
holders.
This was reproduced on 0.1.1 and on `4b0aa1b`, which is 0.2.0, although the reference says that the
protocol fails closed there.

In the proposed layout the attack is easier, because `held/` itself is inside that directory.
So the design adds a rule, modelled on Linux’s `fs.protected_regular`: in a sticky directory
that everybody can write, refuse a lock directory that belongs neither to this user nor to
the owner of the sticky directory.
“This user” is the owner that the file system reports for the record that the process has just
written, because an NFS server can map users.
The rule would close the hole in today’s layout too.

It has a price.
Two different users who share a lock directly in `/tmp` are refused at once, unless an
administrator prepared the lock directory.
Today they can share it until a holder dies.

### Results in CI

The implementation is stacked on this pull request (#33), and the probes on top of it (#34).
The numbers come from GitHub-hosted runners on 2026-12-28, with Linux 7.0 and Samba 4.23.6
where they apply.
“B” is the proposed design, and “C” has a `staging/` directory in the lock directory.
C was measured as a prototype against an equal prototype of B.

**Correctness.** All three ports passed the conformance suite on Linux, macOS, and Windows, and
the network and disk-format jobs: NFSv4.2, NFSv4.1, NFSv3, SMB 3.0, btrfs, xfs, FAT, tmpfs, and
overlayfs.
There was one exception: in one of several runs of the NFS job, the kill test stalled on NFSv4.2.
That happens as often with today’s layout (see
[Known Issues and Limits](#known-issues-and-limits)).
The tests on separate virtual machines over NFS and 9p passed too, with power loss, a server
restart, and a network partition.
No run of B had two holders at once.

**Speed.** One process that takes and releases a free lock, and four that compete for one lock.
Where a job ran several times, the range is over its runs.

| Where | One process, B against 0.2.0 | Competing, B against 0.2.0 | Competing, C against B |
| --- | --- | --- | --- |
| Linux, ext4 | 5% slower (0.48 to 0.50 ms) | 7% slower | 7% slower |
| macOS, APFS | no clear difference | no clear difference | no clear difference |
| Windows, NTFS | no clear difference | **2.1 times as fast** | half as fast |
| btrfs, xfs, FAT, exFAT, tmpfs, overlayfs | 5 to 11% slower (0.02 to 0.04 ms) | from 1% faster to 11% slower | 4 to 14% slower |
| NFSv4.2 and NFSv4.1 | no clear difference | no clear difference | no clear difference |
| NFSv3 | 4 to 8% slower | 4 to 7% slower | no clear difference |

**The caller’s directory.** A program that scans the directory around a busy lock on NFS caused
about 4,700 to 5,200 requests to the server for each scan with 0.2.0, and about 85 to 150 with B,
because B leaves that directory alone.

**Linux SMB.** This is where the first version of B failed.
Four processes on two mounts competed for one lock for 90 s, with no other process involved:

| Layout | Runs | Locks per second | Stalls per run | Longest acquire |
| --- | --- | --- | --- | --- |
| 0.2.0 | 12 | 162 to 241 | 0 | 1.1 s |
| B, first version | 12 | 71 to 135 | 5 to 9 | 9.1 s |
| C, prototype | 3 | 138 to 183 | 3 to 4 | 8.0 s |
| B with a marker file, prototype | 3 | 196 to 229 | 0 | 0.3 s |
| B with a marker file, as implemented | 6 | 164 to 200 | 0 | 0.4 s |

The speed depends on the machine that a job gets. On the six machines of the last row, 0.2.0 made
162 to 200 locks per second, and the first version of B stalled 5 to 8 times on each.

Each stall lasted 5 to 9 s and ended by itself.
They appear when one client changes a directory that another client lists, and B listed the lock
directory for each stage to look for a lock of an earlier version.
The length matches a timer in Samba: a wait for its internal lock on a directory is repeated
after `5 + random % 5` seconds (`source3/lib/g_lock.c`).
The marker file, described in [Locks of Earlier Versions](#locks-of-earlier-versions), makes that
listing unnecessary.

Programs that list directories around a lock on SMB can still cause such stalls:

| What another program lists | 0.2.0 | B with the marker |
| --- | --- | --- |
| The caller’s directory, without a pause | 8 to 10 locks per second | 126 to 192, one stall in six runs |
| The caller’s directory, once a second | 164 to 204, no stall | 164 to 228, no stall |
| The directory with the stages, without a pause | 15 to 18 | 6 to 13, 12 or 13 stalls in each run |
| The directory with the stages, once a second | 167 to 205, no stall | 149 to 229, three stalls in six runs |

**Programs that lock once and exit.** The processes above lock many times.
A program such as `xflock run` lists the lock directory once to prune expired entries, whether or
not the marker is there. 0.2.0 does the same in the sibling directory.
Four such programs at a time, three runs of 90 s for each version, made 36 to 37 locks per second
with 0.2.0 and with B, and none stalled.
A variant that shared one pruning throttle for each lock was no better, so it was not adopted.
A much higher rate of such programs was not measured.

**Earlier versions.** Checked with 0.1.1 and 0.2.0 on Linux, macOS, Windows, and NFSv4.2:

- B finds a lock of either version and fails within 0.05 s with the error quoted above.
  After the clean-up that it describes, the next acquire works.
- The old version never gets a lock that B holds.
  It waits for its whole timeout and then says that the lock directory has an unexpected entry
  and is not a valid xflock lock.
- An old program that releases its lock while a B program is trying to acquire it can report
  leftover entries (`ForeignEntriesLeftoverError`), although it did release the lock.
  In a stress test, 176 of 971 releases did.

**Independent review.** A separate reviewer found no new way to get two holders in supported use,
and these problems, which are fixed in #33:

- The upgrade error told the reader to delete the whole lock directory.
  If a program of the new version had taken the lock by then, `rm -rf` gave two holders.
  It now names only the old record.
- The rule for sticky directories also refused a private team directory with mode `1770`.
  It now applies only to directories that everybody can write.
- In a Linux user namespace all foreign owners look the same, so that rule cannot protect there.
  This is documented as a limit.

A second review, of the changes made after the first, found no error in the locking. It asked for
the measurement of short-lived programs above, and found that going back to 0.2 on a Linux SMB
mount needs the marker deleted first, which is now documented.

## Known Issues and Limits

Nothing is known to be open for the choice of the layout.

**Explained: hangs on NFSv4.2 when a process is killed.** Both layouts have them.
Killing a process that uses a lock can make all other users of locks on that NFS mount wait in the
kernel, for up to 2 minutes.
Then they go on by themselves.
There were never two holders.

The test runs the kill test of 0.2.0 and of B in turn, never at the same time, and kills several
processes a second.
These are the results of eight runs of 20 minutes, six of them with the directory delegations that
Linux 7.0 turns on:

| | 0.2.0 | B |
| --- | --- | --- |
| Rounds with directory delegations | 1,269 | 1,269 |
| Hangs of over 100 s in them | 2 | 3 |
| Longest wait | 103 s | 118.5 s |
| Rounds without directory delegations | 522 | 522 |
| Hangs of over 100 s in them | 0 | 0 |
| Two holders at once, in all rounds | 0 | 0 |

- **Cause:** the NFS server grants a client a delegation on a directory, and the client does not
  keep it, most likely because the process that caused the request was killed.
  When another client renames in that directory, the server asks for the delegation back, and the
  first client answers that it does not know the directory.
  The server refuses the rename until the lease of 90 s is over.
  Traces show this at the start of all three hangs whose start they cover.
- **The layout makes no measurable difference.** Two against three hangs is too few to rank them.
- **What users can do:** turn directory delegations off on the clients.
  #33 documents this.
- **Shorter waits,** of up to about 15 s, come up without delegations too, and with both layouts.
- **A failed release:** in 3 of about 10,800 rounds, a release failed with `EREMOTEIO`, once with
  0.2.0 and twice with B. The client reports that when it gets the reply to a different request.
  Both layouts pass the error on, and the lock stays held while its process lives.
  This is tracked as `xf-t0vl`, apart from the layout.
- Earlier versions of this document first blamed delegations, then ruled them out, and gave 15 s as
  the longest wait. Those tests stopped the workers too early to see the end of a hang.

**Limits of B that are accepted, unless the review disagrees:**

| Limit | Basis | In the reference |
| --- | --- | --- |
| On Linux SMB, a program that lists the lock directory itself stalls the lock for 5 to 9 s at a time | Measured | Yes |
| On Linux SMB, `rmdir` of an idle lock directory, and going back to 0.2, need `.xflock` deleted first | Reproduced with simulated SMB | Yes |
| An old program that releases while a B program tries to acquire can report leftover entries, although it released | Measured | Yes |
| The rule for other users’ lock directories does not protect in a user namespace, or on an NFS export that maps all users to one | Reproduced for the namespace | Yes |
| On Linux SMB, a process that is suspended for more than an hour between its listing and the creation of the marker can leave the marker beside a new record of 0.2. A B program could then take a lock that 0.2 holds. Needs both versions in use at once, which is not supported | Reasoned | No |
| On Linux SMB with `noserverino`, a cached marker can hide a new record of 0.2 for about 1 s, if somebody deletes the marker and the lock directory while both versions are in use | Reasoned | No |
| If an administrator made the lock directory in a parent that the user cannot write, B accepts a permission error of `mkdir`, but not `EROFS`. Linux reports that the directory exists before either | Reasoned | No |

**Limits of both layouts:** killing a process on NFSv4 can make others on the same mount wait for up
to 2 minutes (above), which an acquire timeout cannot interrupt.
On Linux SMB, the lock of a crashed holder stays held until an operator
releases it, and a timeout does not name the holder.
Deleting the directory with the stages while the lock is in use can cause two holders.
In 0.2.0 that is the hidden sibling, and in B it is the lock directory itself.

**Not tested:** macOS and Windows as SMB clients, SMB between several machines, managed cloud
drives, and many short-lived programs a second on SMB.

## Options Considered

### Option A: Keep the Sibling Directory

**Description:** Today’s layout, with the fixes that it needs in any case (see
[Defects Found on the Way](#defects-found-on-the-way)).

**Pros:**

- `test -d job.lock` tells whether the lock is held, and an unlocked lock leaves only a hidden
  directory.
- Compatible with every released version.
- All evidence so far, including the weekly network runs, was collected with it.

**Cons:**

- Two names in the caller’s directory for each lock, two `.gitignore` patterns, and a naming
  rule for the sibling.
- Each lock cycle changes the caller’s directory, which other clients of a network drive have
  cached.
- A stray file in `job.lock/` blocks the lock until somebody removes it.
- The sibling looks disposable, but deleting it with `rm -rf` while the lock is in use can
  cause two holders.
- `foo` and `.foo` share one sibling directory.

### Option B: One Directory with `held/`

**Description:** The proposed design.

**Pros:**

- One lock is one directory, with one name and one `.gitignore` pattern.
- After first use, xflock does not add or remove anything in the caller’s directory.
  Programs that scan it cost an NFS server far less, and on SMB they no longer slow the lock down.
- Twice as fast on Windows when several processes compete.
- Permissions belong to the lock.
  An administrator can prepare a lock directory for several users, also in a directory that
  they cannot write.
- A stray file in `job.lock/` does not block the lock.
  In `held/` it still does.
- A plain `rmdir job.lock` is refused by the file system while the lock is held or waited for,
  and works when it is idle.

**Cons:**

- The existence of `job.lock` no longer means that it is held.
  Scripts must test `job.lock/held` or run `xflock inspect`.
- An idle lock leaves a visible directory that looks like a stale lock and invites `rm -rf`.
- Cannot share a lock with a released version.
  Users must stop, clean up, and upgrade together.
- Needs the rule for sticky directories, which refuses some uses that released versions
  accept.
- 5 to 11% slower on local Linux file systems, or 0.02 to 0.04 ms for each lock.
- On Linux SMB it needs a marker file, so `rmdir job.lock` is refused there even when the lock is
  idle, and going back to 0.2 needs the marker deleted.
  A program that lists `job.lock/` itself can stall the lock for some seconds.
- A wide change to the specification, three ports, and their tests.

### Option C: One Directory with `held/` and `staging/`

**Description:** As B, but the stage, retire, and clean entries are in a permanent
`job.lock/staging/`.

**Pros:**

- Tidier to look at.
- On Linux SMB it stalled less often than B without the marker, but it did stall.

**Cons:**

- Two permanent directories for each lock, so a plain `rmdir job.lock` does not work.
- One more directory that can be deleted while it is in use.
- The rename goes from one directory to another.
  That was slower than B on Linux, and half as fast on Windows with several processes.

### Eliminated Options

- **Staging directly inside today’s lock directory:** the commit can never succeed.
- **One hidden `.xflock/` directory shared by all locks in a directory:** still changes the
  caller’s directory on each cycle, and locks of different users then share one directory.
- **No work directory, stages directly in `<parent>`:** pruning would have to scan the caller’s
  directory.
- **Remove the sibling when it is idle:** tried before `v0.1.0` and removed in commit
  `e6007ea`. A directory that comes and goes while others use it fails in ways that differ
  between file systems.

## Defects Found on the Way

These concern the layout of the released versions and need a decision even if nothing else
changes.

1. **Another user can break a lock in `/tmp`.** Described in
   [Other Users in `/tmp`](#other-users-in-tmp).
   Reproduced with the Python port, on 0.1.1 and 0.2.0.
   The Rust and TypeScript ports accept an existing sibling directory in the same way, by
   reading the code.
   The reference says that xflock is not for untrusted users in one sticky directory, but also
   that the protocol fails closed there, which is wrong.
2. **`foo` and `.foo` share one sibling directory.** New in 0.2.0 (`42abe41`).
   The specification argues that this is safe because only a holder prunes, but a holder of
   `foo` can prune the stage of a waiter for `.foo`.
   That was reproduced and is harmless on Linux.
   On Windows, a rename through an open handle could then move away a lock that was just
   published.
   That part is reasoned, not reproduced, and needs a waiter that was suspended for more than an
   hour.
3. **The documentation understates the risk of deleting the sibling.** It gives stale handles
   as the reason not to delete it while the lock is in use.
   With `rm -rf` in a loop against four workers, the measured result was two holders: 44 times
   in 8 s on ext4. A plain `rmdir` caused none.

## Recommendations

Adopt Option B with the marker file in `v0.3.0`.

- It never had two holders in any test, and it is as fast or faster where
  locks are slow (Windows, NFSv4, SMB). The cost on local Linux file systems is a few hundredths of a
  millisecond.
- Its strongest gain is that the caller’s directory stays still.
  The strongest argument against it is that the existence of the lock path stops meaning anything.
- Option C is not recommended.
  It was slower on most platforms, and it stalled on SMB too.
- Option A stays reasonable if scripts that test for the lock path matter more than the gains.
  The [defects above](#defects-found-on-the-way) then need fixes in it.

Decisions for the owner:

1. Adopt B, or keep today’s layout.
2. May the existence of the lock path stop meaning that the lock is held?
3. May a lock directory of another user in `/tmp` and similar directories be refused, which
   released versions accept?
4. May an existing directory with other files be used as a lock path?
   Released versions refuse it as `not_a_lock`. B uses it and leaves its files alone.

## Next Steps

- [x] Implementation in Python, Rust, and TypeScript, with specification and documentation, as a
  pull request stacked on this one
- [x] Benchmark and the network, disk-format, and separate-machine tests in CI
- [x] Independent review of the design and the implementation
- [x] Second review, of the changes made after the first
- [x] Explain the hangs on NFSv4.2, and compare both layouts
- [ ] Owner’s decision

## Methodology

- An independent design opinion was written without knowledge of the author’s first view, which
  was to keep today’s layout.
  It came to the opposite conclusion, and the author changed the recommendation.
- Local experiments ran on Linux 6.18 (ext4, tmpfs, xfs, btrfs, and overlayfs) with a Python
  prototype: races for one publish, the project’s overlap harness with and without `SIGKILL`,
  hand deletion, stray files, and several users.
  No overlaps occurred in supported use of either layout.
- In the speed table, “no clear difference” means that the ranges over six rounds overlap.
- The stall test starts a new Samba server and two new mounts for each case and samples the state
  of each process every 0.1 s.
  An earlier version of it stopped watching after 20 s and reported a permanent hang, which was
  wrong.

## References

- [xflock specification](../../xflock-spec.md)
- [xflock reference: first-principles derivation](../../xflock-reference.md#first-principles-derivation-token-named-owner-files)
- [xflock implementation notes: verification boundary](../../xflock-notes.md#verification-boundary)
- [Network file system QA runbook](../../network-fs-qa.md)
- [Linux `fs.protected_regular`](https://docs.kernel.org/admin-guide/sysctl/fs.html#protected-regular)
  (kernel documentation)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
