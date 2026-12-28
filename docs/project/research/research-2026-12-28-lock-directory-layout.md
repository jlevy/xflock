# Research: Where the Staging Directory Should Live

**Date:** 2026-12-28 (last updated 2026-12-28)

**Author:** Claude (LLM), for review by the project owner

**Status:** In Progress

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

An idle lock is an empty directory.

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
> earlier on this lock, delete `<path>` and, if present, `<parent>/.<name>.locktmp`, upgrade
> those programs to xflock 0.3 or later, and run this again

The check is sound because an old client can publish only onto an absent or empty `job.lock/`,
and the new client’s stage keeps the directory non-empty from before the listing until `held/`
exists.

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
So the design adds a rule, modelled on Linux’s `fs.protected_regular`: in a sticky
directory, refuse a lock directory that belongs neither to this user nor to the owner of the
sticky directory.
“This user” is the owner that the file system reports for the record that the process has just
written, because an NFS server can map users.
The rule would close the hole in today’s layout too.

It has a price.
Two different users who share a lock directly in `/tmp` are refused at once, unless an
administrator prepared the lock directory.
Today they can share it until a holder dies.

### Results in CI

*Pending. The implementation is stacked on this pull request; its CI runs supply this section:
the platform matrix, NFS and SMB, disk formats, separate machines, and a benchmark against
today’s layout.*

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
- After first use, xflock never changes the caller’s directory.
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
- A wide change to the specification, three ports, and their tests.

### Option C: One Directory with `held/` and `staging/`

**Description:** As B, but the stage, retire, and clean entries are in a permanent
`job.lock/staging/`.

**Pros:**

- Tidier to look at.
- On Linux SMB, pruning lists only `staging/`, not the parent of the directory that comes and
  goes.

**Cons:**

- Two permanent directories for each lock, so a plain `rmdir job.lock` does not work.
- One more directory that can be deleted while it is in use.
- The rename goes from one directory to another.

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

Provisional, until the CI results are in: adopt Option B in `v0.3.0`.

- If listing the lock directory on Linux SMB hangs or stalls under contention, use Option C.
- If scripts that test for the existence of the lock path matter more than the gains, keep
  Option A and fix the defects above.

Three choices are the owner’s whatever the results are:

1. Whether the existence of the lock path may stop meaning that the lock is held.
2. Whether to refuse a lock directory of another user in a sticky directory, which released
   versions accept.
3. Whether B or C, if both pass.

## Next Steps

- [ ] Complete the implementation in Python, Rust, and TypeScript, with specification and
  documentation, as a pull request stacked on this one
- [ ] Run the benchmark and the network, disk-format, and separate-machine tests in CI
- [ ] Record the results here and settle the recommendation
- [ ] Independent review of the design and the implementation
- [ ] Owner’s decision

## Methodology

- An independent design opinion was written without knowledge of the author’s first view, which
  was to keep today’s layout.
  It came to the opposite conclusion, and the author changed the recommendation.
- Local experiments ran on Linux 6.18 (ext4, tmpfs, xfs, btrfs, and overlayfs) with a Python
  prototype: races for one publish, the project’s overlap harness with and without `SIGKILL`,
  hand deletion, stray files, and several users.
  No overlaps occurred in supported use of either layout.
- Statements about other platforms are marked as reasoned until CI has confirmed them.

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
