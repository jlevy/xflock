# xflock Design: First-Principles Derivation and Trade-Offs

Last updated: 2026-12-28\
Human oversight: Joshua Levy ([github.com/jlevy](https://github.com/jlevy),
[x.com/ojoshe](https://x.com/ojoshe))\
Model credit: Neon, with review by Fable 5.2 and Astra 6.3

This document derives the `xflock` locking protocol from first principles and explains
why simpler or alternative designs break at each decision fork.
It assumes familiarity with the problem framing, kernel-lock failure catalog, prior-art
comparison, and operational boundaries in [`xflock-reference.md`](xflock-reference.md).
For exact RFC 2119 rules and `XF-*` requirement IDs, see
[`xflock-spec.md`](xflock-spec.md); for per-language runtime details and verification
records, see [`xflock-notes.md`](xflock-notes.md).

**Format status:** Releases `v0.1` and `v0.2` ship wire format **`f01`** (the sibling
sidecar layout `<parent>/<name>/` with `<parent>/.<name>.locktmp/`).
Forks 1 through 6 below apply to both `f01` and the proposed **`f02`** container layout.
[Fork 7](#fork-7-on-disk-layout-and-the-f02-container-design) evaluates the directory
layout alternatives from first principles and explains why the proposed **`f02`**
flat-container layout with a universal `.xflock-f02` marker improves on both `f01` and
earlier container prototypes.

* * *

## Physical Constraints of Portable Filesystems

Every mechanism in `xflock` follows from six constraints (`PC1`–`PC6`) shared across
Linux, macOS, Windows, local block filesystems, FAT and exFAT, default-option `hard`
NFSv3/v4, and SMB 3.0:

- **`PC1` — No portable compound primitives:** Operating systems expose neither atomic
  `create_dir_with_file(path, record)` nor conditional `rename_if_inode_equals` or
  `rmdir_if_inode_equals`.
- **`PC2` — File-level exclusivity and swap primitives are incomplete or non-portable:**
  POSIX `rename(file_a, file_b)` silently overwrites an existing `file_b`. No-replace
  file rename (`RENAME_NOREPLACE` on Linux, `RENAME_EXCL` on macOS) is absent from all
  NFS wire versions (Linux `fs/nfs/dir.c:nfs_rename` rejects non-zero flags with
  `-EINVAL` on NFSv3 and NFSv4) and rejected by macOS exFAT (`ENOTSUP`). Atomic swap
  (`RENAME_EXCHANGE`) is absent on NFS, SMB, FAT, exFAT, and Windows. Hard links
  (`link(2)`) fail on FAT and exFAT and are unsupported or non-atomic on many SMB shares.
- **`PC3` — Directory `rename` onto a non-empty target fails atomically everywhere:**
  Renaming a populated directory onto a target path (`rename(2)` on POSIX,
  `MoveFileExW(src, dst, 0)` without `MOVEFILE_REPLACE_EXISTING` on Windows) succeeds
  when the target is absent, atomically replaces an empty directory on local POSIX and
  NFS, fails on Windows NTFS and macOS SMB when *any* existing directory (even empty)
  occupies the target (SMB2 `FILE_RENAME_INFORMATION` rejects existing targets; Linux
  `cifs.ko` `cifs_rename2()` emulates replacement by removing an empty directory and
  retrying), and fails atomically everywhere when the target is a non-empty directory
  (or a regular file or symlink, returning `ENOTDIR` on POSIX and `EEXIST` under
  `MoveFileExW(..., 0)`). `rmdir(2)` likewise fails atomically whenever a directory is
  non-empty.
- **`PC4` — Network caches, lost replies, synthetic inodes, and handle renames break
  naive assumptions:** Default NFS mounts cache directory attributes and entries
  (`acdirmin` defaults to 30 s on Linux) and NFSv4.1+ mounts on Linux 7.0+ enable
  directory delegations by default; an RPC reply can be lost after the server commits a
  `RENAME`; FAT, exFAT, automounters, and Linux SMB `noserverino` reload or synthesize
  inode numbers; and Samba renames directories through open handles rather than path
  lookups.
- **`PC5` — Listing a concurrently mutated SMB directory stalls Samba and can hang Linux
  `cifs.ko`:** Under Samba (`source3/lib/g_lock.c`), `listdir` on a directory undergoing
  concurrent `mkdir`, `rename`, or `unlink` triggers Samba’s internal record-lock retry
  backoff (`5 + random % 5` s per stall). On Linux 7.0 `cifs.ko`, listing or opening
  files inside a contended lock directory can hang all contenders in uninterruptible
  sleep until reboot.
- **`PC6` — Cross-directory `rename` contends across two parents:** When
  `src_parent != dst_parent`, Linux VFS (`fs/namei.c:lock_rename`) acquires the
  superblock-wide `s_vfs_rename_mutex`, Windows NTFS contends across two parent
  directories, and NFSv4.2 invalidates two directory delegations. Same-directory `rename`
  locks one directory.

Ignoring any one of `PC1`–`PC6` admits concurrent holders, strands locks permanently after
a crash, or causes multi-second stalls under real network load.

* * *

## Fork 1: Publication Primitive (Why Staged Directory Rename)

**Choice:** Write and flush `owner-<token>.json` inside a private `stage-<token>/`
directory, publish it with one atomic `rename(stage-<token>/, <held_dir>)` (`PC3`, with
explicit `XF-PUB-06` `rmdir` of an unlocked empty `<held_dir>` for Windows NTFS and macOS
SMB), and verify publication by setting the timestamp of `<held_dir>/owner-<token>.json`
by path (`XF-PUB-05`, `PC4`).

### Why not a single lock file created with `open(O_CREAT | O_EXCL)`?

`O_CREAT | O_EXCL` creates an *empty* file (`PC1`).
Between `open` and `write`, a `SIGKILL` or power cut leaves a 0-byte file with no owner
metadata.
Readers cannot tell whether a 0-byte file belongs to a live process mid-write or a dead
process that crashed before writing, so automatic crash recovery must either guess with a
timer (unsafe) or block forever (stranding the lock).
On NFSv3 and SMB, a lost `CREATE` reply (`PC4`) compounds the problem: the caller
retries, gets `EEXIST`, and cannot prove the empty file is its own.
Releasing or reclaiming a single lock file by `unlink(lock)` also opens an ABA race
unless the filesystem supports `RENAME_EXCHANGE` (`PC2`).

### Why not write a temp file and publish with `link(temp, lock)`?

Hard links avoid the empty-file window, but `link(2)` fails on FAT and exFAT (`EPERM` or
`ENOTSUP`) and is unsupported or non-atomic on many SMB servers (`PC2`).
On NFSv3, a lost `LINK` reply returns `EEXIST` on retry even when the server created the
link (`PC4`), forcing link-count (`st_nlink`) heuristics that break on filesystems that
report synthetic link counts.
Hard links do not fix the single-file `unlink(lock)` ABA race either (`flufl.lock` uses
`link(2)` and still has documented ABA races; eliminating ABA with `link(2)` requires
abandoning a single lock file for a multi-file doorway such as
`filelock.StrictSoftFileLock`, which in turn requires `noac` on NFS).

### Why not `renameat2(RENAME_NOREPLACE)` or `renameatx_np(RENAME_EXCL)`?

No-replace file rename is unavailable across all NFS versions (`fs/nfs/dir.c:nfs_rename`
rejects non-zero flags with `-EINVAL` on NFSv3 and NFSv4) and rejected by macOS exFAT
with `ENOTSUP` (encountered by `uv` in `astral-sh/uv#16859`, `PC2`).
On Windows, although Win32 `MoveFileExW(..., 0)` supports no-replace file renames,
pure-Node `fs.renameSync` passes `MOVEFILE_REPLACE_EXISTING`; more fundamentally, even on
filesystems that support no-replace file rename, releasing or reclaiming a single lock
file without `RENAME_EXCHANGE` still suffers the `unlink(lock)` ABA race (`PC1`, `PC2`).

### Why not bare `mkdir(<held_dir>)` followed by writing `owner-<token>.json`?

Bare `mkdir` recreates the same empty-marker window as `O_CREAT | O_EXCL` (`PC1`).
Worse, POSIX `rename(non_empty_dir, empty_dir)` overwrites an empty directory without
error on local POSIX and NFS (`PC3`), so an empty directory can never safely represent a
held lock.
Staging `owner-<token>.json` *before* renaming `stage-<token>/` guarantees that every
published lock is born non-empty and self-describing from its first visible instant.

### Why default to `fsync=True` when `rename` is already atomic?

Directory rename atomicity orders metadata visibility, not file-data durability.
Overwriting an *existing* file triggers ext4’s `auto_da_alloc` implicit data flush;
renaming a directory onto a *non-existent* target does not.
In loopback ext4 power-cut tests with `fsync=False`, holds aged 6–36 seconds left a
0-byte `owner-<token>.json` on disk after power loss (see
[`xflock-notes.md`](xflock-notes.md#default-durability-fsynctrue)).
A 0-byte record fails closed forever as `"invalid"` and blocks earlier-boot reclaim.
Flushing `owner-<token>.json` and `stage-<token>/` costs ~0.9–2 ms paid once per
acquisition in Python and Rust on local SSDs (in TypeScript on macOS, Node/libuv routes
`fs.fsyncSync` through `fcntl(F_FULLFSYNC)` at ~10–40 ms per call, twice per acquire;
see [`xflock-reference.md`](xflock-reference.md#performance-durability-and-timeouts)).
Callers running latency-sensitive local try-lock loops can pass `fsync=False` explicitly.

### Why touch `owner-<token>.json` by path after `rename` succeeds?

Samba renames directories through an open handle rather than re-resolving the source path
(`PC4`).
Linux `cifs.ko` sends `CREATE`, `SET_INFO`, and `CLOSE` in one SMB2 compound request; if
the Samba `smbd` worker serving the client is delayed after opening `stage-<token>/`, a
holder can prune that expired stage and release the lock, after which Samba 4.19 and 4.23
move the now-empty directory into `<held_dir>` and report success.
Setting the timestamp of `<held_dir>/owner-<token>.json` by path (`XF-PUB-05`) forces a
server-side check that the record arrived before `acquire` returns a lock handle.
If the file is absent, the acquirer removes the empty directory, re-stages with a fresh
token, and retries.

* * *

## Fork 2: Owner Naming and Retirement (Why `owner-<token>.json` and `retire-<attempt_id>.json`)

**Choice:** Name the sole file inside `<held_dir>` `owner-<token>.json` using a
UTC-timestamped token with 96 bits of cryptographic entropy.
Release and dead-owner reclaim never rename `<held_dir>` itself (`PC1`, `PC3`).
Instead, every retirement runs three steps:

```text
1. rename(<held_dir>/owner-<token>.json, <staging>/retire-<attempt_id>.json)
   # On ENOSPC or EDQUOT (full disk): unlink(<held_dir>/owner-<token>.json)
2. rmdir(<held_dir>)          # ignores ENOENT; off Linux SMB, non-empty without a successor raises ForeignEntriesLeftoverError
3. unlink(<staging>/retire-<attempt_id>.json)
```

### Why not a fixed filename `owner.json` inside `<held_dir>`?

A fixed filename destroys ABA safety (`PC1`).
Suppose actor 1 verifies that holder A is dead (or holder A begins releasing), then
pauses during GC, laptop sleep, or a network stall.
Meanwhile actor 2 removes A’s lock and successor B acquires `<held_dir>/owner.json`.
When actor 1 resumes and renames or unlinks `<held_dir>/owner.json`, it removes B’s live
owner file and admits a second holder.
Encoding `<token>` in the filename turns `rename(<held_dir>/owner-<tokenA>.json, ...)`
into a server-atomic compare-and-swap on `<tokenA>`: once B replaces `<held_dir>` with
`owner-<tokenB>.json`, actor 1’s rename gets `ENOENT` or `ESTALE` and leaves B untouched.

### Why not rename `<held_dir>` directly to a retired name on release?

Renaming `<held_dir>` suffers the same ABA race one level up: a delayed actor that
inspected dead holder A at `<held_dir>` resumes after B acquires `<held_dir>` and moves
B’s live directory aside.
Blocking that race under directory-rename release requires deterministic tombstone
directories, hazard-pointer guard files, guard-liveness scans, and minutes of
post-release clutter.
Retiring only `owner-<token>.json` eliminates ABA by construction with zero tombstones
and zero hazard guards; a delayed `rmdir(<held_dir>)` fails atomically with `ENOTEMPTY`
against B’s non-empty directory (`PC3`).

### Why rename to `retire-<attempt_id>.json` instead of calling `unlink` directly?

In-place `unlink(<held_dir>/owner-<token>.json)` is ABA-safe, yet breaks two operational
properties:

1. **NFS `.nfsXXXX` silly-rename jamming:** If a waiter has `owner-<token>.json` open for
   inspection on NFSv3 or NFSv4 when the holder unlinks it in place, the NFS client
   silly-renames the open file to `.nfsXXXX` *inside `<held_dir>`*. That keeps
   `<held_dir>` non-empty and stalls contenders until the reader closes its descriptor.
   Renaming `owner-<token>.json` out into `<staging>/retire-<attempt_id>.json` first
   keeps `<held_dir>` clean; any `.nfsXXXX` created when unlinking the receipt lives
   harmlessly in `<staging>` and is ignored by strict protocol filename patterns.
2. **Exact single-winner proof across lost replies (`PC4`):** Each retirement call uses a
   fresh `<attempt_id>`. On NFSv3 or NFSv4.0, if step 1 commits on the server and its
   reply is lost (causing kernel RPC retransmission or caller retry to return `ENOENT`
   or another error), step 6 of `XF-RET-01` reconciles *any* error from step 1 against
   the caller’s own `retire-<attempt_id>.json`. Finding its `<token>` inside its own
   receipt proves that *this* caller retired the lock (`release` returns `true`; rivals
   return `false` and scoped helpers report `LockLostError` accurately).

When a full XFS or btrfs filesystem rejects step 1 with `ENOSPC` or `EDQUOT` (because
inserting a new directory entry needs a block), `xflock` falls back to in-place `unlink`
(`XF-RET-02`) so a holder is never trapped unable to release its lock on a full disk.

### Why not bind `(st_dev, st_ino)` on the lock handle?

Inode numbers are unstable across the supported filesystem matrix (`PC4`).
FAT and exFAT reload synthetic inodes, automounters and NFS remounts can change `st_dev`,
and Linux `cifs.ko` automatically falls back to client-generated inode numbers
(`noserverino`) whenever it distrusts server inodes.
Token-named retirement works without ever comparing an inode number.

### Why does Windows retirement need `CreateFileW` without `FILE_SHARE_DELETE`?

On NTFS, `MoveFileExW` opens the source file with `FILE_SHARE_DELETE`.
Two concurrent callers retiring the same `owner-<token>.json` on Windows can therefore
both open the same MFT entry, both succeed in renaming it, and both report `true`,
masking `LockLostError`.
Opening `owner-<token>.json` with `DELETE` and `FILE_SHARE_READ | FILE_SHARE_WRITE`
(omitting `FILE_SHARE_DELETE`) and renaming via
`SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=0)` enforces a single winner
on NTFS.
Pure-Node TypeScript lacks Win32 FFI and documents this as a Windows boundary in
[`conformance/fs-policy-matrix.md`](../conformance/fs-policy-matrix.md).

### Why leave foreign entries inside `<held_dir>` instead of deleting them on release?

If Finder (`.DS_Store`), Windows Explorer (`Thumbs.db`), an indexer, or a misdirected
program drops an unrelated file into `<held_dir>`, blindly unlinking it destroys unknown
user data.
Retiring `owner-<token>.json` first guarantees the holder is never trapped; `rmdir` then
leaves the foreign entries intact, blocks new acquisitions fail-closed, and (off Linux
SMB) reports the exact leftover names via `ForeignEntriesLeftoverError`.

* * *

## Fork 3: Failure Model and Liveness (Why Conservative Local Reclaim, Not TTL Leases)

**Choice:** Fail-closed mutex.
Automatic reclaim (`reclaim_dead=True`) runs only when a holder is proven dead on *this
machine* (`host` and HMAC-keyed `machine_id`, where `machine_id` must be non-null and
equal on Windows and for POSIX earlier-boot reclaim under `XF-LIV-02`, and on POSIX
within the same verified `boot_id` must match with any present-versus-`null` mismatch
failing closed to `unknown` under `XF-LIV-01`) and in *this PID namespace* (on Linux),
verified by process start time or ticks and zombie checks—or from an earlier boot on a
verified local-only filesystem with a 60-second boot-time margin.
Remote-host crashes, container restarts, and Linux SMB crashes stay fail-closed until an
operator explicitly releases the verified token.

### Why not use a TTL or mtime heartbeat lease?

A timer-based lease (`flufl.lock`, `proper-lockfile`, `filelock.SoftFileLease`) is not a
mutex unless the protected storage target checks monotonic **fencing tokens**.
Without storage-side fencing, a live holder paused by `SIGSTOP`, garbage collection, swap
pressure, VM live migration, or laptop sleep wakes up after its lease expires and writes
concurrently with the successor that broke its lock.
Wall-clock leases also fail under cross-host clock skew, NTP jumps, DST bugs, and FAT’s
2-second local-timezone `mtime` granularity.
Workloads that require unattended cross-host failover belong on a fenced transactional
database or native object-store conditional writes (`If-None-Match` or
`ifGenerationMatch`).

### Why not check only `host` and `kill(pid, 0)`?

Each additional field closes a concrete false-reclaim or stranded-lock failure mode:

- **PID reuse requires `start` (boot ticks or kernel creation time):** A dead holder
  whose PID was reassigned to a newer unrelated process still looks alive to
  `kill(pid, 0)` and would strand the lock until `start` (`recorded < live`) proves PID
  reuse.
- **Zombie processes require `/proc/<pid>/stat` or `proc_pidinfo` state checks:** A
  terminated process whose parent has not called `wait()` still responds to `kill(pid, 0)`
  as alive and would strand recovery unless dead zombies are detected. On Linux
  (`XF-LIV-04`), `/proc/<pid>/stat` state `Z` applies only to the thread-group leader, so
  `Z` with `num_threads > 1` is still classified `alive`; only `Z` with
  `num_threads <= 1` (or `X` / `x`) proves the process dead.
- **Windows `kill(pid, 0)` requires Win32 process APIs:** CPython’s `os.kill(pid, 0)` on
  Windows sends `CTRL_C_EVENT` rather than probing liveness, and `GetExitCodeProcess`
  alone cannot tell a live process from an exited process that returned exit code `259`
  (`STILL_ACTIVE`) while another handle remains open; Windows therefore checks
  `OpenProcess`, `WaitForSingleObject`, and `GetProcessTimes`.
- **Cloned hostnames and containers require `machine_id`, `boot_id`, `pidns`, and
  `timens`:** Containers routinely share PID `1` and identical hostnames; Linux PID
  namespace inode numbers (`pidns`) are recycled across host reboots (restricting
  earlier-boot reclaim to Linux’s initial PID namespace `pid:[4026531836]`); time
  namespaces (`timens`) shift boot-relative ticks; and bind-mounted
  `/proc/sys/kernel/random/boot_id` must be verified against `/proc`’s `st_dev` and
  `/proc/self/mountinfo`.

### Why read `host` and `machine_id` live instead of caching them?

Only process-immutable values (`boot_id`, `pidns`, `timens`, own start time) are cached
per fork generation.
Both `host` and `machine_id` are read live on every acquire *and* every liveness probe,
because hostname and machine ID can rotate in a running process after a DHCP change or a
VM RAM-snapshot clone; caching them would let a cloned process misidentify a sibling
VM’s live lock as its own.

### Why gate earlier-boot reclaim behind a verified local-only filesystem check?

Cloned VMs, CI runners, and microVM images on a shared NFS or `9p` mount frequently boot
from one disk image with identical `/etc/machine-id` and hostname, yet distinct kernel
`boot_id` UUIDs.
Without a local-filesystem gate, VM 2 seeing VM 1’s different `boot_id` would conclude
VM 1’s lock came from an earlier boot and steal a live lock.
Checking `statfs` magic alone is insufficient because `9p` passthrough can report the
host filesystem’s magic; Linux therefore cross-checks both `statfs` magic and
`/proc/self/mountinfo` `fstype` (resolved via `O_PATH` in Python and Rust, or
`O_RDONLY | O_NONBLOCK` in pure-Node TypeScript, and `/proc/self/fdinfo/<fd>` `mnt_id`),
and requires the token’s UTC timestamp to precede this boot time by at least 60 seconds.

### Why refuse synthetic `XFLOCK_INSTANCE_ID` overrides for containers?

An environment-variable override duplicated across replicas, shared during a rolling
deploy, inherited into a nested `unshare` or sandbox namespace, or overlapped during a
Kubernetes `CronJob` controller edge case silently authorizes live-lock theft.
Keeping cross-container restarts fail-closed avoids false positives inside a general
filesystem library.

* * *

## Fork 4: Staging Retention and Cleanup (Why Detach-First Pruning and Persistent Admin Directories)

**Choice:** Prune only as the current lock holder (`XF-PRN-05`, avoiding N-waiter
`scandir` contention), throttle pruning per process (skipping `timeout=0`), retain
abandoned `stage-*`, `retire-*`, and `clean-*` entries (plus `.init-*` in `f02`) for 1
hour measured on the filesystem’s clock, process at most 64 candidates per pass, verify
expired records under `XF-PRN-04` before deletion (retaining non-empty unreadable
records), and prune an expired `stage-<token>/` by renaming it to `clean-<id>/` *before*
unlinking `owner-<token>.json`.
Never remove the sidecar or container directory automatically.

### Why not unlink `stage-<token>/owner-<token>.json` in place and then `rmdir`?

If a paused acquirer wakes up between `unlink(stage-<token>/owner-<token>.json)` and
`rmdir(stage-<token>/)`, its pending `rename(stage-<token>/, <held_dir>)` publishes an
empty directory.
Renaming `stage-<token>/` to `clean-<id>/` first detaches the original path atomically,
so the paused acquirer’s `rename` fails with `ENOENT` on path-based filesystems (on
Samba, where a handle-based rename can still move the emptied directory, the post-publish
`XF-PUB-05` timestamp check in Fork 1 catches and retries it).

### Why prune stages by age instead of probing the waiter’s PID?

Staging directories belong to uncommitted contenders that may live on remote hosts, in
other containers, or on Linux SMB mounts where opening active peer files collides with
SMB sharing modes (`PC5`).
Age-based pruning never opens active or recent (<1 h) staging records and never probes
waiter PIDs, avoiding liveness false positives and active-contention file opens.
Only after an entry ages past 1 hour does the holder read its record strictly to satisfy
`XF-PRN-04` (deleting valid or 0-byte crash records while keeping non-empty unreadable
entries).
A legitimate waiter paused past 1 hour whose stage was detached re-stages with a fresh
token on wake-up.

### Why keep the sidecar or container directory after release instead of removing it?

Removing and recreating a shared parent directory while contenders race inside it causes
stale filehandle (`ESTALE`) loops, negative dentry caching, and directory-delegation
failures (`PC4`) that behave differently across NFSv3, NFSv4, SMB, macOS, and Windows.
Keeping one persistent directory avoids those cross-mount races.

* * *

## Fork 5: Representation, Contention Policy, and Staging Scope

Several smaller protocol boundaries have obvious simpler or feature-richer alternatives
that fail under portability or cross-language parity.

### Why UTC and base36 tokens instead of UUIDv4, UUIDv7, or ULID?

Every token matches `<YYYYMMDD>T<HHMMSS>Z-<ffffff>-<base36>` (`XF-TOK-01`, with writers
emitting at least 96 bits of cryptographic entropy under `XF-TOK-03`, producing up to 43
characters).
Although `xflock` tokens are longer than ULIDs (26 characters) or UUIDs (36 characters),
they combine three properties neither provides together:

1. **Human-readable microsecond UTC timestamp:** Sorts entries chronologically in `ls`
   and provides `token_utc_time` for the `XF-LIV-02` 60-second earlier-boot margin
   without relying on filesystem `mtime` (which FAT rounds to 2-second local time and NFS
   servers may skew).
2. **96 bits of random entropy in compact lowercase base36:** More collision margin than
   ULID (80 bits) or UUIDv7 (74 bits), and shorter than hexadecimal (19 versus 24
   characters for 96 bits) to preserve Windows `MAX_PATH` headroom.
3. **Case-insensitive safety:** Unlike mixed-case Base62 or Base64, strictly lowercase
   ASCII alphanumerics in the random suffix never collide on case-insensitive APFS, NTFS,
   or SMB volumes (Crockford Base32 ULIDs are also case-insensitive, but lack a
   human-readable microsecond prefix and carry less random entropy).

### Why a restricted escape-free flat JSON grammar instead of full JSON or `key=value`?

`owner-<token>.json` (`XF-JSN-01`) is valid JSON—so operators can read it with `cat` or
`jq`—restricted to one flat object of printable ASCII without escape sequences and
integers up to `2^53 - 1`.
Full JSON allows silent divergence across parsers (JavaScript truncating 64-bit integers
past `2^53 - 1`, differing duplicate-key handling, surrogate-pair escapes, trailing
garbage) and forces Rust to depend on a JSON parser crate (`serde_json`), breaking the
zero-third-party-runtime-dependency goal.
Forbidding control characters and escapes also prevents terminal-escape injection when
error messages display hostnames or lock metadata.
Plain `key=value` text would lose `jq` compatibility and still require defining quoting
and newline rules.

### Why jittered polling instead of FIFO ticket queues or directory-change watchers?

- **Why not FIFO ticket queues (like Lamport doorway files)?** Queueing waiters on disk
  turns every crashed remote waiter into a head-of-line blocker unless the protocol
  invents cross-host waiter liveness inference (which re-introduces Fork 3’s unsafe
  timers), and multiplies directory mutations and listings (`PC5`).
- **Why not `inotify`, `kqueue`, or `ReadDirectoryChangesW`?** On Linux and macOS,
  `inotify` and `kqueue` only observe local VFS mutations and do not fire for remote
  changes committed by peer hosts on NFS or SMB (`PC4`). Windows `ReadDirectoryChangesW`
  does send `SMB2_CHANGE_NOTIFY` over SMB, yet still does not cover NFS, overflows its
  64 KB network buffer (`ERROR_NOTIFY_ENUM_DIR`), cancels on SMB reconnect, and behaves
  inconsistently across non-Windows SMB servers. Polling with jittered intervals
  (`U(0.5, 1.5)`) works identically locally and over networks without thundering herds.
- **Why non-reentrant and exclusive-only?** Reentrant locks mask accidental recursive
  locking bugs inside one process and require tracking lock depth alongside fork and
  thread state; shared reader-writer locks need multi-holder accounting and fencing
  across crashes, which fits a database or dedicated RW protocol rather than a directory
  mutex.

### Why per-lock staging instead of one shared staging directory (`/tmp/.xflock/` or `<parent>/.xflock/`)?

- **`/tmp/.xflock/`:** `/tmp` is frequently on a different filesystem (`tmpfs`) from the
  lock path, so `rename(stage, <held>)` fails with `EXDEV`. Even on the same mount, `/tmp`
  is a shared sticky world-writable directory across unrelated OS users.
- **`<parent>/.xflock/`:** Sharing one sidecar across all locks in `<parent>` retains
  cross-directory `rename` (`PC6`), mutates `<parent>` on every cycle, breaks when
  different OS users own separate locks in the same directory, and mixes pruning across
  unrelated locks.

* * *

## Fork 6: Network Filesystem Realities (NFSv3/v4, Linux SMB, and FUSE)

### Why handle default-option NFS caches instead of requiring `noac`?

Requiring `noac` and `lookupcache=none` disables client attribute and lookup caching for
the entire mount, slowing every unrelated program on that mount and failing on managed
environments where callers do not control mount options.
`xflock` instead treats a contradiction between a failed publish `rename` and an `inspect`
(for example `rename` reporting occupied while `lstat` reports absent, empty, or `ESTALE`
under Linux 7.0 NFSv4 directory delegations, `PC4`) as a cache-invalidation trigger:
refresh timestamps (`utimensat(..., NULL, AT_SYMLINK_NOFOLLOW)`) and drain `listdir` on
the parent only when a contradiction occurs.

### Why forbid listing `<held_dir>` and opening records on Linux SMB (`XF-INS-05`)?

On Linux 7.0 `cifs.ko` against Samba (`PC5`), 5 of 2,225 listings of a contended lock
directory hung all publishing and releasing processes in uninterruptible sleep until
reboot, and opening a record stalled for over 75 seconds even with `nohandlecache` (see
[`xflock-notes.md`](xflock-notes.md#runtime-behavior-performance-and-ownership)).
Separately, `SIGKILL` during `open` triggers a Linux client bug
(`smb2_handle_cancelled_mid()` looks up the tree ID in an async reply that omits it),
leaking a server-side handle until unmount and forcing releases to wait for Samba’s ~35 s
SMB handle/lease-break timeout.
Restricting Linux SMB inspection to `lstat` and token-addressed `utime` keeps locking,
waiting, and releasing reliable at the cost of manual dead-owner recovery on Linux SMB.

### Why refuse Linux FUSE (`XF-NAM-05`) instead of trying to work around it?

Object-store FUSE (`gcsfuse`, `s3fs`, `rclone mount`) lacks atomic directory rename and
caches stats for up to 60 seconds; `sshfs` renames a live holder’s `<lock>` aside under
`workaround=rename` and collapses `ENOTEMPTY`, `EEXIST`, and `ENOSPC` into `EPERM` (see
[`xflock-reference.md`](xflock-reference.md#research-notes-on-unsupported-fuse-transports)).
Failing fast with `ENOTSUP` on `FUSE_SUPER_MAGIC` prevents silent mutual-exclusion breaks.
`virtiofs` (`virtiofsd`) shares that kernel magic and stays refused until multi-guest
concurrent validation confirms its cache and rename semantics.

* * *

## Fork 7: On-Disk Layout and the `f02` Container Design

> **Status:** `v0.1` and `v0.2` ship **`f01`** (sibling sidecar). **`f02`** is the
> proposed `v0.3` first-principles container layout derived from empirical testing of
> `f01` and container prototypes across Linux, macOS, Windows, NFSv3/v4, SMB 3.0, and
> local disk formats (Dec 2026 CI layout-probe runs).

The publish-and-retire state machine (Forks 1–6) needs a home for four entry types: the
active lock directory, transient `stage-<token>/` directories, `retire-<attempt_id>.json`
receipts, and `clean-<id>/` directories.
Six concrete layouts span the design space.

### Candidate 7A: Flat in `<parent>/` (no sidecar, no container)

Placing `<lock>/`, `.<lock>.stage-<token>/`, and `.<lock>.retire-<id>.json` directly in
`<parent>/` gives same-directory publish `rename` (`PC6`), but floods `<parent>/` with
every contender’s staging directories, breaks file watchers, degrades NFS
`readdir(<parent>)` and crowded FAT/exFAT directories, and forces pruning to scan all of
`<parent>/` (`O(unrelated files)`).

### Candidate 7B: Sibling sidecar (`f01`, shipped in `v0.1`–`v0.2`)

```text
<parent>/<name>/owner-<token>.json
<parent>/.<name>.locktmp/{stage-<token>/, retire-<attempt_id>.json, clean-<id>/}
```

`f01` preserves the classic POSIX idiom where `test -d job.lock` reflects held state and
`<name>/` disappears when unlocked.
Empirical measurement in the Dec 2026 CI layout-probe runs exposed four costs of `f01`:

1. **Publish (`acquire`) is a cross-directory `rename` (`PC6`):** Both publish
   (`.<name>.locktmp/stage-*` to `<name>`) and release (`<name>/owner-*` to
   `.<name>.locktmp/retire-*`) cross parent directories. On Linux VFS every contended
   publish retry acquires the superblock-wide `s_vfs_rename_mutex`, and on Windows NTFS
   contended `f01` throughput was **2.1× slower** than a flat container whose publish
   rename stays inside one directory. (Under Linux 7.0 NFSv4.2 `SIGKILL` stress with
   directory delegations, both `f01` and flat-container layouts preserved 0 overlaps, and
   both remained affected by the upstream Linux 7.0 `GET_DIR_DELEGATION` `SIGKILL` kernel
   bug because release still crosses directories in both layouts.)
2. **Every lock cycle mutates `<parent>`:** An external program scanning `<parent>` on
   NFSv4 incurred ~4,700–5,200 server RPCs per scan during `f01` contention versus
   ~85–150 under a container layout. On FAT and exFAT directories containing 5,000
   sibling files, `f01` was ~18×–28× slower on FAT and ~4.6×–5.9× slower on exFAT than a
   container across the Dec 2026 CI runs.
3. **Sidecar clutter and naming edge cases:** `f01` still leaves a permanent hidden
   directory in `<parent>` (`.<name>.locktmp/`), forcing two `.gitignore` patterns
   (`*.lock/` and `.*.locktmp/`), reserving the `.locktmp` suffix (`XF-NAM-02`), and
   aliasing `<name>` and `.<name>` onto one shared sidecar.
4. **Requires write access to `<parent>`:** An administrator cannot pre-create
   `/var/lock/app.lock/` owned by a service user inside a non-writable `/var/lock/`
   because `f01` must create and delete `<parent>/<name>/` and `<parent>/.<name>.locktmp/`.

### Candidate 7C: Container with nested `staging/` subdirectory

```text
<parent>/<name>/held/owner-<token>.json
<parent>/<name>/staging/{stage-<token>/, retire-<attempt_id>.json, clean-<id>/}
```

Nesting staging under `<name>/staging/` keeps `<parent>` quiet and separates `held/`
visually, but re-introduces cross-directory `rename` on publish (`staging/stage-<token>`
to `held`, `PC6`).
In benchmarks against a flat container, the nested layout ran at roughly half the
contended throughput on Windows NTFS and 4–14% slower on Linux filesystems while adding
an extra directory level to create, check, and recover.

### Candidate 7D: Flat container with per-acquire `listdir` and Linux-SMB-only `.xflock`

Moving staging directly alongside `held/` inside `<parent>/<name>/` makes publish and
`stage`→`clean` pruning same-directory and keeps `<parent>` quiet.
However, vetting the container by running `listdir(<lock>/)` on every acquire—and
creating a `.xflock` marker only on Linux CIFS mounts to work around Samba—fails on three
grounds:

1. **Samba stalls on macOS and Windows SMB clients (`PC5`):** On Linux SMB, per-acquire
   `listdir(<lock>/)` triggered 5–9 stalls per 90 s run (worst acquire 9.1 s, throughput
   71–135 locks/s versus 164–200 locks/s with a marker, matching `f01`’s 162–200 locks/s
   on the same machines). Gating the marker on Linux `statfs` magic leaves macOS and
   Windows SMB clients still calling `listdir(<lock>/)` on every acquire against the same
   Samba server.
2. **Accidental non-empty directory hazard:** Treating any existing directory that lacks
   a legacy `owner-*.json` as a valid lock container silently pollutes an unrelated
   directory (such as `app_data/`) with `stage-*` and `held/` entries—and deletes a
   pre-existing empty `app_data/held/` directory on release.
3. **Per-acquire syscall cost and platform divergence:** Every non-SMB acquire pays an
   extra `listdir(<lock>/)` plus Linux `statfs` calls, and an idle lock has different
   on-disk contents on Linux SMB (`.xflock` present) than on every other OS (empty).

### Candidate 7E: Markerless flat container (clean break, no `f01` detection)

Dropping both `listdir` vetting and `.xflock` eliminates hot-path listing and lets bare
`rmdir job.lock` remove an idle container everywhere, including Linux SMB.
It still suffers the accidental non-empty directory hazard (Candidate 7D #2), provides no
container-level format version, and gives no fast diagnostic if a stray `f01` peer shares
the path.

### First-principles choice: `f02` flat container with universal `.xflock-f02` marker

```text
<parent>/<name>/
├── .xflock-f02                       # Immutable 0-byte layout marker
├── held/
│   └── owner-<token>.json            # Present iff held ("xflock": "f02")
├── stage-<token>/
│   └── owner-<token>.json            # Staged record (sibling of held/ -> same-directory publish rename)
├── retire-<attempt_id>.json          # Temporary single-winner release receipt
├── clean-<id>/                       # Detach-first cleanup of expired stages (same-directory rename)
└── .init-<token>                     # Transient 0-byte sentinel during first-time container init only
```

`f02` keeps every physical advantage of the flat container (same-directory publish and
`stage`→`clean` renames under `PC6`—cutting cross-directory renames per cycle from 2 to
1, while release `held/owner`→`retire` remains cross-directory—quiet `<parent>`, single
`.gitignore` entry `*.lock/`, 9 fewer Windows `MAX_PATH` bytes than `f01` for
non-dotfile locks and 8 fewer for dotfile locks, administrator-precreated containers
under read-only `<parent>`, zero dotfile aliasing, no `.locktmp` reserved suffix) while
closing the flaws of Candidates 7D and 7E:

1. **Zero-`listdir` hot path on every platform (with per-acquire symlink, FUSE, and
   sticky checks):** Every acquire runs four fast metadata checks before staging—never
   `listdir`, `open`, or `read` on the hot path:
   1. Verify `<lock>` via `lstat(<lock>)` (using bounded Linux SMB transient `ENOTDIR`
      recheck capped at `deadline`, surfacing `LockTimeoutError` rather than raw `EIO` if
      `timeout=0` exhausts the deadline) is a real directory, refusing symlinks and
      Windows junctions or reparse points (including dangling symlinks, `XF-PUB-03`;
      pure-Node TypeScript retains its documented non-symlink reparse-tag boundary on
      Windows). Checking `lstat(<lock>/.xflock-f02)` alone is *not* safe because `lstat`
      resolves symlinks on intermediate path components (`<lock>`).
   2. On Linux, run the `XF-NAM-05` FUSE check (`statfs(<lock>)`) on *every* acquire
      after `lstat(<lock>)` proves `<lock>` is a real non-symlink directory. Checking
      FUSE only at initialization would let a pre-existing `<lock>/.xflock-f02` on
      `virtiofs`, `sshfs`, `gcsfuse`, or `fuse-overlayfs` bypass `XF-NAM-05` on the hot
      path. Checking `<lock>` itself also classifies a mount point mounted directly at
      `<lock>` accurately.
   3. On POSIX, check `stat(<parent>)` (following symlinks on `<parent>` so macOS
      `/tmp` → `/private/tmp` and symlinked sticky paths are resolved to the actual
      parent directory inode). When `<parent>` is sticky and world-writable
      (`S_ISVTX | S_IWOTH`), run the ownership check below on *every* acquire—not only
      during initialization—so a local attacker cannot bypass it by pre-creating
      `/tmp/victim.lock/.xflock-f02`.
   4. Verify `lstat(<lock>/.xflock-f02)` (rechecking transient Linux SMB `ENOTDIR`) is a
      regular non-symlink file. If `.xflock-f02` exists as a symlink, directory, or FIFO,
      fail fast with `not_a_lock` rather than entering initialization. Otherwise, the
      container identity and layout version are verified identically across Linux, macOS,
      Windows, NFS, and all SMB clients (`PC5`). Because `.xflock-f02` is an immutable
      0-byte dotfile, it cannot tear or corrupt, and on POSIX an idle `ls job.lock/`
      shows nothing while a held lock shows `held` (Windows `dir` displays dotfiles, and
      transient `stage-*`/`retire-*`/`clean-*` entries appear during active use).
2. **Race-free one-time initialization (refuses accidental non-empty directories and
   detects `f01`):** Only when `<lock>` is absent or `lstat(<lock>/.xflock-f02)` returns
   `ENOENT` (once per container lifetime):
   1. If `<lock>` was absent in Step 1.1, run `XF-NAM-05` on `<parent>` (or the deepest
      existing ancestor when `make_parents=True`) before mutating disk, create missing
      parents if `make_parents=True`, and call `mkdir(<lock>)` (skipping `mkdir(<lock>)`
      when Step 1.1 already saw `<lock>`, because macOS, BSD, NFS, and Windows can return
      `EACCES` or `EROFS` instead of `EEXIST` on an existing directory inside a read-only
      `<parent>`). Then verify `lstat(<lock>)`, `XF-NAM-05` on `<lock>`, and the POSIX
      sticky-directory ownership check.
   2. **Linux SMB fast-init (`XF-INS-05`):** On a Linux SMB mount, skip `listdir(<lock>/)`
      completely and create `<lock>/.xflock-f02` directly via
      `open(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o664)` and `close` (reconciling
      `EEXIST` with `lstat` verifying a regular non-symlink file). This keeps `XF-INS-05`
      unconditional on Linux SMB—never listing `<lock>/` even if an `f01` peer holds it—at
      the explicit trade-off that non-empty `app_data/` refusal and `f01` fail-fast
      detection are skipped on Linux SMB.
      **All other filesystems (local disks, NFS, macOS and Windows SMB):** List
      `<lock>/`:
      - If `.xflock-f02` is present (a peer finished initialization), verify via `lstat`
        that it is a regular non-symlink file and enter the fast path.
      - If `owner-<token>.json` is present (`f01` places `owner-*.json` inside `<lock>/`
        and `retire-*.json` in `.<name>.locktmp/`), fail fast with
        `InvalidLockContainerError` (`reason="legacy_f01_lock"`, extracting `record_token`
        from the filename without parsing legacy `f01` JSON).
      - Verify every remaining entry matches `.init-<TOKEN>` and is a 0-byte regular
        non-symlink file. If `lstat` on a listed `.init-<TOKEN>` returns `ENOENT` or
        `ESTALE` (because a racing peer just renamed it to `.xflock-f02` or Rule 5 pruned
        it), re-check `lstat(<lock>/.xflock-f02)` and re-list (bounded retries). If any
        other entry is present, refuse immediately with `InvalidLockContainerError`
        (`reason="not_a_lock"`) without writing a byte: accidental non-empty directories
        such as `app_data/` are never polluted and `app_data/held/` is never touched.
   3. Create `<lock>/.init-<token>` (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, 0 bytes).
      From this instant `<lock>/` is non-empty, so no legacy `f01` peer can publish onto
      `<lock>/`.
   4. Re-list `<lock>/` once:
      - Check for `.xflock-f02` *first*. If a racing `f02` peer finished Step 2.5 and
        already created `stage-*` or `held/` alongside `.xflock-f02`, verify
        `.xflock-f02` is a regular non-symlink file, unlink own `.init-<token>`
        (suppressing `ENOENT` if Rule 5 pruned it after a long pause), and enter the fast
        path.
      - Otherwise, apply the same check as Step 2.2: every entry must be a 0-byte regular
        non-symlink `.init-<TOKEN>` (re-checking `.xflock-f02` and re-listing on
        `ENOENT`/`ESTALE`). If a racing `f01` `owner-*.json` or any foreign entry
        appeared between steps 2 and 3, unlink `.init-<token>` (suppressing `ENOENT`) and
        fail fast.
   5. Rename `<lock>/.init-<token>` to `<lock>/.xflock-f02` (wrapped in bounded 1 s
      Windows sharing-violation retries; pure-Node TypeScript pre-checks
      `lstat(<lock>/.xflock-f02)` against symlinks since `fs.renameSync` passes
      `MOVEFILE_REPLACE_EXISTING`). On `EEXIST` (Windows non-replacing rename) or
      `ENOENT` (lost NFS `RENAME` reply, `PC4`), unlink `.init-<token>` (suppressing
      `ENOENT`) and re-verify via `lstat` that `<lock>/.xflock-f02` exists as a regular
      non-symlink file.

   Because `.xflock-f02` appears only after step 4 proves `<lock>/` clean, no concurrent
   peer can observe an unverified container. A process killed mid-initialization leaves
   `.init-<token>`, which peers recognize as an in-progress initialization and Rule 5
   prunes after 1 hour. (An *empty* unrelated directory created concurrently by another
   program cannot be distinguished from an administrator-precreated empty lock directory.)
3. **Pre-write sticky-`/tmp` ownership verification (POSIX, zero writes):** In a sticky,
   world-writable `<parent>` (`stat(<parent>)` has `S_ISVTX | S_IWOTH`, such as `/tmp`
   or macOS `/private/tmp`), an attacker who pre-creates `/tmp/victim.lock/` owns that
   directory and can rename `held/` aside to admit two live holders—the same vulnerability
   that affects `f01`’s `/tmp/.victim.lock.locktmp/`. Staging inside an unverified
   foreign directory also lets the attacker swap `stage-<token>` for a symlink, planting
   `owner-<token>.json` in a victim-writable directory and leaking host and process
   identity.
   Every POSIX `f02` acquire therefore checks `lstat(<lock>).st_uid in {geteuid(),
   stat(<parent>).st_uid}` *before* creating any entry inside `<lock>/` (zero extra
   writes, keeping `<parent>` quiet and working under read-only `<parent>`).
   *Inherent UID-mapping boundary:* POSIX UID ownership cannot separate co-tenants in a
   shared world-writable sticky directory when UIDs are remapped or collapsed—namely NFS
   exports with `all_squash`, `root_squash` (which maps `root` to `nobody`, colliding
   with local `nobody` and rejecting `root`’s own newly created directory against
   `geteuid() == 0`), mismatched NFSv4 ID maps, or unprivileged Linux user namespaces
   (where all unmapped host UIDs report `overflowuid` `65534`, matching a root-owned
   `<parent>`). On those mounts, place locks in a private `0700` or shared-group `2770`
   non-sticky directory rather than probing inside `<parent>` (which would mutate
   `<parent>` on every acquire and leak orphan probe files on `SIGKILL`).
4. **Why keep `.xflock-f02` immutable instead of using its `mtime` for cross-process
   prune throttling?**
   Touching `.xflock-f02` on prune so short-lived CLI processes (`xflock run job.lock --
   cmd`) can skip `scandir` across PIDs introduces three hazards:
   - Pure-Node TypeScript (`fs.lutimesSync`) passes the *client* clock rather than
     `UTIME_NOW` and fails with `EPERM` when a non-owner in a shared group touches the
     file ([`conformance/fs-policy-matrix.md`](../conformance/fs-policy-matrix.md) row
     11), letting a clock-skewed Node client poison the timestamp for every peer.
   - Anchoring `now` on `lstat(held/).st_mtime` is wrong (`rename` updates `<lock>/`
     `st_mtime`, not `held/` `st_mtime`); checking `owner-<token>.json` adds an extra
     `lstat` unless per-process throttling runs first, and administrator-precreated
     markers may deny `utime`.
   - In the Dec 2026 Samba CI tests, four concurrent short-lived Python CLI processes
     running at 36–37 locks/s produced zero stalls and no measurable gain from
     marker-`mtime` throttling. Higher short-lived CLI rates (such as fast Rust binaries)
     remain unmeasured, since a continuous or 1 Hz external lister of `<lock>/` did stall
     Samba in the same study; keeping `.xflock-f02` strictly immutable avoids
     clock-poisoning bugs today, and cross-process throttling can be revisited only if
     high-rate short-lived SMB workloads demonstrate stalls.
5. **Read-only inspection (`inspect_xflock`), `release_xflock`, and read-only `<parent>`
   rules:**
   - `inspect_xflock(<lock>)` never mutates disk (`XF-INS-01`): absent `<lock>` reports
     `unlocked`; symlink/non-dir `<lock>` or non-regular `.xflock-f02` reports `invalid`;
     valid `.xflock-f02` inspects `<lock>/held/` only (`ENOENT` → `unlocked`, empty →
     `empty`, held → `locked`/`invalid`, or `unlisted` on Linux SMB) without ever listing
     `<lock>/`. When `.xflock-f02` is absent, **Linux SMB MUST return `unlisted` without
     calling `listdir(<lock>/)`** (preserving `XF-INS-05` unconditionally); other
     filesystems list `<lock>/` once (`owner-<token>.json` → `invalid` with
     `invalid_reason="legacy_f01_lock"` and `record_token` extracted from the filename;
     empty or only valid 0-byte regular `.init-<TOKEN>` → `unlocked`; anything else →
     `invalid` with `invalid_reason="not_a_lock"`).
   - Unlike `f01` (where `acquire_xflock` waits until timeout on unexpected directory
     content), `f02` `acquire_xflock` fails fast with a typed
     `InvalidLockContainerError` (Rust `LockError::InvalidContainer`, TypeScript
     `InvalidLockContainerError`) carrying structured `reason` (`"legacy_f01_lock"` or
     `"not_a_lock"`) and optional `record_token`, eliminating prose substring matching.
   - `release_xflock` retires `<lock>/held/owner-<token>.json` without requiring
     `.xflock-f02`, so an accidental `xflock clean` never traps a live holder.
   - To keep pre-created `<lock>/` working under a read-only `<parent>`, POSIX
     `PermissionError` `access(W_OK | X_OK)` checks, `ENOENT` existence checks, and NFS
     cache-invalidation refreshes all target `<lock>` (and `<lock>/held`), not `<parent>`.
6. **Clean `f02` format baseline (no legacy `f01` reader support):**
   Adopting `f02` is an explicit breaking cutover in `v0.3.0` (`xflock` is brand new, so
   `f02` drops legacy `f01` record-reading machinery completely rather than carrying
   two-version reader code).
   `f02` pairs `.xflock-f02` with `"xflock": "f02"` in `held/owner-<token>.json`,
   rejects `"f01"` records as an unsupported legacy format, and starts one-way forward
   compatibility cleanly at `f02` → `f03` → ….
   To preserve two-phase rolling upgrades ([`development.md`](development.md)) for future
   *record-only* changes, `.xflock-f02` identifies the container layout introduced in
   `f02`: a future `f03` that only adds JSON fields keeps `.xflock-f02` on disk and bumps
   only `"xflock": "f03"` inside the record, so `f02` and `f03` peers share
   `<lock>/held/`.
   When `f02` encounters a legacy `f01` `<lock>/owner-<token>.json` (off Linux SMB), it
   reports a clear `legacy_f01_lock` error naming the file and token so operators know
   to stop `f01` peers and upgrade.
7. **Offline operator cleanup (`xflock clean <LOCK_PATH>`):** Removing an idle `f02`
   container is an explicit **offline** operator action—safe only when no contenders use
   `<LOCK_PATH>`, just like deleting `.<name>.locktmp/` by hand in `f01`. `xflock clean`
   verifies via `lstat` that `<lock>` is a real non-symlink directory, `.xflock-f02` is a
   regular non-symlink file, and **`.xflock-f02` is the sole entry** in `<lock>/`
   (refusing if `held/`, any staging entry, *or* any benign foreign file such as
   `.DS_Store` is present—otherwise unlinking `.xflock-f02` before `rmdir` fails with
   `ENOTEMPTY` would break a working container into `not_a_lock`). It is *not* race-safe
   against active contenders: if a contender passes the fast path and creates `stage-*`
   or `held/` before `clean` unlinks `.xflock-f02`, `rmdir` fails with `ENOTEMPTY` and
   leaves `<lock>/` containing protocol entries without `.xflock-f02`, causing later
   `f02` peers to fail fast with `not_a_lock` (preventing both dead-owner reclaim and
   Rule 5 pruning if that contender crashes). Removing `<lock>/` while network peers hold
   cached handles also triggers the `ESTALE` races in Fork 4.

### Layout comparison

| Property | 7A Flat in `<parent>` | 7B Sidecar (`f01`) | 7C Nested `staging/` | 7D SMB-only `.xflock` | 7E Markerless container | **`f02` (`.xflock-f02`)** |
| --- | --- | --- | --- | --- | --- | --- |
| Same-directory publish `rename` | Yes | No | No | Yes | Yes | **Yes** (release still cross-dir) |
| `<parent>` quiet after init | No | No | Yes | Yes | Yes | **Yes** |
| Steady-state acquire `listdir`s (excl. holder Rule 5 prune) | 0 | 0 | 0 or 1 | 1 (0 Linux SMB) | 0 | **0 everywhere** |
| Protects macOS and Windows SMB | Yes | Yes | No if listing | No | Yes | **Yes** |
| Refuses non-empty `app_data/` | Yes (times out; no `.locktmp`) | Yes (times out; creates `.locktmp`) | No without marker | No | No | **Yes (off Linux SMB; 0 writes)** |
| Fails fast on legacy `f01` lock | N/A | N/A | If listing | Yes | No | **Yes (off Linux SMB)** |
| Works under read-only `<parent>` | No | No | Yes | Yes | Yes | **Yes** |
| `test -d job.lock` means held | Yes | Yes | No (`job.lock/held`) | No (`job.lock/held`) | No (`job.lock/held`) | No (`job.lock/held`) |
| `rmdir job.lock` removes idle lock | Yes | N/A (absent when idle; `.locktmp` stays) | No (`staging/` stays) | Not on Linux SMB | Yes | No (`xflock clean` offline) |

### Honest costs of `f02`

Even the cleanest container layout carries six real costs compared with `f01`:

1. **`test -d job.lock` no longer indicates held state:** Shell checks must test
   `test -d job.lock/held` or run `xflock inspect job.lock`. This is inherent to keeping
   `<parent>` unmodified after first use.
2. **Idle `job.lock/` looks like a stuck lock to humans and invites `rm -rf`:** An
   operator seeing `job.lock/` on disk may run `rm -rf job.lock` while processes contend
   on it—which broke mutual exclusion 44 times in 8 seconds on ext4 in the Dec 2026
   layout-probe tests. Operators must use `xflock clean job.lock` only offline, and
   `xflock release --token` for stuck live locks.
3. **Bare `rmdir job.lock` fails on an idle container:** Because `.xflock-f02` stays
   inside `<lock>/`, removing an idle lock requires `xflock clean job.lock` (or removing
   `.xflock-f02` before `rmdir`).
4. **Modest local-Linux and NFSv3 overhead in empty parents:** In the Dec 2026 CI
   benchmarks with empty parent directories, the container layout was ~5% slower
   uncontended and ~7% slower contended on Linux ext4, 5–11% slower (~0.02–0.04 ms) on
   btrfs, xfs, FAT, exFAT, tmpfs, and overlayfs, and 4–8% slower on NFSv3 (though
   2.1× faster on contended Windows NTFS and 4.6×–28× faster on crowded FAT/exFAT).
5. **Non-rolling cutover from `f01`:** `f01` (`v0.1`–`v0.2`) and `f02` (`v0.3+`) cannot
   share a lock path concurrently, and `f02` carries no legacy `f01` record-reading
   support. Both directions fail closed—off Linux SMB, `f02` fails fast with
   `InvalidLockContainerError(reason="legacy_f01_lock")`, while `f01` blocks until its
   full timeout and fails with `"invalid"`. Mixing them live still carries narrow cutover
   hazards: on Linux SMB, `f02` skips `listdir(<lock>/)` to keep `XF-INS-05`
   unconditional (so it writes `.xflock-f02` directly instead of detecting a live `f01`
   lock); and on other filesystems, if an `f01` peer wins an empty `<lock>/` between
   `f02` init steps 2 and 3, `f02` writes `.init-<token>` inside `f01`’s live `<lock>/`,
   causing `f01` release to report `ForeignEntriesLeftoverError` (or stranding `f01` if
   `f02` is killed before step 4). Upgrading a shared path therefore requires stopping
   `f01` peers first.
6. **Linux SMB dead-owner reclaim and NFSv4.2 release cross-dir rename remain unsolved by
   layout alone:** Because `<token>` must stay in `owner-<token>.json` for ABA-safe
   retirement (Fork 2), discovering an unknown holder’s token on Linux SMB still collides
   with `cifs.ko` and Samba sharing modes (`PC5`), and release
   (`held/owner-<token>.json` → `retire-<attempt_id>.json`) remains a cross-directory
   rename exposed to the upstream Linux 7.0 NFSv4.2 `GET_DIR_DELEGATION` `SIGKILL` bug
   (`xf-io4t`).

* * *

## Summary of Design Forks

| Design Fork | Chosen Mechanism | Simpler Alternative Rejected | Failure Mode Avoided |
| --- | --- | --- | --- |
| Publication | Staged `rename(stage-<tok>/, <held>)`, `XF-PUB-06` empty-dir `rmdir`, `fsync=True`, and post-publish `utime` (`PC1`–`PC4`) | `O_CREAT \| O_EXCL`, `link(2)`, `RENAME_NOREPLACE`, bare `mkdir`, `fsync=False` | 0-byte crash window, FAT/exFAT/SMB incompatibility, ext4 power-cut 0-byte record, Samba handle-rename of pruned stage |
| Owner naming | `owner-<token>.json` with 96-bit token in filename (`PC1`, `PC4`) | Fixed `owner.json` or `(st_dev, st_ino)` handle binding | Release/reclaim ABA lock theft; unstable inodes on FAT, exFAT, and SMB `noserverino` |
| Retirement | `rename` to `retire-<attempt_id>.json` (full-disk `unlink` fallback), then `rmdir`, then `unlink` receipt (`PC3`, `PC4`) | Direct directory `rename` or direct `unlink` | ABA lock theft, NFS `.nfsXXXX` silly-rename jamming `<held>`, lost-reply `LockLostError` ambiguity |
| Windows retirement | `CreateFileW` (no `FILE_SHARE_DELETE`) and `FileRenameInfo` | `MoveFileExW` | Dual-winner concurrent release on NTFS |
| Liveness | Fail-closed local-scope identity and verified local earlier-boot gate | Wall-clock TTL leases, `host` and `kill(pid, 0)`, env-var instance IDs | Evicting paused or sleeping holders, PID reuse, zombies (`num_threads`), cloned-VM lock theft on shared mounts |
| Pruning | Holder-only (`XF-PRN-05`), detach-first `rename(stage, clean-<id>)` before `unlink`, 1 h age retention with `XF-PRN-04` verify, persistent admin directory (`PC4`, `PC5`) | In-place `unlink` inside `stage`, PID-based stage cleanup, removing empty admin directory | Publishing emptied stage, opening active peer files on SMB, cross-mount `ESTALE` races |
| Representation and polling | UTC and base36 tokens, escape-free flat JSON, jittered polling, exclusive non-reentrant mutex, per-lock staging (`PC4`–`PC6`) | UUIDv4, full JSON, FIFO ticket queues, `inotify`/`kqueue`/`ReadDirectoryChangesW`, shared `/tmp/.xflock` | Missing server-independent UTC timestamp, cross-language parser drift, crashed waiter head-of-line blocks, `EXDEV` and cross-user collisions |
| Network caches | Contradiction-triggered `utime` and `listdir` refresh, `XF-INS-05` no-list on Linux SMB, `XF-NAM-05` FUSE refusal (`PC4`, `PC5`) | Requiring `noac`, listing `<held>` on Linux SMB, silently running on FUSE | Global mount slowdown, Linux `cifs.ko` uninterruptible hangs, `gcsfuse`/`sshfs` mutual-exclusion breaks |
| On-disk layout (`f02`) | Flat container `<lock>/`, immutable universal `.xflock-f02` marker, `.init-<tok>` init, per-acquire symlink, FUSE, and `stat(<parent>)` sticky ownership checks (`PC5`, `PC6`) | Sibling `.locktmp` (`f01`), nested `staging/`, SMB-only `.xflock`, markerless container, marker-`mtime` prune throttle | Cross-directory publish `rename` (NTFS 2.1×, Linux `s_vfs_rename_mutex` on retries), `<parent>` NFS and FAT churn, macOS/Windows SMB `listdir` stalls, accidental `app_data/` deletion, Node client-clock poisoning |

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
