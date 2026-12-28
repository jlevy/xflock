# Cross-Platform File Locking and Filesystem Concurrency

This document covers the design rationale, lock-selection guidance, operational
boundaries, and operator recovery procedures for `xflock`.

Simple, portable cross-process file locking is a notoriously messy problem that has
tripped up systems programmers for decades.
Kernel advisory locks (`flock`, `fcntl`, `LockFileEx`), bare lockfiles, and age-based
lock breaking each carry subtle failure modes—silent host-local degradation on network
mounts, thread-closing lock drops, unlink and ABA races, empty-file windows, and
premature eviction of paused processes.
Because public codebases and training data contain decades of buggy or flaky lock
recipes, file locking is especially confusing and error-prone for coding agents asked to
implement or review concurrency code.
Yet the research documented here boils down to three straightforward points that should
not get lost in the protocol details:

- **Ordinary paths span local disks, VMs, containers, and shared drives:** NFS, SMB,
  removable media, and enterprise or cloud shared volumes are normal infrastructure—and
  code written for a “local” path rarely stays on one OS or one local disk as deployments
  evolve.
- **OS advisory locks (`flock`, `fcntl`, `LockFileEx`) break, hang, or jam across mounts:**
  Even locally, `fcntl` drops locks across threads when any file descriptor closes and
  `flock` has inode-unlink races; on NFS and shared mounts they can silently degrade to
  host-local locks, hang callers in uninterruptible kernel waits (`lockd` / `statd` or
  lease stalls), or leave locks jammed indefinitely when a client crashes.
- **Atomic directory operations (`xflock`) cover the common ground cleanly:** `xflock`
  provides a self-contained, `flock`-free mutex for everyday lower-bandwidth cross-process
  locking (CLIs, developer tools, coding-agent apps) across local disks (including
  block-device disks inside VMs and containers), SMB, FAT/exFAT, and default-option
  NFSv3/v4, paired with the primary-source justification and language-neutral `xflock`
  specification so humans and coding agents can validate or adapt it without rediscovering
  the same pitfalls.

**Filesystem scope:** `xflock`’s aim is to support all common filesystems on Linux,
macOS, and Windows where reliable file locking is reasonably possible, and to be explicit
about less common or non-POSIX filesystems where file locking is inherently difficult or
unreliable. FUSE mounts (object-store mounts, `sshfs`, `fuse-overlayfs`, macOS and Windows
FUSE), closed or unverified host-to-VM/container folder shares (including `virtiofs`),
`9p` (`v9fs`), NFS `soft`/`softerr` mounts and `async` exports, and object-store
NFS/SMB gateways are out of scope. On Linux, `xflock` refuses `FUSE_SUPER_MAGIC` mounts
(including `virtiofs`) automatically as a guardrail (`ENOTSUP` / `Unsupported`). See
[Supported, Planned, and Unsupported Filesystems](#supported-planned-and-unsupported-filesystems).

It intentionally chooses a **fail-closed** point in the design space (blocking rather
than guessing a holder is dead): automatic crash and reboot recovery for proven-dead
local holders, while a crashed holder on another host, or on a Linux SMB mount, stays
fail-closed until an operator explicitly releases its token via
`release_xflock(path, token=...)`.

Relative to the closest prior art (`filelock.SoftFileLock` 4.7.0, `flufl.lock` 10.0,
`proper-lockfile` 4.1, Mercurial 7.2, and Git `lockfile.c`), `xflock` provides
three concrete advantages:

1. **ABA-safe reclaim on shared mounts:** Retirement and dead-owner reclaim cannot fall
   into an **ABA race** (the standard concurrency **A → B → A** problem, where a lock
   starts occupied [**A**], is released [**B**], and is re-acquired at the same path
   [**A** again] by a successor while a delayed actor is paused, tricking it into
   deleting the new live lock)—working on any filesystem with atomic `rename` and
   `rmdir`, including SMB and NFS where Linux and macOS atomic swap (`RENAME_EXCHANGE`)
   is unavailable.
2. **An owner record complete from the first atomic instant:** Publishing a
   pre-populated directory eliminates the empty-marker creation window.
3. **Tighter same-machine identity scoping:** Liveness combines host name, keyed
   machine-ID hash (HMAC), authentic kernel `boot_id` gated by local-filesystem
   verification and boot-time margin, Linux PID and time namespaces, process start ticks
   or kernel creation times, and zombie thread-group checks.

The `xflock` documentation is organized into three companion documents:

- **[`xflock-reference.md`](xflock-reference.md)** *(this document)*: First-principles
  design rationale, lock selection, shared-mount evidence, prior-art comparison,
  operational boundaries, durability, and operator recovery.
- **[`xflock-spec.md`](xflock-spec.md):** Normative, language-neutral RFC 2119 wire and
  interoperability specification covering on-disk layout, naming and
  token grammar, JSON owner schema, atomic state transitions, bounded pruning,
  and conservative process liveness.
- **[`xflock-notes.md`](xflock-notes.md):** Living, non-normative implementation notes
  covering the CPython reference implementation (`xflock.locking`), verification
  boundary, public Python API surface, Rust port notes, and TypeScript port notes.

This document’s URL
(`https://github.com/jlevy/xflock/blob/main/docs/xflock-reference.md`) is stable;
docstrings and error messages link to it directly.

* * *

## Choosing the Right Concurrency Mechanism

Match the concurrency mechanism to the workload and mount topology:

1. **Atomic file replacement without a lock:** Stage a sibling file in the destination
   directory and publish with `os.replace()` when each key has one owner, writes are
   idempotent, or last-writer-wins is valid.
   - **Write-once or generation files:** Commit with a no-replace primitive
     (`renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` on macOS—note
     that macOS ExFAT rejects `RENAME_EXCL` with `ENOTSUP`, encountered by Astral `uv`
     in [`astral-sh/uv#16859`](https://github.com/astral-sh/uv/issues/16859) and fixed
     with a fallback in PR [`#17115`](https://github.com/astral-sh/uv/pull/17115)—or
     `link(2)` then `unlink(temp)` on POSIX/NFS, noting that a crash before `unlink`
     leaves a residual hard link); for lock-free read-modify-write, commit `key/000123`
     and have losers re-read and retry.
     Production tools such as [`astral-sh/uv`](https://github.com/astral-sh/uv) apply
     this pattern first—content-addressed wheel files (`files-v0`) and atomic
     directory/symlink swaps (`archive-v0`, `uv.lock`)—so locks protect only mutable
     shared directories.
   - **Per-writer append logs:** Give each writer its own file and merge on read.
     Never append concurrently from multiple NFS clients with `O_APPEND`: NFS has no
     wire-level append RPC, so Linux `nfs_file_write` (`fs/nfs/file.c`) revalidates
     `i_size` and sends a `WRITE` at that explicit offset, overwriting peer bytes.
   - **Lock-free readers over locked writers:** Pair a writer mutex with an atomically
     replaced seqlock epoch file (`active:<id>` before mutations, `quiescent:<id>`
     before unlock); readers confirm the lock is absent and observe the same
     `quiescent:<id>` before and after reading.
   - **Read-modify-write hygiene:** Treat only `ENOENT` as absent prior state (never
     broad `except` or `Path.exists()`). Retry `ESTALE`/`ENOENT` on NFS readers and
     `EPERM`/`EACCES`/`EBUSY` on Windows writers facing handles opened without
     `FILE_SHARE_DELETE`.
2. **Portable directory mutex (`xflock`):** The right default for **everyday
   lower-bandwidth cross-process file locking**—CLIs, developer tools, coding-agent
   apps, repositories, workspaces, and `$HOME`—where local disks (including block-device
   disks inside VMs and containers) and shared mounts (SMB, FAT/exFAT, and default-option
   NFSv3/v4, live-verified on Linux `nfsd` with cloud NFS servers such as AWS EFS and GCP
   Filestore planned for live verification) routinely sit behind ordinary user paths, and
   you want one zero-dependency, fail-closed, crash-inspectable mutex across Linux, macOS,
   and Windows without kernel `lockd` wedges.
3. **SQLite (WAL mode), transactional databases, single-writer daemons, or object-store
   CAS (compare-and-swap conditional writes):** **First choice for hot local
   concurrency** (hundreds or thousands of updates per second to local state).
   Do not reach for raw kernel `flock` or a directory mutex for high-frequency local
   state when SQLite in WAL mode or a single-writer daemon gives ACID transactions,
   reader concurrency, and automatic local crash recovery.
   Use a server transactional database for high-frequency multi-host writes or
   distributed failover needing renewable leases with monotonic **fencing tokens**
   (strictly increasing numbers checked by the storage target to reject stale writers);
   use native conditional writes (`If-None-Match` on S3, `ifGenerationMatch` on GCS) for
   object storage and object-store FUSE (userspace filesystem) mounts (`gcsfuse`,
   `s3fs`, `rclone mount`).
4. **Host-local OS kernel advisory locks (`filelock.FileLock`: `flock` / `LockFileEx`,
   or `F_OFD_SETLK`):** Suitable **only** for known, strictly host-local regular-file
   paths (such as `/run` or private single-host daemon state) when a transactional
   database is unnecessary and you need sub-millisecond local mutual exclusion (~0.03 ms
   per uncontended cycle) with instant kernel release on `SIGKILL` or container restart.
   Follow `py-filelock`’s own host-local regular-file guidance (`filelock.FileLock`
   refuses directory file descriptors and explicitly warns against NFS, SMB, and other
   network filesystems) and observe four hygiene rules:
   1. Lock a **dedicated writable regular file** on a fixed local path—never a renamed
      data file, never `$TMPDIR`, never a network or FUSE mount, and never a path swept
      by `/tmp` cleaners during a hold.
   2. **Never lock a directory file descriptor** (a raw kernel `flock` hazard on Linux
      NFS; `filelock.FileLock` itself refuses directory fds).
   3. **Never use `fcntl(F_SETLK)` or `lockf(3)` in a multi-threaded process.**
   4. **Re-verify `fstat(fd) == lstat(path)` after acquiring the lock** (and never probe
      non-blockingly before recursive deletion on mounts where locks may degrade).

### Why Kernel Locks Fail on Shared and User-Chosen Mounts

Tools built for “local” files routinely run against NFS home directories, cloud POSIX
filestores, or SMB shares, where kernel locks degrade silently or wedge:

- **Linux NFS directory fds silently degrade to host-local locks:** `nfs_dir_operations`
  (`fs/nfs/dir.c`) defines neither `.flock` nor `.lock`. `SYSCALL_DEFINE2(flock)`
  (`fs/locks.c`) sees `f_op->flock == NULL` on an `O_RDONLY` directory fd and falls back
  to local VFS (virtual filesystem) locking (`locks_lock_file_wait()`). No RPC reaches
  the NFS server on NFSv3 or NFSv4; two hosts enter the critical section together
  without error.
- **Linux NFS regular-file traps and mount-option degradation:** Since Linux 2.6.12,
  `nfs_file_operations` (`fs/nfs/file.c`) emulates `flock` with whole-file byte-range
  locks on the server, making `flock` and `fcntl` interact on NFS—and breaking mutual
  exclusion between an NFS client (whose `flock` becomes a POSIX `fcntl` lock on the
  server) and a process running directly on the NFS server using local `flock`
  ([`astral-sh/uv#18073`](https://github.com/astral-sh/uv/issues/18073)). On **NFSv4**,
  `nfs4_proc_lock` (`fs/nfs/nfs4proc.c`, commit `55725513`) enforces `FMODE_WRITE` for
  `F_WRLCK` (`-EBADF` on `O_RDONLY`, which broke `uv 0.10.3` in
  [`astral-sh/uv#18061`](https://github.com/astral-sh/uv/issues/18061)). On **NFSv3**,
  `nfs3_proc_lock` delegates to `nlmclnt_proc` (`fs/lockd/clntproc.c`), where server
  `nlm_fopen` (`fs/nfsd/lockd.c`) checks write permission and maps failures to `-ENOLCK`
  or `-ESTALE`. Mounting with `nolock` or `local_lock=flock`/`all` sets
  `NFS_MOUNT_LOCAL_FLOCK` and silently makes `flock` host-local.
- **NFSv3 NLM (Network Lock Manager, `lockd`/`statd`) dead-client wedges and hangs:**
  The server’s NLM grace period (`fs/lockd/svclock.c`) covers *server* restarts.
  If an NFSv3 *client* crashes without rebooting to send an NSM (Network Status Monitor,
  `statd`) notification (ephemeral container, spot VM, retired host), its NLM locks
  wedge indefinitely until cleared manually; firewalled NLM/statd ports stall blocking
  locks in uninterruptible kernel waits.
- **NFSv4 lease stalls and mid-flight revocation:** NFSv4 server leases
  (`fs/nfs/nfs4state.c`) avoid permanent dead-client orphans, but network partitions or
  state-recovery stalls hang callers or revoke held locks mid-operation, surfacing as
  `EIO`/`EBADF` or admitting an unfenced second writer.
  `xflock` holds no server lock that could be revoked, but its file operations can wait
  too, after a process that uses a lock was killed at a bad moment: for up to 2 minutes in
  our tests with the directory delegations of Linux 7.0, and for up to 15 s without them.
  Then they go on by themselves. An acquire timeout cannot interrupt such a wait, and it
  can also hold up other locks on the same mount.
  To avoid the long one, turn directory delegations off on every client:
  `options nfsv4 directory_delegations=N` in a file in `/etc/modprobe.d/`
  ([details](xflock-notes.md)).
- **Object-store FUSE (`gcsfuse`) silently downgrades locks to host-local:** `gcsfuse`
  mounts via `jacobsa/fuse` (`cmd/mount.go`, `connection.go`) without `FUSE_FLOCK_LOCKS`
  or `FUSE_POSIX_LOCKS`. Linux `fs/fuse/inode.c` sets `fc->no_lock = 1` and
  `fc->no_flock = 1`, servicing locks purely inside the local VFS.
- **POSIX `fcntl(F_SETLK)` and `lockf(3)` break across threads:** Two threads or
  `open()` calls in one process do not exclude each other, and `close()` on *any* fd to
  that inode drops **all** POSIX locks held by the process (`fs/locks.c`). `F_OFD_SETLK`
  (POSIX.1-2024) fixes process-scoping on Linux, macOS, and illumos, but is unavailable
  on Windows and the BSDs and retains kernel locks’ network and unlink hazards.
- **Local unlink races and Windows sharing violations:** Unlinking a lock file during a
  hold admits a second holder on a new inode (`fstat == lstat` protects only waiters
  that opened the file beforehand), and `$TMPDIR` diverges across macOS `/var/folders`,
  systemd `PrivateTmp`, and containers.
  On Windows and SMB, mandatory `LockFileEx` locking and default handles lacking
  `FILE_SHARE_DELETE` trigger `EPERM`/`EACCES`/`EBUSY`.
- **Real-world production evidence (`astral-sh/uv`):** Even a modern Rust CLI that
  avoids locks on its hottest paths (`uv` v0.14.0, using Rust 1.89+
  `std::fs::File::lock` in `crates/uv-fs/src/locked_file.rs` only for mutable cache,
  environment, and tool directories) encounters this entire catalog in the wild: leaving
  `.lock` files on disk permanently—even across `uv cache clean`—to avoid the `flock`
  inode-unlink race ([`#8032`](https://github.com/astral-sh/uv/issues/8032)), NFSv4
  read-only `EBADF` ([`#18061`](https://github.com/astral-sh/uv/issues/18061)), silent
  mutual-exclusion breaks between NFS clients and server-local `flock` processes
  ([`#18073`](https://github.com/astral-sh/uv/issues/18073)), hard failures on Lustre
  mounts without `flock` (`ENOSYS`,
  [`#13626`](https://github.com/astral-sh/uv/issues/13626)) and Aliyun `ossfs`
  (`EOPNOTSUPP`, [`#13302`](https://github.com/astral-sh/uv/issues/13302)), NFS `.nfs*`
  silly-rename cleanup errors
  ([`#12036`](https://github.com/astral-sh/uv/issues/12036)), and blocking `flock`
  waiters exhausting Tokio’s 512-thread blocking pool past `UV_LOCK_TIMEOUT`
  ([`#22348`](https://github.com/astral-sh/uv/issues/22348)).

### Comparison with Alternative Locking Mechanisms

Choosing a file lock depends on which filesystems your users actually run on and whether
you prefer fail-closed mutual exclusion over timer-based leases.
Here is how `xflock` compares with the major alternatives:

| Feature | `xflock` | `filelock.FileLock` | `filelock.SoftFileLock` (4.7) | `filelock.StrictSoftFileLock` (4.7) | `flufl.lock` (10.0) | `proper-lockfile` (4.1) | Git `.lock` | SQLite WAL |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Safe on local Linux, macOS, Windows | ✅ (Py/Rs; TS limited on Win) | ✅ | ✅ | ✅ | ⚠️ (Win unlink) | ✅ | ✅ | ✅ |
| Safe on default-option NFS (v3/v4) | ✅ (hard; Linux nfsd verified) | ❌ | ❌ | ⚠️ (`noac` only) | ⚠️ (TTL / ABA) | ❌ | ⚠️ (lost reply) | ❌ |
| Safe on SMB and FAT/exFAT | ⚠️ (Linux SMB: no inspect/break; Win/macOS SMB unverified) | ❌ | ⚠️ (no break) | ❌ (needs link) | ❌ (needs link) | ❌ | ⚠️ (lost reply on SMB; manual) | ❌ |
| Never evicts a paused (`SIGSTOP`/sleep) holder | ✅ | ✅ (local) | ✅ (no TTL) | ✅ | ❌ (15 s TTL) | ❌ (10 s mtime) | ✅ | ✅ |
| Auto-recovers after local `SIGKILL` / crash | ⚠️ (Py/Rs; not Linux SMB, TS/Win, or container reboots) | ✅ (kernel) | ⚠️ (empty-file gap; local disks only) | ❌ (manual) | ⚠️ (TTL) | ⚠️ (mtime) | ❌ (manual) | ✅ |
| ABA-safe release and reclaim | ✅ | ⚠️ (unlink race) | ⚠️ (local reclaim; racy release) | ✅ | ❌ | ❌ | ⚠️ (blind unlink; no reclaim) | ✅ |
| Owner record complete at birth | ✅ | ❌ (none) | ❌ (empty gap) | ✅ | ✅ | ❌ (none) | ❌ (empty gap) | N/A |
| Nothing left when unlocked | ❌ (empty `<name>/`) | ❌ (stays) | ✅ | ❌ (`.filelock/`) | ✅ | ✅ | ✅ | ❌ (DB files) |
| Detects external lock loss (`LockLostError`) | ✅ (at release; TS/Win race) | ❌ | ❌ | ❌ | ⚠️ (`NotLockedError`, racy) | ⚠️ (callback) | ❌ | ✅ (tx error) |
| Hot local throughput (~10k+ ops/sec) | ❌ (~1–3 ms Py/Rs; TS slower on macOS/Win) | ✅ (~0.03 ms) | ⚠️ (~0.5–2 ms) | ❌ (30+ syscalls) | ❌ | ❌ | ⚠️ | ✅ |
| Async, reentrant, or sticky-`/tmp` multi-user | ⚠️ (TS async only) | ✅ | ✅ | ⚠️ (async/sticky) | ❌ | ⚠️ (async) | ❌ | ❌ |
| Safe on object-store FUSE (`gcsfuse`/`s3fs`) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Source size (LOC) | ~4.3k Py (5 modules); ~7.2k Rs; ~5.2k TS | ~16.1k (69-file multi-lock pkg) | ~16.1k (69-file multi-lock pkg) | ~16.1k (69-file multi-lock pkg) | ~0.7k (2 files) | ~0.5k (4 files) | ~1.4k C (internal) | Stdlib C engine |
| Runtime dependencies | 0 (Rust: OS bindings only) | 0 | 0 | 0 | 2 (`psutil`, `atpublic`) | 3 (npm) | Internal to Git | 0 (Python stdlib) |
| Design | Staged `rename` onto `<lock>/held/` with `owner-<token>.json`; release moves only the token file out before `rmdir`. | Kernel advisory lock (`flock` / `LockFileEx`) on a dedicated regular file. | `O_CREAT \| O_EXCL` marker file with local `RENAME_EXCHANGE` dead-PID takeover. | Multi-file `os.link` Lamport doorway (Windows `FileRenameInfo`) under `.filelock/claims/`. | `link(2)` claim file with client-clock `utime` TTL lease expiry. | Empty `mkdir` directory refreshed by a periodic `utimes` mtime heartbeat. | `O_CREAT \| O_EXCL` `<target>.lock` committed atomically via `rename`. | Local ACID database using OS byte-range locks (`fcntl` / `LockFileEx`) and WAL shared memory. |
| Maturity | New (Dec 2026) | ~13 yrs (since 2014) | ~11 yrs base; v4 reclaim ~2 mos | ~5 mos (since Jul 2026) | 16+ yrs (since 2010) | ~12 yrs (inactive since 2021) | 20+ yrs (since 2006) | 16+ yrs (WAL since 2010) |
| Project link | [jlevy/xflock](https://github.com/jlevy/xflock) | [tox-dev/filelock](https://github.com/tox-dev/filelock) | [tox-dev/filelock](https://github.com/tox-dev/filelock) | [tox-dev/filelock](https://github.com/tox-dev/filelock) | [flufl/flufl.lock](https://gitlab.com/flufl/flufl.lock) | [moxystudio/node-proper-lockfile](https://github.com/moxystudio/node-proper-lockfile) | [git/git](https://github.com/git/git) | [sqlite.org/wal](https://www.sqlite.org/wal.html) |

*(Verified firsthand against `tox-dev/filelock` v4.7.0 `4e5a605`, `flufl.lock` 10.0.0
`12d06149`, `node-proper-lockfile` v4.1.2 `9f8c303c`, Mercurial 7.2, and Git
`lockfile.c` `dec13ab6`; default-option NFSv4.2, NFSv4.1, NFSv3, and SMB 3.0 behavior is
live-verified in CI via `.github/workflows/verify-network-fs.yml`—see
[Verification Boundary](xflock-notes.md#verification-boundary).)*

**What each row means:**

- **“Safe on default-option NFS (v3/v4)”** means mutual exclusion and recovery work on
  ordinary NFS mounts without requiring special client mount options (`noac`,
  `lookupcache=none`) or synchronized clocks:
  - `xflock` is **✅ (hard; Linux nfsd verified)**: live-verified on default-option `hard`/TCP
    mounts against `sync`-exported Linux `nfsd` (v3, v4.1, and v4.2; NFSv4.0, cloud NFS
    servers, and macOS NFS clients are planned, and `soft`/`softerr` mounts and `async`
    exports are unsupported). Mutual exclusion and release work across hosts; automatic
    reclaim applies only to same-host, same-boot crashes (cross-host and post-reboot
    crashes stay fail-closed manual). In TypeScript, client/server clock skew above
    45 minutes can prune staging directories early and slow contention without breaking
    safety.
  - `filelock.FileLock` (`flock` / `LockFileEx`) is **❌**: its own docs warn against NFS
    and SMB, raw `flock` degrades silently to host-local on `nolock` or directory fds
    (`filelock.FileLock` itself refuses directory fds), and crashed NFSv3 clients can
    wedge NLM locks.
  - `filelock.SoftFileLock` (4.7) is **❌**: `O_EXCL` creation works, but stale-lock
    recovery needs `RENAME_EXCHANGE` and is disabled on NFS, POSIX release uses an
    `lstat`→`unlink` race, and `filelock`’s own docs place NFS outside its guarantee.
  - `filelock.StrictSoftFileLock` (4.7) is **⚠️**: its multi-file hard-link doorway
    (Lamport turn-taking algorithm) is ABA-free, but requires coherent directory reads
    (`noac,lookupcache=none` on NFS—disabling attribute and lookup caching, outside its
    default NFS guarantee) and has manual-only `force_break()` recovery.
  - `flufl.lock` (10.0) is **⚠️**: built for NFS via `link(2)`, but uses client-clock
    TTL (time-to-live) leases (15 s default; requires NTP; DST `mktime` hazard), has
    documented `_break()`/`unlock()` ABA races, is not fork-safe, and raises
    `AlreadyLockedError` on a lost NFSv3 `LINK` reply.
  - `proper-lockfile` (4.1) is **❌**: mixes server and client clocks on NFS with zero
    `ESTALE` handling, and its empty-dir `rmdir` / unguarded `unlock` can delete a live
    successor.
  - Git `.lock` (`lockfile.c`) is **⚠️**: single-file `O_EXCL` and `rename` works on
    NFSv3+, but a lost `CREATE` reply strands `<target>.lock` and `lockfile.c` uses
    single-threaded globals with zero `SIGKILL` recovery.
  - SQLite WAL (default POSIX VFS, which uses `fcntl` byte-range locks and WAL shared
    memory—not `flock`; its non-default `unix-dotfile` VFS uses a bare lock directory)
    is **❌** on NFS/SMB because mutable SQLite databases corrupt or stall over network
    filesystems.
- **“Safe on SMB and FAT/exFAT”** requires primitives that do not depend on POSIX hard
  links (`link(2)`), symlinks, or `RENAME_EXCHANGE`. `StrictSoftFileLock` and
  `flufl.lock` are **❌** because they require atomic hard links; `FileLock` is **❌** due
  to SMB mandatory-locking and sharing traps; `proper-lockfile` is **❌** because FAT’s
  2-second local-timezone `mtime` granularity, SMB clock skew on `mtime` heartbeats, and
  unguarded `rmdir` release break mutual exclusion; `Git .lock` is **⚠️** because lost SMB
  `CREATE` replies strand `<target>.lock` and recovery is manual; `SoftFileLock` is **⚠️**
  because POSIX stale recovery is disabled on SMB; and `xflock` is **⚠️** because Linux SMB
  disables all lock inspection and automatic reclaim (`XF-INS-05`, so timeouts name no
  holder and external `ls <lock>/held/` must be avoided during contention) and Windows and
  macOS SMB clients/servers are not yet live-verified
  ([Operational Boundaries](#operational-boundaries)).
- **“Safe on object-store FUSE (`gcsfuse`/`s3fs`)”** is **❌** for *every* filesystem
  lock: object-store FUSE mounts lack atomic directory rename and drop kernel locks to
  host-local VFS. Use native conditional writes (`If-None-Match` on S3,
  `ifGenerationMatch` on GCS) or a server database instead.
- **“Never evicts a paused holder”** distinguishes fail-closed mutexes from timer-based
  leases. `flufl.lock`, `proper-lockfile`, and `filelock.SoftFileLease` (4.7, which
  tracks liveness via a daemon `utime` heartbeat and `on_compromise` callback) all evict
  a live holder paused by `SIGSTOP`, GC, or laptop sleep without a fencing token.
  `SoftFileLock` is safe only when its optional `lifetime=` parameter is unset.
- **“Auto-recovers after local `SIGKILL` / crash”** and **“ABA-safe release and
  reclaim”**: `xflock` (Python and Rust) reclaims proven-dead same-host holders (checking
  host, `machine_id`, `boot_id`, Linux PID and time namespaces, and process start
  time/ticks—plus earlier boots on verified local filesystems) by moving only
  `owner-<token>.json`, so a delayed reclaimer can never delete a successor. It does not
  auto-recover on Linux SMB (`XF-INS-05`), in pure-Node TypeScript on Windows (where every
  holder is `"unknown"`), or across earlier boots on Linux FAT/exFAT, `overlayfs`,
  containers or non-initial PID namespaces, WSL2, or NFS.
  `SoftFileLock` (4.7) performs local dead-PID reclaim via `RENAME_EXCHANGE`
  on local Linux/macOS and Windows (without `machine_id` or zombie checks, disabled on
  NFS/SMB), uses a racy `lstat`→`unlink` release on POSIX, and never auto-reclaims an empty
  marker left by a `SIGKILL` between `open` and `write`. (Mercurial 7.2’s internal
  `host:pid` symlink lock is complete at birth when symlinks exist, but is not a standalone
  library, uses blind `unlink` release, and checks only hostname and PID namespace.)
- **“Detects external lock loss” and “Async, reentrant, or sticky-`/tmp` multi-user”:**
  `xflock`’s scoped helpers raise `LockLostError` at release time if the token file was
  already retired externally (in pure-Node TypeScript on Windows, two concurrent releases
  of one token can both return `true`, masking loss); `flufl.lock` checks `is_locked` on
  `unlock()` and raises `NotLockedError` (racy). TypeScript provides an async API with
  `AbortSignal` that yields between polls, while individual filesystem syscalls and
  macOS/Windows identity utilities (`ioreg`, `ps`, `reg.exe`) still run synchronously.
- **“Source size (LOC) and Runtime dependencies”** measures shipping implementation code
  (excluding test suites).
  `xflock` ships zero-dependency implementations in Python (~4.3k LOC—just over a quarter of
  `filelock` 4.7.0’s ~16.1k LOC across a 69-file multi-lock package covering kernel, soft,
  strict, read-write, lease, and async locks, and avoiding native C-extension dependencies
  like `flufl.lock`’s `psutil`) and TypeScript (~5.2k LOC of pure Node.js, including an
  async API with `AbortSignal`), plus a Rust crate (~7.2k LOC, OS bindings only).
- **“Maturity”** is verified from repository and release history as of December 2026:
  `xflock` itself is brand new (Dec 2026). By comparison, `filelock.FileLock` (~13 yrs,
  Feb 2014), `flufl.lock` (16+ yrs, `2.0` Nov 2010 with earlier Bazaar history), SQLite
  WAL (16+ yrs, Jul 2010), and Git `lockfile.c` (20+ yrs, Jun 2006) have over a decade
  of production deployment; `proper-lockfile` dates to Jul 2014 but has had no release
  since `4.1.2` (Jan 2021).
  Within `filelock` 4.7.0, the newer soft-lock protocols are also recent: `SoftFileLock`
  dates to Jul 2015, but its owner metadata (`3.22.0`, Feb 2026) and `RENAME_EXCHANGE`
  recovery (`4.2.1`, Oct 2026) are months old, and `StrictSoftFileLock` arrived in
  `3.30.0` (Jul 2026).

**When to use each:**

- **`xflock`:** The default for everyday lower-bandwidth cross-process file
  locking (CLIs, developer tools, coding-agent apps) whose paths may span local
  POSIX/Windows disks (also in VMs and containers), SMB, FAT/exFAT, and default-option
  NFSv3/v4—giving you ABA-safe same-host reclaim on local disks and NFS (fail-closed across
  hosts and on Linux SMB), a record complete at birth, tighter same-machine scoping,
  `LockLostError`, and zero third-party runtime dependencies (OS bindings only in Rust).
- **SQLite WAL (or a server transactional database):** First choice for hot local
  concurrency (thousands of operations per second) and structured state, or for
  multi-host failover requiring monotonic fencing tokens.
- **`tox-dev/filelock` v4.x:** Choose `FileLock` when you need sub-millisecond
  host-local regular-file kernel locks (~0.03 ms), `asyncio` integration, reentrancy, or
  untrusted multi-user sticky-`/tmp` co-tenancy; choose `SoftReadWriteLock` when you
  need shared reader-writer locks with monotonic fencing on NFS/EFS.
- **Native object-store CAS (`If-None-Match` / `ifGenerationMatch`):** Required on
  object storage and object-store FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`).

* * *

## First-Principles Derivation: Token-Named Owner Files

Directory `rename(2)` and `rmdir(2)` are server-atomic across Linux, macOS, Windows NTFS
(`MoveFileExW` without replace), SMB, and NFSv3/v4, require no `link(2)`, and exclude
threads in one process.
Two missing OS primitives determine the `xflock` design:

### 1. Born Non-Empty via Staged Directory Rename

No OS provides atomic `create_dir_with_file(path, owner_file)`. A bare
`mkdir(lock_path)` followed by writing an owner file opens an empty-directory window
where readers cannot distinguish initialization from cleanup, and POSIX
`rename(non_empty_dir, empty_dir)` silently overwrites an empty directory.
Staging `<lock>/stage-<token>/owner-<token>.json` and publishing via one atomic
`rename(<lock>/stage-<token>, <lock>/held)` ensures every lock is born **non-empty** with
complete owner metadata. Renaming onto a *non-empty* directory fails atomically
(`ENOTEMPTY` or `EEXIST` on POSIX; `EEXIST`/`PermissionError` on Windows/SMB), preventing
any contender from overwriting a held lock.

The target of that rename is one level below the lock path for two reasons:

- **The stage needs a home next to the target:** If the stage were inside the directory
  that the rename targets, that directory would never be empty, and every rename would
  fail, also without contention. So `<lock>/` stays, holds the stages, and `held/` inside
  it is what comes and goes.
- **A file cannot take the place of `held/`:** On POSIX, a rename onto an existing file
  replaces it without an error, so it does not exclude anybody.

### 2. Why Moving `<lock>/held/owner-<token>.json` Beats Directory-Rename Release

No OS provides atomic `rename_if_inode_equals` or `rmdir_if_inode_equals`. Protocols
that release or reclaim by renaming the lock directory itself suffer from the standard
concurrency **ABA race** (so named for the state sequence **A → B → A** at one shared
location):
Actor 1 inspects dead holder 1 at `held/` (state **A**) and pauses (GC, laptop sleep,
stale NFS `acdirmin`/`acdirmax` directory-entry [dentry] cache, or Windows path alias);
Actor 2 removes `held/` (state **B**); successor 2 acquires a fresh live lock at the
same `held/` pathname (which looks like state **A** again); Actor 1 resumes and renames
successor 2’s live `held/` out of the way, admitting a second holder.
Blocking that race under directory-rename release requires deterministic tombstone
directories, hazard-pointer guard files, guard-owner liveness checks, and 300-second
post-release clutter.

`xflock` eliminates ABA **by construction** by **never renaming `held/` on
release or dead-owner reclaim**. Every retirement moves **only** the token-named owner
file out of `held/`, removes `held/` if empty, and deletes the receipt:

```text
1. rename(<lock>/held/owner-<token>.json, <lock>/retire-<attempt_id>.json)
   # On a full disk (ENOSPC/EDQUOT): unlink(<lock>/held/owner-<token>.json)
2. rmdir(<lock>/held)                            # ignores ENOTEMPTY / EEXIST / ENOENT
3. unlink(<lock>/retire-<attempt_id>.json)
```

Every concurrent race resolves safely in one server-atomic step:

- **Delayed actor versus successor `B`:** Actor 1’s rename (or full-disk `unlink`) names
  `owner-A.json` explicitly.
  Even under arbitrarily stale NFS dentry caches or Windows path aliases, `held/` now
  holds `owner-B.json`, so the server returns `ENOENT` or `ESTALE` and leaves `B`
  untouched.
- **No `(st_dev, st_ino)` binding needed:** Because every retirement targets the exact
  token filename rather than an inode pair captured at acquisition, holders release
  cleanly across automounter or NFS remounts and FAT, exFAT, or SMB `noserverino` inode
  reloads.
- **Delayed `rmdir(<lock>/held)`:** If Actor 1 removes `owner-A.json` and pauses before
  `rmdir(<lock>/held)` while `B` acquires the lock (replacing the empty `held/` or
  creating a new one with `owner-B.json`), Actor 1’s delayed `rmdir` atomically fails
  with `ENOTEMPTY`/`EEXIST` because `B`’s directory is non-empty.
- **Zero tombstones or hazard guards:** No deterministic tombstone directory,
  hazard-pointer guard file, guard liveness scan, or 300-second post-release directory
  clutter is required.

Step 1 normally **renames** `owner-<token>.json` into `<lock>/retire-<attempt_id>.json`
rather than unlinking in place for two reasons:

1. **NFS `.nfsXXXX` silly-rename immunity:** Unlinking an open file on NFSv3/v4 (such as
   `owner-<token>.json` while a waiter inspects it) triggers a client “silly-rename” to
   `.nfsXXXX` *inside the same directory*. Inside `held/`, a `.nfsXXXX` file keeps
   `held/` non-empty and stalls contenders.
   Moving the file out via `rename` never silly-renames inside `held/`; any `.nfsXXXX`
   from unlinking `retire-<attempt_id>.json` lands harmlessly in `<lock>/`, where only
   the strict protocol patterns are acted on, and is removed once the reader closes its
   file descriptor.
2. **Exact per-caller lost-reply receipt (NFSv3 / NFSv4.0 `RENAME`):** Because each
   retirement uses a unique `attempt_id`, if the server commits step 1 and its reply is
   lost, the caller’s retry gets `ENOENT` and finds its own `retire-<attempt_id>.json`
   with matching `token`. Exactly one caller—the winner—returns `true`; concurrent
   operators or reclaimers with other `attempt_id` values return `false`.

A full XFS or btrfs file system can refuse that rename with `ENOSPC`, because the new
directory entry may need a block.
It does not refuse an `unlink`, so xflock then unlinks `<lock>/held/owner-<token>.json`
in place. That is equally ABA-safe and works with all `xflock` peers.
It gives up only those two properties, so that a holder can still release its lock on a
full disk. ext4 allowed the rename on a full disk in the same test.

### The Lock Directory Stays

The first acquire creates `<lock>/`, and `xflock` never removes it. That gives each lock
one directory with one name:

- **One name per lock:** One `.gitignore` pattern covers a lock, and its permissions
  belong to the lock. An administrator can prepare a lock directory for several users,
  also in a directory that they cannot write.
- **`<parent>` stays still:** After the first acquire, `xflock` creates, renames, and
  removes nothing in `<parent>`. Only on a Linux network mount does it set the timestamp
  of `<parent>`, to refresh a stale cached view. Only `held/` comes and goes, inside
  `<lock>/`, and a release or a crash can leave it empty, so other clients of a network
  drive can keep their cached view of `<parent>`.
- **Its own entries only:** A holder prunes only the stages and receipts of its own lock,
  and a scan of `<lock>/` reads only the entries of that lock, not all of `<parent>`.
- **Stray files do not block:** Files that other programs leave in `<lock>/`
  (`.DS_Store`, `Thumbs.db`, `.nfs*`) are ignored. In `held/`, they still block the lock
  (fail closed).

A directory that comes and goes while others use it would cost much more than it saves:
each mount can go on seeing the old one, and each step in it can then fail in a way that
differs between NFS, SMB, macOS, and Windows.

**So the existence of `<lock>` does not mean that the lock is held.** It means only that
the lock was used there. The lock is held while `<lock>/held/` holds an owner record.
A script can test for that in two ways:

```shell
# True while the lock is held, and also while a release, or a crash, leaves held/ empty:
test -d state/index.lock/held
# Held, with a record (prints "locked"; see xflock-cli.md):
xflock inspect --json state/index.lock | jq -r .status
```

**Removing a lock directory:** `rmdir <lock>` is safe at any time. The file system
refuses it while the directory holds anything, so it succeeds only when nobody holds,
waits for, or releases the lock, and the next acquire creates the directory again.
On a Linux SMB mount, `<lock>/` keeps a small marker file, `.xflock`
([`XF-LAY-07`](xflock-spec.md#1-on-disk-layout-paths-and-naming-grammar)), so `rmdir`
fails there. To remove a lock directory that no program uses there, delete
`<lock>/.xflock` first and then run `rmdir <lock>`. If a program staged in the meantime,
`rmdir` still refuses, and that program makes the marker again.
**Never use `rm -rf` on a lock directory that a program may be using**, and never delete
anything inside it by hand: that removes the record of a holder or the stages of waiters,
and the next acquire can then grant the lock to a second holder.
Use a fixed set of lock names rather than a new name per job; dynamic names leave one
empty directory per name, and `<parent>` cannot be removed with `rmdir` until they are
gone.
If someone deletes `<lock>/` while a process acquires, the process creates it again and
stages again.

Because retirement empties `held/` before `rmdir(<lock>/held)`, an **empty** `held/` is
an explicit unlocked or in-transition state.
On POSIX, the next acquirer’s `rename(stage_dir, <lock>/held)` atomically replaces an
empty `held/` (on a Linux SMB mount, the client removes it and repeats the rename); on
Windows NTFS and macOS SMB mounts (where renaming onto an existing empty directory
fails), an acquirer observing an empty `held/` verifies it is not a symlink or Windows
junction/reparse point, calls `rmdir(<lock>/held)`, and retries `rename`.
Non-empty unrelated directories remain strictly protected (`ENOTEMPTY` / invalid).
Consequently, `xflock` must never share `lock_path` with callers of another lock
protocol, such as bare `mkdir`: migrating an existing lock path requires a **non-rolling
cutover** (stop all old-protocol callers and clear leftover files before the first
`xflock` caller runs). That includes xflock 0.2 and earlier, whose layout differs
([Upgrading from xflock 0.2 or Earlier](#upgrading-from-xflock-02-or-earlier)).

* * *

## Semantics, Boundaries, and Intentional Omissions

### Fail-Closed Local Scope and Intentional Omissions

- **Local-scope dead-owner recovery:** With `reclaim_dead=True` (default), automatic
  reclaim applies only to holders proven dead on **this machine** (`host` and
  `machine_id`) in **this PID namespace**—either in the current boot, or on Linux’s
  initial PID namespace (`pid:[4026531836]`) and macOS in an earlier boot **only when**
  the lock sits on a verified local-only filesystem and the token’s UTC timestamp
  strictly precedes this boot time minus 60 s (see
  [Conservative Process Liveness Contract](xflock-spec.md#4-conservative-process-liveness-contract)).
  Locks stranded by a container restart, a host reboot under a container or WSL2, a
  reboot on a network or shared-VM mount, a reboot without a readable machine ID, a
  remote host crash, or any crash of a holder on a Linux SMB mount remain held until an
  operator releases them by token—the same fail-closed end state as an NLM dead-client
  wedge, but visibly inspectable and cleared in one call.
- **Intentional omissions (no synthetic instance IDs, no timed leases):**
  `xflock` omits synthetic environment-variable instance IDs, explicit override IDs, and
  age-based expiry. Any override ID duplicated across replicas, shared during rolling
  updates, or inherited by a child entering a new PID namespace (sandbox, nested
  container, `unshare`) silently authorizes live-lock theft.
  Even strict-looking scheduler settings—such as Kubernetes `CronJob` with
  `concurrencyPolicy: Forbid` and `podReplacementPolicy: Failed`—allow overlap in
  upstream controller edge cases (manual runs, missed status sync, force-deleted pods),
  so deployment exclusivity cannot be safely assumed inside a filesystem library.
  An explicit-only extension remains possible in a later record format if a
  genuinely fenced runtime needs it.
- **Unique machine IDs and cloned images:** Cloned Linux and macOS VMs, container
  images, CI runners, and microVM sandboxes routinely share a baked `/etc/machine-id`
  and identical hostname while booting independently with distinct kernel `boot_id`
  UUIDs. Restricting earlier-boot reclaim to verified local-only filesystems plus the
  60-second boot-time margin prevents live Linux/macOS clones on a shared mount from
  reclaiming each other’s locks across different `boot_id`s. Windows lacks a kernel boot
  UUID (run `sysprep` so cloned Windows VMs on SMB have unique `MachineGuid`s), and
  within the same boot identity (such as live RAM-snapshot-cloned microVMs or
  checkpoint/restore (`CRIU`) restores), unique machine IDs or hostnames are still
  required unless callers pass `reclaim_dead=False`. Both hostname and machine ID are
  read live on each acquire/reclaim probe (never cached for the process lifetime) so
  processes already running before a snapshot immediately pick up rotated identities.
- **Containers and WSL2:** Non-initial Linux PID namespace numbers are recycled across
  boots, so Linux earlier-boot proof is restricted to `pid:[4026531836]`. On WSL2, the
  host is the WSL utility VM (`vmIdleTimeout` / `wsl --shutdown`), and idle
  distributions stop after `instanceIdleTimeout` and restart in a new PID namespace;
  dead holders are reclaimed only while the distribution stays running.
  Windows containers are untested; pass `reclaim_dead=False` unless co-located
  containers see each other’s PIDs.
- **`reclaim_dead=False`:** Disables all liveness inference and dead-owner retirement
  (Git-style operator-only mode); expired entries in `<lock>/` are still pruned
  strictly by age.

### Supported, Planned, and Unsupported Filesystems

`xflock` supports a filesystem only when it is both widely used for shared writable state
and reliable under heavy concurrent use. Every other filesystem is explicitly unsupported,
with no special-case protocol code, options, or guarantees.

#### Supported

- **Local block-device and memory filesystems:** Linux (`ext2`, `ext3`, `ext4`, `xfs`,
  `btrfs`, `zfs`, `tmpfs`, `f2fs`, `bcachefs`, `reiserfs`, `jfs`, `nilfs2`, `apfs`), macOS
  (`apfs`, `hfs`, `ufs`, `tmpfs`), and Windows (`NTFS`). This includes local block-device
  disks and named volumes inside VMs, containers, and WSL2’s native Linux filesystem.
- **FAT and exFAT:** Supported on local and removable volumes (`vfat`, `msdos`, `exfat`).
  On Linux they are excluded from the `XF-LIV-02` verified-local earlier-boot allow-list,
  so a lock stranded by a reboot requires operator release.
- **Linux kernel `overlayfs`:** Supported for locking and same-boot dead-owner reclaim
  (excluded from `XF-LIV-02` earlier-boot reclaim).
- **Default-option `hard` NFSv3, NFSv4.1, and NFSv4.2 over TCP:** Live-verified on Linux
  `nfsd` with default attribute and directory caching (`noac` is not required).
- **Default-option SMB 3.0:** Live-verified on Linux `cifs.ko` against Samba (with and
  without `serverino`), subject to the Linux SMB inspection limit (`XF-INS-05`: no
  automatic dead-owner reclaim on Linux SMB mounts; see
  [Operational Boundaries](#operational-boundaries)).

#### Planned (Not Yet Verified)

- **`virtiofs` served by open-source `virtiofsd` (default cache mode):** Planned for
  validation across multiple guests sharing a host directory. Once validated, `XF-NAM-05`
  will allow `virtiofs` through while closed host-folder shares remain unsupported by
  documentation.
- **Additional NFS targets:** NFSv4.0, non-Linux NFS servers (AWS EFS, GCP Filestore,
  NetApp ONTAP, NFS-Ganesha), and macOS as an NFS client.
- **Additional SMB targets and Linux SMB reclaim:** Windows SMB servers and clients, macOS
  as an SMB client, and automatic dead-owner reclaim on Linux SMB mounts.

#### Unsupported Filesystems

All filesystem classes below are out of scope for `xflock`:

- **FUSE mounts (all types):** Object-store FUSE (`gcsfuse`, `s3fs`, `rclone mount`),
  SFTP FUSE (`sshfs`), `fuse-overlayfs`, `bindfs`, `mergerfs`, `gocryptfs`, `encfs`,
  `ntfs-3g`, GlusterFS and CephFS FUSE clients, JuiceFS, macOS FUSE (`macfuse`, `osxfuse`,
  `FUSE-T`), and Windows user-mode filesystems (WinFsp, Dokan). Userspace daemons over
  non-POSIX transports or opaque caches lack reliable atomic directory and cache
  guarantees. Use native conditional writes (`If-None-Match` on S3, `ifGenerationMatch` on
  GCS) for object storage, or a local/NFS/SMB volume or server database.
- **Host-to-VM and container folder shares with closed or unverified host servers:**
  Docker Desktop folder sharing, OrbStack, Podman Desktop on macOS, Lima and Colima `vz`,
  and `virtiofs` mounts. Inside a VM or container, place locks on the guest’s
  own local disk or a named volume instead of a host-shared folder.
- **`9p` (`v9fs`) mounts:** QEMU `virtio-9p`, WSL2 Windows-drive mounts (`/mnt/c`), and
  `minikube mount`. Designed for VM passthrough rather than concurrent multi-client
  workloads, with single-client cache modes (`cache=loose`, `cache=fscache`). (`xflock`
  still guards against `9p` spoofing host `statfs` magic in `XF-LIV-02` so cloned VMs fail
  closed across boots.)
- **NFS `soft` and `softerr` mounts, and `async` server exports:** On a `soft` or
  `softerr` mount, a timed-out RPC returns `EIO` or `ETIMEDOUT` while the request may
  still execute on the server, stranding locks and risking silent data corruption on
  protected writes. Always use standard `hard` NFS mounts (the default) and `sync` exports.
- **Object-store NFS and SMB gateways:** Gateways exposing S3 or GCS buckets as NFS or SMB
  inherit object-storage consistency limits and cannot be distinguished from real NFS or
  SMB by clients.

#### Runtime Detection Boundary

Runtime filesystem detection in `xflock` is a **best-effort guardrail**, not an exhaustive
firewall:

- **Automatic refusal on Linux FUSE ([`XF-NAM-05`](xflock-spec.md#path-anchoring-and-name-validation)):**
  Before creating or mutating any directory on Linux, acquisition checks `statfs` on the
  parent directory (or deepest existing ancestor when `make_parents=True`) and refuses any
  `FUSE_SUPER_MAGIC` (`0x65735546`) mount with `ENOTSUP` (`io::ErrorKind::Unsupported` in
  Rust). Because Linux’s FUSE kernel interface shares that superblock magic, one check
  refuses userspace FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`, `sshfs`),
  `fuse-overlayfs`, and `virtiofs`. Release intentionally skips this check so existing
  locks can always be released.
- **Not refused automatically:** macOS FUSE mounts (`macfuse`, `osxfuse`, `FUSE-T`),
  Windows user-mode filesystems (WinFsp, Dokan), `overlayfs` layered over a FUSE mount,
  `9p`, NFS `soft`/`softerr` mounts, and object-store NFS/SMB gateways are not refused at
  runtime.

### Operational Boundaries

- **Persistent lock directory (use fixed lock names):** `<lock>/` stays after the first
  acquire, empty when no process uses the lock (see
  [The Lock Directory Stays](#the-lock-directory-stays)), except for the marker
  `<lock>/.xflock` on a Linux SMB mount.
  Use a fixed set of lock names rather than per-job or per-request names so empty lock
  directories do not accumulate and block `rmdir` of the parent directory.
  `rmdir <lock>` removes one safely (on a Linux SMB mount, after `rm <lock>/.xflock`);
  never `rm -rf` a lock directory that may be in use.
- **Lock filename rules (`XF-NAM-02`) and dynamic keys:** Lock filenames allow up to 128
  ASCII letters, digits, `_`, `-`, and `.`, cannot start with `-`, cannot end with `.` or
  `.locktmp` (any ASCII case), and cannot have a Windows reserved device name before the
  first `.`. Check candidate names with `is_valid_lock_name()` (`isValidLockName()` in
  TypeScript). Avoid lock names in one directory that differ only in ASCII case: they
  name one lock on a case-insensitive volume and two on another. If you map a bounded
  set of application keys onto lock names, sanitize disallowed characters and append a
  short cryptographic hash suffix (such as 12–16 hex characters of SHA-256) so distinct
  keys never alias onto the same lock name.
- **Same-user or shared-group participants:** Whoever can write `<lock>/` can break the
  lock, by renaming `held/` away or removing the stages of waiters, so only the users of
  a lock may write its directory. All callers sharing a lock must run as the same user,
  or share a group with `umask 002` and a setgid, group-writable `<lock>/` (or an
  equivalent POSIX/NFSv4 ACL). An administrator can prepare such a lock directory, also
  in a directory that its users cannot write:

  ```shell
  install -d -m 2775 -g appusers /srv/app/state/index.lock
  ```

  - **Sticky directories that all users can write** (such as `/tmp`, `/run/lock`, and
    `/dev/shm`, mode `1777`, where only an entry’s owner can remove or rename it): any
    user can create `<lock>/` there first.
    So an acquire refuses, with `EPERM`, a `<lock>/` that belongs neither to this user
    nor to the owner of the sticky directory
    ([`XF-PUB-08`](xflock-spec.md#31-publish-acquire)), as Linux does for files with
    [`fs.protected_regular`](https://docs.kernel.org/admin-guide/sysctl/fs.html#protected-regular)
    `= 1`. `xflock inspect` still reports such a lock directory, as `unlocked` when it
    holds no `held/`.
    Users who share a lock in `/tmp` need a lock directory that root created for them, or
    a directory that only they can write.
    A sticky directory that only a group can write, such as a team directory with mode
    `1770`, is not refused: its users trust each other.
    The check cannot tell apart owners that the system does not map. In a user namespace,
    the files of all users outside it show the same overflow ID (`65534`), and an NFS
    export with `all_squash` gives every file one owner, so a lock directory of another
    user looks like one of this user’s own there, and the check accepts it.
  - **No sticky bit on `<lock>/`:** In a sticky `<lock>/`, a user of the same group can
    remove the record of a dead holder but not its `held/`. The lock then looks free, and
    only the user who created that `held/` (or root) can acquire it.
  - **Permission errors:** Acquisition fails immediately if `<parent>` is missing, if
    this user may not create a missing `<lock>/`, or if this user may not write
    `<lock>/`. The error names this rule, but not which permission is missing.
    Any other refusal can end by itself, so acquisition waits until its timeout, and the
    `LockTimeoutError` names the refusal.
- **Full disk:** Acquisition fails immediately with the filesystem error (`ENOSPC` or
  `EDQUOT`), and release still works via in-place unlink (`XF-RET-02`).
- **Foreign entries inside `<lock>/`:** Files that other programs place directly in
  `<lock>/`—such as Finder (`.DS_Store`), Windows Explorer (`Thumbs.db`), or an NFS
  silly-rename (`.nfs*`)—are ignored. They never block the lock, and `xflock` never
  deletes them.
- **Foreign entries inside `<lock>/held/`:** If an external actor—such as Finder
  (`.DS_Store`), macOS AppleDouble metadata (`._*`), Windows Explorer (`Thumbs.db`), an
  indexer, or an NFS silly-rename (`.nfs*`)—places a foreign non-owner entry inside a
  held `<lock>/held/`, the holder or an operator verifying `owner-<token>.json` can still
  retire `owner-<token>.json` cleanly instead of remaining trapped holding the lock.
  Implementations never blindly delete unknown foreign entries: after retirement,
  `rmdir(<lock>/held)` leaves the foreign entries in place and reports the leftovers
  clearly. Those foreign entries prevent new acquisitions until removed.
- **Linux SMB mounts:** Locking, waiting, and releasing work there as elsewhere, but
  `xflock` does not inspect a held lock ([`XF-INS-05`](xflock-spec.md#32-inspection)).
  If one process lists `<lock>/held/` or opens a record in it while others publish or
  release, all of them can stall in the client kernel. An open did so for more than
  75 s in an older test. Listings did so for 5 to 9 s each time in our CI runs on Linux
  7.0 with Samba 4.23.6, which is how long Samba lets a request wait for a lock before it
  tries again (`source3/lib/g_lock.c`). A listing of `<lock>/` itself
  can do that too. So `xflock` lists `<lock>/` there only when it prunes, to refresh a
  stale cached view after an error, and until an acquire has made the marker file
  `<lock>/.xflock`, after a listing that found no lock of xflock 0.2 or earlier
  ([`XF-LAY-07`](xflock-spec.md#1-on-disk-layout-paths-and-naming-grammar)).
  Nothing removes that marker, so `rmdir <lock>` fails there until someone deletes
  `<lock>/.xflock` (see
  [The Lock Directory Stays](#the-lock-directory-stays)). This has six consequences:
  - The lock of a dead holder is not reclaimed automatically. An operator releases it by
    token ([Operator Recovery](#operator-recovery)). Automatic reclaim there is planned.
  - `LockTimeoutError` names no holder (`holder_state == "contended"`).
  - Foreign entries in `<lock>/held/` are not reported on release. The next acquisition
    times out until someone removes them.
  - External programs that list `<lock>/held/` while processes contend on it, such as
    `ls` or a file manager, can still cause such stalls, and so can programs that list
    `<lock>/` itself. Programs that list `<parent>` rarely do.
  - Each lock directory there keeps the empty file `.xflock`.
  - If a process is killed with `SIGKILL` while reading a lock record, the client can
    leave the file open on the server until the share is unmounted. The next release can
    then wait about 35 s until Samba releases that handle.
- **Co-tenant metadata visibility:** `owner-<token>.json` is created with mode `0o664`
  (umask-masked), readable by anyone who can traverse `<parent>` and `<lock>/` (`host`,
  `pid`, `boot_id`, namespaces, and keyed `machine_id` hash—never the raw machine ID).
  Restrict the permissions of `<lock>/` or `<parent>` (`0700` or `2770`) where that
  disclosure is unacceptable.
- **Unsupported filesystems:** See
  [Supported, Planned, and Unsupported Filesystems](#supported-planned-and-unsupported-filesystems)
  above, and
  [Research Notes on Unsupported FUSE Transports](#research-notes-on-unsupported-fuse-transports)
  below for source-verified failure modes on `gcsfuse` and `sshfs`.
- **SQLite on NFS and SMB:** Keep mutable SQLite databases on local storage.
  Per the SQLite URI spec, `file:<path>?mode=ro&immutable=1` disables all locking and
  change detection and is safe **only** on strictly write-once snapshot files.
- **Timed leases are not mutexes:** Unfenced age-based expiry admits two live holders
  after pauses or partitions; pair timed leases with monotonic **fencing tokens**
  enforced by the storage target.
- **Parent directories and process ownership:** `<parent>` must exist unless
  `make_parents=True`. Locks are non-reentrant and belong strictly to the acquiring
  process.

### Research Notes on Unsupported FUSE Transports

> Primary-source evidence for why object-store and SFTP FUSE mounts are unsupported; these
> transports are out of scope and have no protocol workarounds.

- **Object-store FUSE (`gcsfuse`, `s3fs`, `rclone mount`):** Verified against
  `GoogleCloudPlatform/gcsfuse` and `jacobsa/fuse`: `flock`/`fcntl` are silently
  host-local (`no_flock=1`, `no_lock=1`), `link(2)` returns `ENOSYS`, `rmdir` is
  non-atomic, stat and type caches default on (60 s TTL, 5 s negative cache), directory
  `mtime` is untracked, flat-bucket directory rename is disabled, hierarchical rename
  onto an empty target uses a non-atomic two-step `DeleteChildDir` then `RenameFolder`,
  and cross-mount flushes return `ESTALE`.
- **`sshfs` and SFTP FUSE mounts:** Verified against `libfuse/sshfs` (`sshfs-3.7.3`:
  `sshfs.c`, `cache.c`) and OpenSSH `sftp-server.c`:
  - **Mutual-exclusion break with `workaround=rename`:** `sshfs` enables
    `rename_workaround = 1` by default on macOS (`sshfs.c:4176`) and disables it only
    when the server advertises `posix-rename@openssh.com`. Without that extension, a
    contended `rename(stage, held)` renames the live holder’s `held/` directory aside
    to `held<10-random-digits>` (`sshfs.c:2506-2522`) and grants a second holder the
    lock.
  - **20-second uninvalidated directory cache:** `sshfs` defaults to `dir_cache = 1`
    with 20 s `stat`/`dir` timeouts (`cache.c:607-609`), serves `os.listdir()` from RAM
    without close-to-open revalidation, and never invalidates cache entries on a failed
    `rename` (`cache.c:454-460`), blinding peer mounts to holder turnover and recovery.
  - **Lossy SFTP v3 errors and missing POSIX metadata:** OpenSSH `errno_to_portable()`
    (`sftp-server.c:261-292`) collapses `ENOTEMPTY`, `EEXIST`, `ENOSPC`, `EDQUOT`, and
    `EXDEV` into `SSH2_FX_FAILURE` (mapped by `sshfs` to `EPERM`, breaking cross-user
    and absent-lock contention handling) and maps `ENAMETOOLONG` to
    `SSH2_FX_BAD_MESSAGE` (`EBADMSG`); SFTP v3 carries no `ctime`
    (`st_ctime = st_mtime`, `sshfs.c:913`), applies `sftp-server`’s own `umask`, lacks
    `fsyncdir` and `mkfifo`, and uses 1-second timestamp granularity.

### Performance, Durability, and Timeouts

- **Durability (`fsync=True` default in `xflock`) and measured cost:** Unlike
  atomic file-replacement helpers (which overwrite an *existing* file, triggering ext4’s
  `auto_da_alloc` data flush on rename), `xflock` publishes by renaming a staging
  directory onto a *non-existent* `<lock>/held` path.
  On delayed-allocation filesystems such as default-mount ext4 (which can record a
  rename in the journal before flushing new file bytes to disk), skipping `fsync` lets a
  power cut roughly 6–36 seconds into a hold leave a 0-byte `owner-<token>.json` inside
  `<lock>/held/` that fails closed forever as `"invalid"`, defeating earlier-boot
  recovery.
  `xflock()` and `acquire_xflock()` therefore default to `fsync=True`
  (with `fsync=False` available as an explicit opt-out for latency-sensitive local
  try-lock loops). On Linux virtio ext4, an uncontended cycle measured ~2.25 ms with
  `fsync=True` versus ~1.31 ms with `fsync=False` (~0.9–2 ms extra paid **once per
  acquisition**, not per poll); on local external macOS APFS with `fsync=False`, a cycle
  took ~2.5 ms versus ~0.03 ms for local `flock(2)`. These figures were measured with
  the layout of xflock 0.2, in which an acquire did not list the lock directory. Rotating disks and network mounts
  add media or round-trip latency; prefer coarse critical sections and `poll_interval`
  of 0.25–1.0 s on network mounts.
  Caveat on macOS: `fsync()` transfers data to the drive without flushing its volatile
  write cache; only `fcntl(F_FULLFSYNC)` orders across power loss, at tens of
  milliseconds per call, which Python and Rust do not invoke (matching SQLite’s default
  `fullfsync=OFF`). In TypeScript, Node.js/libuv routes `fs.fsyncSync` through
  `fcntl(F_FULLFSYNC)` (~10–40 ms per call, invoked twice per default `fsync: true`
  acquire), and macOS and Windows identity probes also spawn a synchronous system utility
  per acquire. Zero-length entries in `<lock>/` are pruned after retention expires;
  releases are not flushed.
- **Timeout semantics:** `timeout` must be finite and non-negative.
  It bounds the **contention retry loop**, never a single blocked kernel or unresponsive
  NFS/SMB syscall (such as a hard-mounted NFS server outage in uninterruptible sleep).
  `timeout=0` makes one attempt (plus at most one post-deadline retry after clearing an
  unlocked empty `<lock>/held` or retiring a dead holder).
  Size `timeout` to longest critical section times peak waiters plus margin (0 for
  try-locks, a few seconds for interactive CLIs, 30 s default for short updates, minutes
  for batch work); there is no queue or fairness.
- **Branching on `LockTimeoutError.holder_state`:** Surface `str(exc)` (names host, PID,
  token, and—except when `"running"`—the release call) and branch on `exc.holder_state`:
  - `"running"` or `"contended"`: lock is busy; retry with backoff or a longer timeout.
    If the message says that the last attempt to publish the lock was refused, check that
    refusal first, because nobody may hold the lock.
  - `"unknown"`: holder could not be proven dead (remote host, other
    container/namespace, unverified local PID, or an inspection I/O error such as
    `EMFILE` or `EIO`); retry within busy budget, then escalate (checking any reported
    errno).
  - `"dead"`: holder proven dead but not reclaimed (`reclaim_dead=False`, timeout
    reached first, or permission denial); retry once if `reclaim_dead=True` timed out
    mid-reclaim, else escalate without blindly enabling `reclaim_dead` on cloned-machine
    deployments.
  - `"invalid"`: on-disk content was read and rejected as corrupt, unsupported format,
    or foreign entries; escalate ([Operator Recovery](#operator-recovery), step 2).

  A lock of xflock 0.2 or earlier is not a timeout: the acquire fails at once with an
  error that says what to do
  ([Upgrading from xflock 0.2 or Earlier](#upgrading-from-xflock-02-or-earlier)).
  So does a lock directory of another user in a sticky directory, with `EPERM`.

* * *

## Operator Recovery

Use `xflock inspect <LOCK_PATH>` (or `xflock inspect --json <LOCK_PATH>` for machine-readable
`xflock-cli/v1` output; see [xflock-cli.md](xflock-cli.md)) or the library function
`inspect_xflock(lock_path)` (`inspectXflock` / `inspectXflockSync` in TypeScript) for
strictly read-only inspection of a lock path without creating anything, modifying
timestamps, or reclaiming holders. It returns a `LockInfo` snapshot with `status`
(`"unlocked"`, `"empty"`, `"locked"`, `"unlisted"`, `"contended"`, or `"invalid"`),
`holder_state` (`"running"`, `"dead"`, `"unknown"`, or `None`), `invalid_reason`, parsed
`owner` metadata, verified `token`, `record_token`, and sorted `foreign_entries`.
`LockTimeoutError` (`holder_token`) also identifies the holder when an acquisition times
out.
On machines whose hostname changes across networks (common on macOS under DHCP), exact
host matching fails closed to `"unknown"` for locks written under an earlier hostname
until an operator releases them by token.

Two platform caveats apply to read-only inspection:

- **Linux SMB mounts (`XF-INS-05`):** `xflock inspect` / `inspect_xflock` returns
  `status == "unlisted"` without listing `<lock_path>/held/`, and `LockTimeoutError`
  names no holder. When `<lock_path>/held/` is absent, inspection lists `<lock_path>/`
  there only if the marker `<lock_path>/.xflock` is absent too, to report a lock of xflock
  0.2 or earlier.
  Do not list `<lock_path>/held/` or read the record in it on a Linux SMB client while
  processes wait for the lock.
  Inspect on the server or on another machine where no process uses the lock, or stop the
  waiting processes first.
  The token is the part of the filename between `owner-` and `.json`.
- **NFS client caches and pure-Node Windows:** On remote NFS mounts, a strictly read-only
  snapshot without timestamp refresh can reflect a stale client cache view. On Windows in
  pure Node.js (TypeScript), `holderState` is always `"unknown"` when an owner is parsed
  and Win32 reparse-point attributes are not available; use Python or Rust when Windows
  process verification is required.

1. **Valid record, holder gone (`status == "locked"`):** Confirm out of band that `host`
   and `pid` in `xflock inspect` / `info.owner` (or `owner-<token>.json`) have exited, then
   run `xflock release <LOCK_PATH> --token <checked token>` (or call
   `release_xflock(lock_path, token="<checked token>")`). Always pass the token of
   the holder you verified—never a token re-read at release time (a fresh read can name
   a new live successor).
   Stale or duplicate calls exit `1` (`False` in the library) harmlessly.
   **Never `rm -r` `<lock_path>` or anything in it**: that can delete a successor’s lock
   or the stages of waiters, and then grant the lock twice. `rmdir <lock_path>` is safe:
   it succeeds only when nobody uses the lock (on a Linux SMB mount, delete
   `<lock_path>/.xflock` first).
2. **Unexpected content or foreign leftovers (`status == "invalid"`):** No API bypass
   exists by design; branch on `invalid_reason`:
   - `"unsupported_format"`: A newer version of `xflock` (`f02+`) wrote the record.
     **Upgrade `xflock` instead of releasing or removing the directory.**
     If `detail` says instead that xflock 0.2 or earlier holds the lock, follow
     [Upgrading from xflock 0.2 or Earlier](#upgrading-from-xflock-02-or-earlier).
   - `"unreadable_record"` with `record_token` set: A sole regular `owner-<token>.json` was
     damaged or left 0-byte (for example after an un-synced power cut). Confirm no holder is
     active, then retire it cleanly via
     `xflock release <LOCK_PATH> --token <record_token>` (or
     `release_xflock(lock_path, token=info.record_token)`) instead of `rm -r`.
   - `"foreign_entries"`, `"multiple_owners"`, `"not_a_lock"`, or `"unreadable_record"`
     with `record_token` unset (symlink, FIFO, or directory): Confirm that `lock_path` is
     the intended path and inspect `foreign_entries` or the directory contents.
     If a held lock merely gained foreign files (`.DS_Store`, `Thumbs.db`, `.nfs*`),
     release by token first (`xflock release` exits `73`; the library raises
     `ForeignEntriesLeftoverError` carrying `token` and `entries` after retiring the owner
     record), then remove only the listed foreign entries from `<lock_path>/held/`. For
     unrelated directories or real leftovers, stop every caller using `lock_path` before
     removing what is in `<lock_path>/held/`.
3. **Failed acquisition rollback or release failure on context-manager exit:** If
   `acquire_xflock()` raises after a commit attempt and bounded rollback fails, or if
   context-manager exit fails to release, the propagating exception carries a note
   (`__notes__`) naming `token` and the `release_xflock(...)` call (and `xflock run` prints
   an `xflock release <LOCK_PATH> --token <TOKEN>` hint to `stderr` on I/O failure).
   `xflock` also logs a warning if another exception hides the release failure.
   Local contenders with `reclaim_dead=True` can also reclaim the lock once that process
   exits, except on a Linux SMB mount.

### Upgrading from xflock 0.2 or Earlier

xflock 0.1.x and 0.2.x used another layout: the record was directly in `<lock>/`, which
existed only while the lock was held, and stages were in a hidden sibling directory,
`.<name>.locktmp/`, which 0.2.x named `<name>.locktmp/` when `<name>` starts with `.`.
The two layouts cannot share a lock, and they never hold it at the same time.
A program of this version that finds a record of the earlier layout fails at once, with
this message, and `xflock inspect` reports it as `invalid` (`unsupported_format`) with the
same message as `detail`:

```text
lock /srv/app/state/index.lock is held by xflock 0.2 or earlier (/srv/app/state/index.lock/owner-<token>.json names its process), and this version cannot share a lock with it: stop every program that uses xflock 0.2 or earlier on this lock, delete /srv/app/state/index.lock/owner-<token>.json if it is still there, upgrade those programs to xflock 0.3 or later, and run this again
```

The message never says to delete `<lock>` itself: by the time someone reads it, a program
of this version may hold the lock, and deleting `<lock>` would give it a second holder.

A program of the earlier version takes an empty lock directory for a free lock, and
otherwise waits and times out, naming an unexpected entry (on a Linux SMB mount, it names
none). Its release of a lock that it
holds removes its record and then `<lock>`. If a program of this version has staged in
`<lock>/` in the meantime, that `rmdir` fails, and the old release reports the stage as a
foreign entry that it left behind (`ForeignEntriesLeftoverError`), although its record is
gone. So mixed use does not work, and it does not fail silently.
A lock path that is an existing directory with other files in it was refused as
`not_a_lock` before, and is now used as the lock directory. Its files are left alone.

To upgrade the programs that use a lock:

1. Stop every program that uses xflock 0.2 or earlier on the lock.
2. Delete `<lock>/owner-<token>.json`, the file that the message names, if it is still
   there. Delete nothing else in `<lock>/`.
3. Upgrade all those programs to xflock 0.3 or later.
4. Start them again.

To go back to xflock 0.2 on a Linux SMB mount, stop every program that uses the lock and
delete the marker `<lock>/.xflock` first. xflock 0.2 publishes only onto an empty
directory, so with the marker there it can never get the lock.

Once no program of the earlier version runs, the hidden sibling directory
(`.<name>.locktmp/`, or `<name>.locktmp/` from 0.2.x for a name that starts with `.`) has
no use, and can be removed with `rmdir`. That is only tidying: no version reads it.

* * *

## Primary-Source References

- **Linux kernel (`torvalds/linux`) and RFCs:** `fs/locks.c`, `fs/nfs/dir.c`,
  `fs/nfs/file.c`, `fs/nfs/nfs3proc.c`, `fs/nfs/nfs4proc.c` (commit
  [`55725513`](https://github.com/torvalds/linux/commit/55725513b5ef9d462aa3e18527658a0362aaae83)),
  `fs/nfs/nfs4state.c`, `fs/lockd/{clntproc,svclock,svcsubs}.c`, `fs/nfsd/lockd.c`,
  `fs/fuse/{inode,file}.c`, `include/linux/proc_ns.h` (`PROC_PID_INIT_INO`),
  `include/uapi/linux/nsfs.h` (`PID_NS_INIT_INO`, `0xEFFFFFFC`),
  [RFC 1813 (NFSv3 §3.3.14, §4.5)](https://www.rfc-editor.org/rfc/rfc1813),
  [RFC 7530 (NFSv4 §16.27)](https://www.rfc-editor.org/rfc/rfc7530),
  [`flock(2)`](https://man7.org/linux/man-pages/man2/flock.2.html),
  [`nfs(5)`](https://man7.org/linux/man-pages/man5/nfs.5.html).
- **Git lockfiles (`git/git`):**
  [`lockfile.h`](https://github.com/git/git/blob/master/lockfile.h),
  [`lockfile.c`](https://github.com/git/git/blob/master/lockfile.c),
  [`tempfile.c`](https://github.com/git/git/blob/master/tempfile.c).
- **Runtimes, FUSE, and storage:** [`python/cpython`](https://github.com/python/cpython)
  (`Modules/posixmodule.c` Windows `os.kill(pid, 0)` mapping to `CTRL_C_EVENT`;
  `Doc/library/os.rst` `os.fsync()` calling `_commit()`), Microsoft UCRT
  `lowio/commit.cpp` (`_commit()` maps failed `FlushFileBuffers` to `EBADF`),
  [`GoogleCloudPlatform/gcsfuse`](https://github.com/GoogleCloudPlatform/gcsfuse)
  (`docs/semantics.md`, `cmd/mount.go`, `internal/fs/fs.go`),
  [`jacobsa/fuse`](https://github.com/jacobsa/fuse) (`connection.go`),
  [`libfuse/sshfs`](https://github.com/libfuse/sshfs) (`sshfs-3.7.3`: `sshfs.c`,
  `cache.c`), [`openssh/openssh-portable`](https://github.com/openssh/openssh-portable)
  (`sftp-server.c`), [SQLite URI (`immutable=1`)](https://www.sqlite.org/uri.html),
  [`Stebalien/tempfile`](https://github.com/Stebalien/tempfile) (`persist_noclobber`),
  [`astral-sh/uv`](https://github.com/astral-sh/uv) (v0.14.0, commit `088beee1`:
  `crates/uv-fs/src/locked_file.rs`, `crates/uv-cache/src/lib.rs`, issues `#8032`,
  `#12036`, `#13302`, `#13626`, `#16859`, `#18061`, `#18073`, `#22348`).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
