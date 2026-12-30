# Cross-Platform File Locking and Filesystem Concurrency

Last updated: 2026-12-30\
Human oversight: Joshua Levy ([github.com/jlevy](https://github.com/jlevy),
[x.com/ojoshe](https://x.com/ojoshe))\
Model credit: Neon, with review by Fable 5.2 and Astra 6.3

This document covers lock-selection guidance, operational boundaries, durability, and
operator recovery procedures for `xflock`.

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
`xflock release --token ...` or `release_xflock(path, token=...)`.

Relative to the closest prior art (`filelock.SoftFileLock` 4.7.0, `flufl.lock` 10.0,
`proper-lockfile` 4.1, Mercurial 7.2, and Git `lockfile.c`), `xflock` provides
three concrete advantages:

1. **ABA-safe reclaim on shared mounts:** Retirement and dead-owner reclaim cannot fall
   into an **ABA race** (the standard concurrency **A → B → A** problem, where `<lock>`
   starts occupied [**A**], is removed [**B**], and is re-acquired at the same path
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

The `xflock` documentation is organized into five companion documents:

- **[`xflock-reference.md`](xflock-reference.md)** *(this document)*: Lock selection,
  shared-mount evidence, prior-art comparison, operational boundaries, durability, and
  operator recovery.
- **[`xflock-design.md`](xflock-design.md):** First-principles derivation of the key
  protocol design forks, why simpler alternatives fail, and the `f02` (`.xflock-f02`)
  self-contained container layout analysis.
- **[`xflock-spec.md`](xflock-spec.md):** Normative, language-neutral RFC 2119 wire and
  interoperability specification covering on-disk layout, naming and
  token grammar, JSON owner schema, atomic state transitions, bounded container pruning,
  and conservative process liveness.
- **[`xflock-cli.md`](xflock-cli.md):** Standalone CLI contract (`xflock run`,
  `xflock inspect`, `xflock release`, `xflock clean`), exit codes, `xflock-cli/v1` JSON
  schema, and signal handling.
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

| Feature | `xflock` | `filelock.FileLock` (4.7) | `filelock.SoftFileLock` (4.7) | `filelock.StrictSoftFileLock` (4.7) | `flufl.lock` (10.0) | `proper-lockfile` (4.1) | Git `.lock` | SQLite WAL |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Local disks (Linux, macOS, Windows) | ✅ Py/Rs (all OSes), TS (Linux/macOS)<br>⚠️ TS on Windows (no auto-reclaim) | ✅ | ✅ | ✅ Linux, macOS, Windows (NTFS)<br>❌ No FAT/exFAT (needs hard links) | ✅ Linux, macOS<br>❌ Windows unlink issues; no FAT/exFAT | ✅ Linux, macOS, Windows (NTFS)<br>⚠️ FAT 2 s mtime | ✅ | ✅ |
| Default-option NFS (v3 / v4) | ✅ Hard mounts (Linux nfsd verified) | ❌ | ❌ | ⚠️ Requires `noac` | ⚠️ TTL / ABA races | ❌ | ⚠️ Lost reply strands lock | ❌ |
| ABA-safe release and reclaim | ✅ | ⚠️ Unlink race | ✅ Local reclaim<br>❌ Racy POSIX release | ✅ | ❌ | ❌ | ⚠️ Blind unlink on abort (no reclaim) | ✅ |
| Paused-holder safety (no TTL eviction) | ✅ | ✅ (local) | ✅ (default; no TTL) | ✅ | ❌ (15 s TTL) | ❌ (10 s mtime) | ✅ | ✅ |
| Automatic local crash recovery | ✅ Local disks, NFS, Win SMB (Py/Rs; TS on Linux/macOS)<br>❌ Manual on Linux SMB, TS on Windows, container reboots | ✅ (kernel) | ⚠️ Local disks only (empty-file gap) | ❌ (manual) | ⚠️ (TTL expiry) | ⚠️ (mtime expiry) | ❌ (manual) | ✅ |
| SMB network shares | ✅ Windows 3.1.1 (full)<br>⚠️ Linux 3.0 (lock/release; no owner inspect or auto-reclaim)<br>❌ macOS `smbfs` (unsupported) | ❌ | ⚠️ Lock/release only (no auto-reclaim) | ❌ (needs hard links) | ❌ (needs hard links) | ❌ | ⚠️ Manual (lost reply strands lock) | ❌ |
| Owner record complete at birth | ✅ | ❌ (none) | ❌ (empty gap) | ✅ | ✅ | ❌ (none) | ❌ (empty gap) | N/A |
| Nothing left when unlocked | ❌ (idle `<lock>/` with `.xflock-f02`; offline `xflock clean`) | ❌ (stays) | ✅ | ❌ (`.filelock/`) | ✅ | ✅ | ✅ | ❌ (DB files) |
| Detects external lock loss (`LockLostError`) | ✅ At release (Py/Rs; TS on Linux/macOS)<br>⚠️ TS on Windows (concurrent-release race) | ❌ | ❌ | ❌ | ⚠️ (`NotLockedError`, racy) | ⚠️ (callback) | ❌ | ✅ (tx error) |
| High-frequency local ops (~10k+ ops/sec) | ❌ (~1–3 ms Py/Rs; TS slower on macOS/Win) | ✅ (~0.03 ms) | ⚠️ (~0.5–2 ms) | ❌ (30+ syscalls) | ❌ | ❌ | ⚠️ | ✅ |
| Async, reentrant, or sticky-`/tmp` multi-user | ✅ TS async; POSIX sticky-`/tmp` checked<br>❌ Non-reentrant; Py/Rs sync | ✅ | ✅ | ⚠️ (async/sticky) | ❌ | ⚠️ (async) | ❌ | ❌ |
| Safe on object-store FUSE (`gcsfuse`/`s3fs`) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Source size (LOC) | ~6.7k Py core (5 mod; +1.0k CLI); ~7.0k Rs; ~7.6k TS | ~16.1k (69-file multi-lock pkg) | ~16.1k (69-file multi-lock pkg) | ~16.1k (69-file multi-lock pkg) | ~0.7k (2 files) | ~0.5k (4 files) | ~1.4k C (internal) | C engine (Py stdlib) |
| Runtime dependencies | 0 (Rust: OS bindings only) | 0 | 0 | 0 | 2 (`psutil`, `atpublic`) | 3 (npm) | Internal to Git | 0 in Python; crate in Rust |
| Design | Self-contained `<lock>/` (`.xflock-f02`) with same-dir staged `rename` to `held/owner-<token>.json`; release moves only the token file out before `rmdir(held/)`. | Kernel advisory lock (`flock` / `LockFileEx`) on a dedicated regular file. | `O_CREAT \| O_EXCL` marker file with local `RENAME_EXCHANGE` dead-PID takeover. | Multi-file `os.link` Lamport doorway (Windows `FileRenameInfo`) under `.filelock/claims/`. | `link(2)` claim file with client-clock `utime` TTL lease expiry. | Empty `mkdir` directory refreshed by a periodic `utimes` mtime heartbeat. | `O_CREAT \| O_EXCL` `<target>.lock` committed atomically via `rename`. | Local ACID database using OS byte-range locks (`fcntl` / `LockFileEx`) and WAL shared memory. |
| Maturity | New (Dec 2026) | ~13 yrs (since 2014) | ~11 yrs base; v4 reclaim ~2 mos | ~5 mos (since Jul 2026) | 16+ yrs (since 2010) | ~12 yrs (inactive since 2021) | 20+ yrs (since 2006) | 16+ yrs (WAL since 2010) |
| Project link | [jlevy/xflock](https://github.com/jlevy/xflock) | [tox-dev/filelock](https://github.com/tox-dev/filelock) | [tox-dev/filelock](https://github.com/tox-dev/filelock) | [tox-dev/filelock](https://github.com/tox-dev/filelock) | [flufl/flufl.lock](https://gitlab.com/flufl/flufl.lock) | [moxystudio/node-proper-lockfile](https://github.com/moxystudio/node-proper-lockfile) | [git/git](https://github.com/git/git) | [sqlite.org/wal](https://www.sqlite.org/wal.html) |

*(Verified firsthand against `tox-dev/filelock` v4.7.0 `4e5a605`, `flufl.lock` 10.0.0
`12d06149`, `node-proper-lockfile` v4.1.2 `9f8c303c`, Mercurial 7.2, and Git
`lockfile.c` `dec13ab6`; default-option Linux NFSv4.2, NFSv4.1, NFSv3, Linux SMB 3.0,
and Windows SMB 3.1.1 behavior is live-verified in CI via
`.github/workflows/verify-network-fs.yml`—see
[Verification Boundary](xflock-notes.md#verification-boundary).)*

**What each row means:**

- **“Local disks (Linux, macOS, Windows)”** means mutual exclusion and cleanup hold on
  ordinary local disks—including FAT/exFAT removable drives—across all three OSes. `xflock`
  provides full conformance in Python and Rust across `ext4`, `btrfs`, `xfs`, `tmpfs`,
  `overlayfs`, APFS, NTFS, and FAT/exFAT; pure-Node TypeScript provides mutual exclusion on
  Windows with documented Win32 boundaries (no automatic dead-owner reclaim and no
  single-winner concurrent NTFS release; see
  [`conformance/fs-policy-matrix.md`](../conformance/fs-policy-matrix.md)).
  `StrictSoftFileLock` and `flufl.lock` lack FAT/exFAT support (**❌**) because they
  require POSIX hard links (`link(2)`), and `flufl.lock` also hits Windows sharing-mode
  unlink failures. `proper-lockfile` is **⚠️** on FAT/exFAT because FAT’s 2-second
  local-timezone `mtime` granularity breaks its heartbeat lease assumptions.
- **“Default-option NFS (v3 / v4)”** means mutual exclusion and recovery work on
  ordinary NFS mounts without requiring special client mount options (`noac`,
  `lookupcache=none`) or synchronized clocks:
  - `xflock` is **✅ Hard mounts (Linux nfsd verified)**: live-verified on default-option `hard`/TCP
    mounts against `sync`-exported Linux `nfsd` (v3, v4.1, and v4.2; NFSv4.0, cloud NFS
    servers, and macOS NFS clients are planned, and `soft`/`softerr` mounts and `async`
    exports are unsupported; see [Operational Boundaries](#operational-boundaries) for the
    upstream Linux 7.0+ NFSv4 `SIGKILL` directory-delegation stall workaround). Mutual exclusion and release work across hosts; automatic
    reclaim applies only to same-host, same-boot crashes (cross-host and post-reboot
    crashes stay fail-closed manual). All three implementations anchor stage-pruning age on
    the filesystem’s clock rather than the local client clock.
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
- **“SMB network shares”** highlights the SMB-specific support split in one place.
  `StrictSoftFileLock` and `flufl.lock` are **❌** because they require atomic hard links;
  `FileLock` is **❌** due to SMB mandatory-locking and sharing traps; `proper-lockfile` is
  **❌** because SMB clock skew on `mtime` heartbeats and unguarded `rmdir` release break
  mutual exclusion; `Git .lock` is **⚠️** because lost SMB `CREATE` replies strand
  `<target>.lock` and recovery is manual; `SoftFileLock` is **⚠️** because POSIX stale
  recovery is disabled on SMB; and `xflock` varies by OS:
  - **✅ Windows SMB 3.1.1 (full):** Live-verified in CI with mutual exclusion, read-only
    inspection, `clean_xflock`, and Python/Rust automatic same-host dead-holder reclaim.
  - **⚠️ Linux SMB 3.0 (lock/release; no owner inspect or auto-reclaim):** Preserves
    mutual exclusion, ABA-safe token release, `assert_owned()`, and offline
    `clean_xflock()` (which lists `<lock>/`, so run it only after all contenders have
    stopped), but skips listing `<lock>/` and opening owner files during active use
    (`XF-INS-05`: `inspect_xflock` returns `"unlisted"` without reading unknown owner
    records, timeouts name no holder, automatic dead-owner reclaim is disabled, and
    external `ls <lock>/` must be avoided during contention).
  - **❌ macOS SMB (`smbfs`, unsupported):** Explicitly unsupported due to Apple `smbfs`
    kernel lease-break deadlocks ([Unsupported Filesystems](#unsupported-filesystems)).
- **“Safe on object-store FUSE (`gcsfuse`/`s3fs`)”** is **❌** for *every* filesystem
  lock: object-store FUSE mounts lack atomic directory rename and drop kernel locks to
  host-local VFS. Use native conditional writes (`If-None-Match` on S3,
  `ifGenerationMatch` on GCS) or a server database instead.
- **“Paused-holder safety (no TTL eviction)”** distinguishes fail-closed mutexes from
  timer-based leases. `flufl.lock`, `proper-lockfile`, and `filelock.SoftFileLease` (4.7,
  which tracks liveness via a daemon `utime` heartbeat and `on_compromise` callback) all
  evict a live holder paused by `SIGSTOP`, GC, or laptop sleep without a fencing token.
  `SoftFileLock` is safe only when its optional `lifetime=` parameter is unset.
- **“Automatic local crash recovery”** and **“ABA-safe release and reclaim”**: `xflock`
  (Python and Rust across all OSes, and TypeScript on Linux and macOS) automatically
  reclaims proven-dead same-host holders on local disks, default NFS, and Windows SMB
  (checking host, `machine_id`, `boot_id`, Linux PID and time namespaces, and process
  start time/ticks—plus earlier boots on verified local filesystems) by moving only
  `owner-<token>.json`, so a delayed reclaimer can never delete a successor. It stays
  fail-closed (manual token release) across hosts, across container/PID-namespace or
  non-local reboots (Linux FAT/exFAT, `overlayfs`, WSL2, NFS), in pure-Node TypeScript on
  Windows (where every holder is `"unknown"`), and on Linux SMB (see **SMB network
  shares** above).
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
  `AbortSignal` that yields between polls (while individual filesystem syscalls and
  macOS/Windows system utilities run synchronously); Python provides cooperative
  cancellation via `cancel_event: threading.Event | None` (`LockCancelledError`). `xflock`
  is non-reentrant. On POSIX sticky world-writable directories (`/tmp`, `/private/tmp`),
  `f02` checks `lstat(<lock>).st_uid in {geteuid(), stat(<parent>).st_uid}` (`XF-PUB-08`)
  before writing inside `<lock>/`, blocking same-host container hijacking; on mounts that
  remap or collapse UIDs (`all_squash`, `root_squash`, mismatched NFSv4 ID maps, or
  unprivileged Linux user namespaces), still place locks in a per-user `0700` or
  shared-group `2770` non-sticky directory.
- **“Source size (LOC) and Runtime dependencies”** measures shipping implementation code
  (excluding test suites).
  `xflock` ships zero-dependency implementations in Python (~6.7k core LOC across 5
  modules, plus ~1.0k CLI LOC across 2 modules—under half of `filelock` 4.7.0’s
  ~16.1k LOC across a 69-file multi-lock package covering kernel, soft, strict,
  read-write, lease, and async locks, and avoiding native C-extension dependencies like
  `flufl.lock`’s `psutil`) and TypeScript (~7.6k LOC of pure Node.js, including an async
  API with `AbortSignal`), plus a Rust crate (~7.0k prod LOC, OS bindings only).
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
  POSIX/Windows disks (also in VMs and containers), Windows and Linux SMB, FAT/exFAT, and
  default-option NFSv3/v4—giving you ABA-safe same-host reclaim on local disks and NFS (fail-closed across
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

## Protocol Summary: Self-Contained `f02` Container and Token-Named Owner Files

For the full first-principles derivation of the key protocol design forks, why simpler
alternatives fail, and why `xflock` uses the `f02` flat container layout, see
[`xflock-design.md`](xflock-design.md).

In brief, `xflock` keeps every protocol artifact inside one container directory `<lock>/`
marked by an immutable 0-byte `<lock>/.xflock-f02` file, and relies on server-atomic
directory `rename(2)` and `rmdir(2)` across Linux, macOS, Windows NTFS (`MoveFileExW`
without replace), SMB, and NFSv3/v4:

1. **Born non-empty via same-directory staged rename:** Acquirers verify `<lock>/` and
   `<lock>/.xflock-f02` (initializing the container once via `.init-<token>` off Linux SMB
   so non-empty unrelated directories and legacy `f01` locks fail fast with
   `InvalidLockContainerError`), write and flush `owner-<token>.json` inside
   `<lock>/stage-<token>/`, and publish via one same-directory atomic
   `rename(<lock>/stage-<token>/, <lock>/held/)`. Every lock is born non-empty with
   complete owner metadata, and renaming onto an occupied non-empty directory fails
   atomically.
2. **ABA-safe retirement by token:** Release and dead-owner reclaim never rename
   `<lock>/held/` itself; they target only the exact token-named owner file:

```text
1. rename(<lock>/held/owner-<token>.json, <lock>/retire-<attempt_id>.json)
   # On a full disk (ENOSPC/EDQUOT): unlink(<lock>/held/owner-<token>.json)
2. rmdir(<lock>/held)  # ignores ENOENT; off Linux SMB, non-empty without a successor raises ForeignEntriesLeftoverError
3. unlink(<lock>/retire-<attempt_id>.json)
```

Moving only `owner-<token>.json` prevents a delayed actor from deleting a successor’s
live lock (eliminating **A → B → A** races without inode binding, tombstones, or hazard
guards), keeps NFS `.nfsXXXX` silly-renames out of `<lock>/held/`, and gives each caller a
unique `retire-<attempt_id>.json` receipt across lost NFS `RENAME` replies. On a full
XFS or btrfs disk (`ENOSPC`/`EDQUOT`), falling back to in-place `unlink` ensures holders
can always release.

### Persistent Container `<lock>/` and Offline Cleanup (`clean_xflock`)

Keeping `.xflock-f02`, `held/`, `stage-<token>/`, `retire-<attempt_id>.json`, and
`clean-<id>/` inside one container directory `<lock>/` leaves `<parent>` untouched after
first use (cutting NFS `<parent>` scan RPCs and avoiding crowded FAT/exFAT parent-scan
penalties), makes publish and `stage`→`clean` renames same-directory, eliminates sibling
`.locktmp` clutter and dotfile aliasing, lets administrators pre-create `<lock>/` inside a
read-only `<parent>`, and keeps every `.gitignore` down to one pattern (`*.lock/`).

**The idle container `<lock>/` (containing `.xflock-f02`) remains on disk after release.**
`xflock` never removes `<lock>/` automatically, because removing and recreating a shared
container directory under contention triggers stale-handle (`ESTALE`) and
directory-delegation failures across NFS, SMB, macOS, and Windows.
Use a fixed set of lock names rather than a new name per job; when no process is
acquiring, holding, or releasing a lock, remove an idle container offline with
`xflock clean <LOCK_PATH>` or `clean_xflock(lock_path)` (`cleanXflock` / `cleanXflockSync`
in TypeScript), which verifies `.xflock-f02` is the sole entry inside `<lock>/` before
unlinking it and calling non-recursive `rmdir(<lock>)`. **Never `rm -rf <lock>` while
processes contend on it.**

Because retirement empties `<lock>/held/` before `rmdir(<lock>/held/)`, an **empty**
directory at `<lock>/held/` is an explicit unlocked or in-transition state.
On POSIX, the next acquirer’s `rename(<lock>/stage-<token>/, <lock>/held/)` atomically
replaces an empty `<lock>/held/` (on Linux SMB, `cifs_rename2()` removes it and retries);
on Windows NTFS (where renaming onto an existing empty directory fails), an
acquirer observing an empty `<lock>/held/` verifies it is not a symlink or Windows
junction/reparse point, calls `rmdir(<lock>/held/)`, and retries `rename`.
Non-empty unrelated directories remain protected: off Linux SMB, pointing `xflock` at an
unmarked non-empty directory or a legacy `f01` `<lock>/owner-<token>.json` directory fails
fast with `InvalidLockContainerError` without writing a byte.

* * *

## Semantics, Boundaries, and Intentional Omissions

### Fail-Closed Local Scope and Intentional Omissions

- **Local-scope dead-owner recovery:** With `reclaim_dead=True` (default), automatic
  reclaim applies only to holders proven dead on **this machine** (`host` and
  `machine_id`) and (on Linux) in **this PID namespace**—either in the current boot, or on Linux’s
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
  (Git-style operator-only mode); expired protocol entries inside `<lock>/` are still
  pruned strictly by age (off Linux SMB).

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
- **Default-option Linux SMB 3.0:** Live-verified on Linux `cifs.ko` against Samba (with
  and without `serverino`), subject to the Linux SMB inspection limit (`XF-INS-05`: no
  automatic dead-owner reclaim on Linux SMB mounts; see
  [Operational Boundaries](#operational-boundaries)).
- **Windows SMB 3.1.1:** Live-verified on Windows Server 2025 over dual loopback UNC
  endpoints (`\\127.0.0.1` and `\\localhost`) across Python, Rust, and TypeScript, with
  full read-only inspection, `clean_xflock`, and automatic same-host dead-owner reclaim in
  Python and Rust (pure-Node TypeScript fails closed as `"unknown"` on Windows per
  `XF-LIV-06`).

#### Planned (Not Yet Verified)

- **`virtiofs` served by open-source `virtiofsd` (default cache mode):** Planned for
  validation across multiple guests sharing a host directory. Once validated, `XF-NAM-05`
  will allow `virtiofs` through while closed host-folder shares remain unsupported by
  documentation.
- **Additional NFS targets:** NFSv4.0, non-Linux NFS servers (AWS EFS, GCP Filestore,
  NetApp ONTAP, NFS-Ganesha), and macOS as an NFS client.
- **Additional SMB targets and Linux SMB reclaim:** Multi-host LAN and cloud SMB servers
  (such as Azure Files SMB) and automatic dead-owner reclaim on Linux SMB mounts.

#### Unsupported Filesystems

All filesystem classes below are out of scope for `xflock`:

- **macOS SMB (`smbfs`) mounts:** Live testing on macOS 26.7.3 (Darwin 25.6.0) against
  default Samba 4.25.3 (SMB 3.1.1) with two independent `mount_smbfs -o forcenewsession`
  client sessions reliably deadlocks Apple’s `smbfs` kernel client into permanent
  uninterruptible `U`-state sleep within 1 second under concurrent lock contention (leaving
  processes unkillable even by `SIGKILL` and stalling peer sessions for Samba’s 35 s
  `SMB2_OPLOCK_BREAK_TIMEOUT` with `STATUS_SHARING_VIOLATION` / `EBUSY`), even with zero
  directory listing and `F_NOCACHE` on opened files. Per `xflock`’s reliability policy,
  macOS SMB is unsupported and carries no special-case protocol workarounds.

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
  On Linux, every acquire checks `statfs` on `<lock>` itself (and on `<parent>` or the
  deepest existing ancestor when `make_parents=True` before creating `<lock>`) and refuses
  any `FUSE_SUPER_MAGIC` (`0x65735546`) mount with `ENOTSUP` (`io::ErrorKind::Unsupported`
  in Rust). Because Linux’s FUSE kernel interface shares that superblock magic, one check
  refuses userspace FUSE mounts (`gcsfuse`, `s3fs`, `rclone mount`, `sshfs`),
  `fuse-overlayfs`, and `virtiofs`—even when an existing `<lock>/.xflock-f02` sits on a
  FUSE mount point. Inspection and release intentionally skip this check so operators can
  always inspect and recover locks.
- **Not refused automatically:** macOS SMB (`smbfs`), macOS FUSE mounts (`macfuse`,
  `osxfuse`, `FUSE-T`), Windows user-mode filesystems (WinFsp, Dokan), `overlayfs` layered
  over a FUSE mount, `9p`, NFS `soft`/`softerr` mounts, and object-store NFS/SMB gateways
  are not refused at runtime.

### Operational Boundaries

- **Persistent container directory (exclusive ownership; use fixed lock names):** One idle
  container directory `<lock>/` (holding the immutable 0-byte `.xflock-f02` marker)
  remains on disk after release (see
  [Persistent Container `<lock>/` and Offline Cleanup](#persistent-container-lock-and-offline-cleanup-clean_xflock)).
  `xflock` exclusively owns `<lock>/` and everything inside it: **never place application
  files, sub-locks, or other data inside `<lock>/`** (for example, placing anything at
  `<lock>/held` blocks the lock, and any extra entry blocks `clean_xflock`). Use a fixed
  set of lock names rather than per-job or per-request names; remove idle containers
  offline with `xflock clean <LOCK_PATH>` or `clean_xflock(lock_path)`. If a crashed
  process left an expired `stage-*`, `retire-*`, `clean-*`, or `.init-*` entry inside
  `<lock>/` (making `clean_xflock` refuse with `reason="not_empty"`), after the 1-hour
  retention window (off Linux SMB) one normal acquire-and-release cycle with `timeout > 0`
  prunes expired protocol leftovers automatically so `clean_xflock` then succeeds.
- **Lock filename rules (`XF-NAM-02`) and dynamic keys:** Lock filenames allow up to 128
  ASCII letters, digits, `_`, `-`, and `.`, cannot start with `-`, cannot end with `.`,
  and cannot have a Windows reserved device name before the first `.`. Check candidate
  names with `is_valid_lock_name()` (`isValidLockName()` in TypeScript). Avoid names that
  differ only in ASCII case in the same directory (they alias on case-insensitive APFS,
  NTFS, and SMB volumes). If you map a bounded set of application keys onto lock names,
  sanitize disallowed characters and append a short cryptographic hash suffix (such as
  12–16 hex characters of SHA-256) so distinct keys never alias onto the same lock name.
- **Same-user, shared-group, and POSIX sticky-`/tmp` participants:** All callers sharing a
  lock must run as the same user, or share a group with `umask 002` on a setgid, non-sticky
  parent directory (or an equivalent POSIX/NFSv4 ACL).
  On POSIX, when `<parent>` (resolved via `stat(<parent>)`, following symlinks such as
  macOS `/tmp` → `/private/tmp`) is sticky and world-writable (`S_ISVTX | S_IWOTH`),
  `xflock` verifies `lstat(<lock>).st_uid in {geteuid(), stat(<parent>).st_uid}`
  (`XF-PUB-08`) on every acquire before writing inside `<lock>/`, preventing a local
  co-tenant from hijacking `<lock>/`. However, POSIX UID checks cannot separate co-tenants
  when UIDs are remapped or collapsed (NFS `all_squash` / `root_squash`, mismatched NFSv4
  ID maps, or unprivileged Linux user namespaces), and sticky directories prevent
  non-owners from removing another user’s `<lock>/`; prefer a per-user (`0700`) or
  shared-group (`2770`) non-sticky subdirectory on multi-user hosts and shared mounts.
  An administrator can also pre-create `<lock>/` (with `.xflock-f02`) owned by a service
  user inside a read-only `<parent>`.
  On POSIX, acquisition fails immediately if `<parent>` is missing, if this user may not
  write `<lock>/`, or if `<lock>/` fails container verification (`PermissionError` or
  `InvalidLockContainerError`); on Windows, `PermissionError` during staging or publish
  retries briefly for sharing violations (up to 1 s) or until the acquire timeout. Any
  other publish refusal waits until the timeout, and `LockTimeoutError` names the
  refusal.
- **Full disk:** Acquisition fails immediately with the filesystem error (`ENOSPC` or
  `EDQUOT`), and release still works via in-place unlink (`XF-RET-02`).
- **Foreign entries inside `<lock>/held/`:** If an external actor—such as Finder
  (`.DS_Store`), macOS AppleDouble metadata (`._*`), Windows Explorer (`Thumbs.db`), an
  indexer, or an NFS silly-rename (`.nfs*`)—places a foreign non-owner entry inside a
  held `<lock>/held/`, the holder or an operator verifying `owner-<token>.json` can still
  retire `owner-<token>.json` cleanly instead of remaining trapped holding the lock.
  Implementations never blindly delete unknown foreign entries: after retirement,
  `rmdir(<lock>/held)` leaves the foreign entries in place and reports the leftovers clearly
  (or routes them to `on_foreign_entries="warn"` / `onForeignEntries`).
  Those foreign entries prevent new acquisitions until removed. Foreign entries inside an
  already-initialized `<lock>/` (outside `held/`) are ignored during active locking, but
  cause offline `clean_xflock` / `xflock clean` to refuse with `reason="not_empty"`.
- **Linux 7.0+ NFSv4.1/v4.2 `SIGKILL` directory-delegation stalls
  ([`#31`](https://github.com/jlevy/xflock/issues/31)):** On Linux 7.0 (through 7.5-rc1),
  killing a process with `SIGKILL` during a synchronous NFSv4 `GETATTR` compound that
  requested a directory delegation (`_nfs4_proc_getattr`) can orphan a directory delegation
  on `nfsd`, stalling any conflicting mutation inside `<lock>/` (same-directory publish or
  retire `rename`, `mkdir`, `unlink`) on `NFS4ERR_DELAY` for up to the server lease period
  plus recall grace (~90 s default, observed ~103–119 s). **Scope:** affects Linux 7.0+
  clients mounting NFSv4.1 or NFSv4.2 with default `nfsv4.directory_delegations=Y` under
  `SIGKILL` (~0.2% of continuous `SIGKILL` stress rounds: 6 of 2,952 with delegations
  enabled, 0 of 1,566 disabled); does **not** affect NFSv3, Linux `< 7.0`, non-Linux
  clients, local disks, SMB, or normal exits. **Mutual exclusion is preserved
  (`overlaps=0`)**, though in TypeScript’s async API (`withXflock`, `acquireXflock`)
  synchronous `node:fs` syscalls run on the main thread and block the event loop for the
  duration of a kernel stall. On affected Linux clients, set
  `nfsv4.directory_delegations=N` **before mounting** (never toggle at runtime while
  delegations are held).
- **Linux SMB mounts:** Locking, waiting, and releasing (including manual release by
  token) work there as elsewhere, but `xflock` never lists `<lock>/` or `<lock>/held/` and
  never opens an owner record inside `<lock>/held/` ([`XF-INS-05`](xflock-spec.md#32-inspection),
  `XF-PRN-04`; `inspect_xflock` returns `status == "unlisted"` and one-time initialization
  creates `.xflock-f02` directly via `O_CREAT | O_EXCL | O_NOFOLLOW` without listing
  `<lock>/`).
  If one process lists `<lock>/` or `<lock>/held/` or opens a record inside while others
  publish or release, all of them can hang in the client kernel until a reboot (observed on
  Linux 7.0). This has five consequences:
  - The lock of a dead holder is not reclaimed automatically. An operator releases it by
    token ([Operator Recovery](#operator-recovery)). Automatic reclaim there is planned.
  - `LockTimeoutError` names no holder (`holder_state == "contended"`).
  - Foreign entries in `<lock>/held/` are not reported on release. The next acquisition
    times out until someone removes them.
  - External programs that list `<lock>/` or `<lock>/held/` while processes contend on it,
    such as `ls` or a file manager, can still trigger that kernel bug. Because
    `clean_xflock` / `xflock clean` intentionally lists `<lock>/` to verify it is empty,
    run it on Linux SMB **strictly offline** after every contender has stopped.
  - If a process is killed with `SIGKILL` while reading a lock record, the client can
    leave the file open on the server until the share is unmounted. The next release can
    then wait about 35 s until Samba releases that handle.
- **Co-tenant metadata visibility and private modes (`private=True`):** By default,
  `<lock>/` and `<lock>/held/` use mode `0o775` and `owner-<token>.json` uses `0o664`
  (umask-masked), readable by anyone who can traverse `<parent>` (`host`, `pid`,
  `boot_id`, namespaces, and keyed `machine_id` hash—never the raw machine ID). Pass
  `private=True` (Python), `LockOptions::new().private(true)` (Rust), `private: true`
  (TypeScript), or `xflock run --private` (CLI) to create newly created parent directories
  (`make_parents=True`), `<lock>/`, `<lock>/held/`, and protocol files atomically at
  `0o700` / `0o600` on POSIX (no-op on Windows; pre-existing directories are never
  `chmod`ed).
- **Pre-publish ownership check (`XfLock.assert_owned()`):** Read-only `inspect_xflock()`
  does not issue a server revalidation RPC and can show stale client caches on NFSv3/v4.
  Call `lease.assert_owned()` (`assertOwned()` / `assertOwnedSync()` in TypeScript) right
  before an atomic publish step (such as `os.replace()`): it checks process and fork
  identity, handle release state, and `<lock>/held/owner-<token>.json` with
  `O_NOFOLLOW | O_NONBLOCK` and `S_ISREG` plus a server timestamp revalidation
  (`futimens` / `SETATTR` on POSIX, `utimensat` without opening the file on Linux SMB per
  `XF-INS-05`, or Win32 `SetFileTime` on Windows), raising `LockLostError` if ownership
  was lost or replaced. On non-local or unverified mounts, unsupported timestamp updates
  (and pure-Node explicit-timestamp `EPERM` on UID-squashed mounts such as NFS
  `all_squash` or Linux SMB `uid=0`) fail closed by propagating an operational error
  rather than confirming ownership without server validation. This is a point-in-time
  server-validated check, not a storage-enforced fencing token: ownership can still change
  between `assert_owned()` returning and the subsequent publish operation if an operator
  releases the lock or the process pauses.
- **Explicit non-goals (`LOCK_SH` and `pass_fds`):** `xflock` is strictly an exclusive
  mutex scoped to the acquiring process. Shared reader locks (`LOCK_SH` / read-write
  locks) and child-process file-descriptor lock inheritance (`pass_fds`) are explicit
  non-goals; keep OS `flock`/`fcntl` or a database for shared-reader workloads, and use
  `xflock run` when you need a wrapper holding a lock across a child command’s lifetime.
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
    contended `rename(stage, <lock>)` renames the live holder’s `<lock>` directory aside
    to `<lock><10-random-digits>` (`sshfs.c:2506-2522`) and grants a second holder the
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
  `<lock>/held/` that fails closed forever as `"invalid"`, defeating earlier-boot recovery.
  `xflock()` and `acquire_xflock()` therefore default to `fsync=True`
  (with `fsync=False` available as an explicit opt-out for latency-sensitive local
  try-lock loops). On Linux virtio ext4, an uncontended cycle measures ~2.25 ms with
  `fsync=True` versus ~1.31 ms with `fsync=False` (~0.9–2 ms extra paid **once per
  acquisition**, not per poll); on local external macOS APFS with `fsync=False`, a cycle
  takes ~2.5 ms versus ~0.03 ms for local `flock(2)`. Rotating disks and network mounts
  add media or round-trip latency; prefer coarse critical sections and `poll_interval`
  of 0.25–1.0 s on network mounts.
  Caveat on macOS: `fsync()` transfers data to the drive without flushing its volatile
  write cache; only `fcntl(F_FULLFSYNC)` orders across power loss, at tens of
  milliseconds per call, which Python and Rust do not invoke (matching SQLite’s default
  `fullfsync=OFF`). In TypeScript, Node.js/libuv routes `fs.fsyncSync` through
  `fcntl(F_FULLFSYNC)` (~10–40 ms per call, invoked twice per default `fsync: true`
  acquire), and staging on macOS and Windows reads the live machine ID via a synchronous
  system utility (`ioreg` on macOS, `reg.exe` on Windows) on every acquire (macOS
  liveness probes also spawn synchronous utilities). Zero-length protocol entries in
  `<lock>/` are pruned after retention expires (off Linux SMB); releases are not flushed.
- **Timeout semantics and long-wait NFS polling:** `timeout` accepts any finite
  non-negative number, or `None` in Python (`LockOptions::no_timeout()` in Rust;
  `timeoutMs: null` in TypeScript) to wait indefinitely. Python honors `cancel_event` and
  async TypeScript (`acquireXflock` / `withXflock`) honors `AbortSignal` during indefinite
  waits; synchronous TypeScript (`acquireXflockSync` / `withXflockSync`) blocks the JS
  thread with `Atomics.wait`, so external timers and `AbortSignal.timeout()` cannot fire
  during waits (a synchronous `abort()` inside `onContention` is still checked), and Rust’s
  `LockOptions::no_timeout()` cannot be cancelled externally (for cancellable long waits in
  Rust, loop with a finite `timeout` and check an `AtomicBool` or channel between calls).
  It bounds the **contention retry loop**, never a single blocked kernel or unresponsive
  NFS/SMB syscall (such as a hard-mounted NFS server outage in uninterruptible sleep).
  `timeout=0` makes one attempt (plus at most one post-deadline retry after clearing an
  unlocked empty `<lock>/held` or retiring a dead holder).
  Size `timeout` to longest critical section times peak waiters plus margin (0 for
  try-locks, a few seconds for interactive CLIs, 30 s default for short updates, minutes
  for batch work); there is no queue or fairness.
  For long-wait NFS locks (tens of seconds or minutes), raise `poll_interval` from the
  `0.05 s` (`50 ms`, 20 Hz) default to `0.25–1.0 s` (`250–1000 ms`) to avoid unnecessary
  NFS metadata RPC traffic.
- **Contention progress (`on_contention`) and `LockTimeoutError` fields:** Python
  (`on_contention`) and TypeScript (`onContention`) accept an optional callback invoked at
  most once with a `LockInfo` snapshot right before the first contention sleep (never on
  immediate acquisition, immediate dead-owner reclaim, or `timeout=0`), letting
  interactive CLIs log who holds the lock without extra disk I/O or losing jittered
  backoff. On timeout, `LockTimeoutError` (`LockError::Timeout` in Rust) exposes
  `holder_token`, `holder_state`, and structured `holder_owner` (`LockOwner`, `None` on
  Linux SMB or when no valid record was parsed). Surface `str(exc)` and branch on
  `exc.holder_state`:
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

* * *

## Operator Recovery

Use `xflock inspect <LOCK_PATH>` (or `xflock inspect --json <LOCK_PATH>` for machine-readable
`xflock-cli/v1` output; see [xflock-cli.md](xflock-cli.md)) or the library function
`inspect_xflock(lock_path)` (`inspectXflock` / `inspectXflockSync` in TypeScript) for
strictly read-only inspection of a lock path without creating sidecars, modifying
timestamps, or reclaiming holders. It returns a `LockInfo` snapshot with `lock_path`,
`status` (`"unlocked"`, `"empty"`, `"locked"`, `"unlisted"`, `"contended"`, or
`"invalid"`), `holder_state` (`"running"`, `"dead"`, `"unknown"`, or `None`),
`invalid_reason`, parsed `owner` metadata, verified `token`, `record_token`, sorted
`foreign_entries` (capped at 64 entries), and `detail`.
`LockTimeoutError` (`holder_token`) also identifies the holder when an acquisition times
out.
On machines whose hostname changes across networks (common on macOS under DHCP), exact
host matching fails closed to `"unknown"` for locks written under an earlier hostname
until an operator releases them by token.

Two platform caveats apply to read-only inspection:

- **Linux SMB mounts (`XF-INS-05`):** When `<lock_path>/` is held or unmarked,
  `xflock inspect` / `inspect_xflock` returns `status == "unlisted"` without listing
  `<lock_path>/` or `<lock_path>/held/` (an initialized idle container with no `held/`
  directory reports `status == "unlocked"`), and `LockTimeoutError` names no holder.
  Do not list `<lock_path>/` or `<lock_path>/held/` or read the record inside on a Linux
  SMB client while processes wait for the lock.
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
   **Never `rm -r` `<lock_path>`**: deleting `owner-<token>.json` in place exposes an
   empty directory or deletes a successor’s lock.
2. **Unexpected content or foreign leftovers (`status == "invalid"`):** No API bypass
   exists by design; branch on `invalid_reason`:
   - `"legacy_f01_lock"`: The directory contains a legacy `f01` `owner-<token>.json`
     directly inside `<lock>/` without `.xflock-f02` (or, on Linux SMB, an unmarked legacy
     sibling `.locktmp` sidecar). Stop every `v0.1`/`v0.2` (`f01`) caller on this path,
     then either release the legacy lock with `v0.2` (`xflock release --token <TOKEN>
     <LOCK_PATH>`) or remove `<lock>/owner-<TOKEN>.json`, `<lock>/`, and its sibling
     `.<name>.locktmp/` (or `<name>.locktmp/` for dotfiles) once all `f01` callers are
     stopped; finally upgrade all callers to `v0.3.0` (`f02`) and retry. Note that `v0.3`
     `release_xflock` / `xflock release` also fails fast with `legacy_f01_lock` (exit
     `74`) if pointed at an `f01` lock instead of silently returning `False`.
   - `"unsupported_format"`: A newer or unsupported record format (such as `f03+` or an
     `f01` record placed inside `held/`) wrote the record. For newer `f03+` formats,
     **upgrade `xflock` instead of releasing or removing the directory.**
   - `"unreadable_record"` with `record_token` set: A sole regular `owner-<token>.json` was
     damaged or left 0-byte (for example after an un-synced power cut). Confirm no holder is
     active, then retire it cleanly via
     `xflock release <LOCK_PATH> --token <record_token>` (or
     `release_xflock(lock_path, token=info.record_token)`) instead of `rm -r`. In Python
     only (not Rust or TypeScript), `format_release_command()`, `XfLock.release_command()`,
     and `LockInfo.release_command()` format a shell-quoted `xflock release` command using
     POSIX `shlex.join` on Unix and Windows CRT double-quoting on Windows (on Windows,
     `cmd.exe` `%VAR%` and PowerShell `$var` expansion inside double quotes remain caller
     shell concerns; programmatic callers should call `release_xflock()` directly).
   - `"foreign_entries"`, `"multiple_owners"`, `"not_a_lock"`, or `"unreadable_record"`
     with `record_token` unset (symlink, FIFO, or directory): Confirm that `lock_path` is
     the intended path and inspect `foreign_entries` or the directory contents.
     If a held lock merely gained foreign files inside `<lock>/held/` (`.DS_Store`,
     `Thumbs.db`, `.nfs*`), release by token first (`xflock release` exits `73`; the
     library raises `ForeignEntriesLeftoverError` carrying `token` and `entries` after
     retiring the owner record, or invokes `on_foreign_entries="warn"` /
     `onForeignEntries` when configured), then remove only the listed foreign entries. For
     unrelated directories or real leftovers, stop every caller using `lock_path` before
     removing `<lock_path>/` (and use `xflock clean <LOCK_PATH>` only offline for idle
     `f02` containers).
3. **Failed acquisition rollback or release failure on context-manager exit:** If
   `acquire_xflock()` raises after a commit attempt and bounded rollback fails, or if
   scoped exit fails to release, the propagating error carries recovery metadata naming
   `token` and the release call (in Python via `__notes__`, in Rust via `WithLockError`,
   and in TypeScript appended to `err.message` or `cause`; `xflock run` prints an
   `xflock release <LOCK_PATH> --token <TOKEN>` hint to `stderr` on post-command release
   I/O failure).
   `xflock` also logs a warning if another exception hides the release failure.
   Local contenders with `reclaim_dead=True` can also reclaim the lock once that process
   exits, except on a Linux SMB mount.

### Migrating from Legacy 0-Byte `fcntl.flock` Files

When migrating a lock path from a legacy 0-byte `fcntl.flock` regular file onto `xflock`
(which needs a directory at `<lock_path>`), stop all legacy `flock` writers first—including
writers on the same host—then clear the idle regular file before calling
`acquire_xflock()`. Do not blindly unlink the old file: a stray legacy process may still
hold an `flock` on it, or the path may contain non-empty data.
Clear an idle 0-byte legacy lock file safely on POSIX by pinning `<parent>` with
`O_DIRECTORY` (following parent symlinks such as `/tmp` -> `/private/tmp` on macOS and
`/var/run` -> `/run` on Linux, while applying `O_NOFOLLOW` to `lock_path.name`), opening
the file with `O_RDWR` (required by Linux NFSv4 for `LOCK_EX`, where `O_RDONLY` fails with
`EBADF`), taking a non-blocking exclusive `flock`, re-verifying size `0` and matching
`(st_dev, st_ino)` while holding the `flock`, and unlinking via `dir_fd`:

```python
import errno, fcntl, os, stat
from pathlib import Path

def clear_legacy_empty_flock_file(lock_path: Path) -> bool:
    """Remove an idle 0-byte legacy flock regular file at `lock_path`; return True if removed."""
    try:
        parent_fd = os.open(lock_path.parent, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        return False
    try:
        try:
            # O_RDWR: Linux NFSv4 requires a writable descriptor for flock(LOCK_EX);
            # O_RDONLY fails with EBADF on NFSv4.
            fd = os.open(
                lock_path.name,
                os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=parent_fd,
            )
        except OSError as exc:
            # Absent, directory, symlink (ELOOP/EMLINK/EFTYPE), or non-regular node (e.g. socket).
            if exc.errno in {
                errno.ENOENT,
                errno.EISDIR,
                errno.EPERM,
                errno.ELOOP,
                errno.EMLINK,
                getattr(errno, "EFTYPE", errno.ELOOP),
                errno.ENXIO,
                errno.EOPNOTSUPP,
            }:
                return False
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size != 0:
                return False
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False  # An active legacy holder still holds the flock.
            # Re-verify size and inode link identity while holding LOCK_EX.
            st2 = os.fstat(fd)
            try:
                lst = os.lstat(lock_path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                return False
            if (
                not stat.S_ISREG(lst.st_mode)
                or st2.st_size != 0
                or (lst.st_dev, lst.st_ino) != (st2.st_dev, st2.st_ino)
            ):
                return False
            try:
                os.unlink(lock_path.name, dir_fd=parent_fd)
            except FileNotFoundError:
                return False
            return True
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)
```

`clear_legacy_empty_flock_file` is an offline cutover guard against deleting non-empty or
actively held files, not a live cross-protocol bridge: if a legacy `flock` waiter is
already blocked in `flock(fd, LOCK_EX)` on the old inode when this helper unlinks and
closes it, that waiter will wake up on the unlinked inode at the same time a new `xflock`
holder acquires `<lock_path>/` (standard `fcntl.flock` and `filelock` callers do not
re-verify path-inode identity after `flock` returns).
Stop all legacy `flock` writers—on the same host and across hosts on shared mounts—before
switching a lock path from `flock` to `xflock`.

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
