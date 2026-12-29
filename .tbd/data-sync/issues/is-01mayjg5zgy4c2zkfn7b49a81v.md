---
type: is
id: is-01mayjg5zgy4c2zkfn7b49a81v
title: "Linux 7.0+ NFSv4 kernel bug: SIGKILL mid-GET_DIR_DELEGATION orphans delegation for 90s (docs + harness follow-up)"
kind: bug
status: open
priority: 3
version: 7
labels:
  - review-s
  - pr-41
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T14:57:31.118Z
updated_at: 2026-12-29T19:28:36.565Z
---
## Summary

During `v0.2.0` release verification (`release.yml` run [`52318296326`](https://github.com/jlevy/xflock/actions/runs/52318296326), attempt 1, job [`161806198247`](https://github.com/jlevy/xflock/actions/runs/52318296326/job/161806198247), commit [`4b0aa1b`](https://github.com/jlevy/xflock/commit/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb)), the Python loopback NFSv4.1 `sigkill-stress` test stalled past its 10 s `stop_timeout` (`stop_ms=10008.2`, `overlaps=0`).

Kernel-source, harness, and historical CI forensics confirm this is an **upstream Linux 7.0+ NFSv4 client bug** in [`_nfs4_proc_getattr()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L4411-L4477) (still unfixed on `torvalds/linux` `master` [`86d355d34e65`](https://github.com/torvalds/linux/commit/86d355d34e65da9a2d131bbebaa247b6b049823a) at [`fs/nfs/nfs4proc.c#L4444-L4517`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L4444-L4517)) — **not** an `xflock` protocol defect or `v0.2.0` regression:

- `SIGKILL`ing a process on one NFSv4.1 or NFSv4.2 client mid-`GETATTR + GET_DIR_DELEGATION` orphans a directory delegation on `nfsd`.
- Conflicting mutations from another NFSv4 client then stall on `NFS4ERR_DELAY` for up to the server’s full lease period (`nn->nfsd4_lease`, default **90 s**), holding `sb->s_vfs_rename_mutex` and blocking other cross-directory `rename()` calls on that mount uninterruptibly in VFS `__start_renaming`.
- Mutual exclusion was preserved (`overlaps=0` across all 411 in-scope `sigkill-stress` runs).
- **Linux client workaround:** Set `nfsv4.directory_delegations=N` **before mounting** (never at runtime while NFSv4 directory delegations are held; see Ubuntu [LP #2178553](https://bugs.launchpad.net/bugs/2178553)).

Tracked internally in `tbd` bead `xf-io4t` and documented in `docs/xflock-notes.md` ([#32](https://github.com/jlevy/xflock/pull/32)).

---

## Upstream Linux Kernel Root Cause (`v7.0` through `v7.5-rc1` `master`)

### 1. Synchronous, killable `GET_DIR_DELEGATION` orphans a server lease on `SIGKILL`

1. When Client A (`nfs41a`, Client 7) inspects a newly published `<lock>` (`lstat`/`listdir`/`open`), path traversal runs [`_nfs4_proc_access()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L4740-L4774), calling `nfs_request_directory_delegation(inode)` (`NFS_INO_REQ_DIR_DELEG`, introduced in [`156b09482933`](https://github.com/torvalds/linux/commit/156b0948293362b036caf49e6e4d97cae30201de)). The next revalidation invokes [`_nfs4_proc_getattr()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L4411-L4477) (`master`: [`L4444-L4517`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L4444-L4517)).
2. [`nfs4_xdr_enc_getattr()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4xdr.c#L2358-L2373) encodes `COMPOUND { SEQUENCE, PUTFH, GET_DIR_DELEGATION, GETATTR }` and `_nfs4_proc_getattr()` runs it via **synchronous, killable** [`nfs4_call_sync_custom()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L1118-L1130) (without `RPC_TASK_ASYNC`).
   - Compare `OPEN` ([`nfs4_run_open_task()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L2594-L2647) and [`nfs4_open_release()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L2565-L2586); `master`: [`L2582-L2664`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L2582-L2664)), the only other caller of [`nfs_inode_set_delegation()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/delegation.c#L434): `OPEN` uses `RPC_TASK_ASYNC` specifically so a `SIGKILL`ed caller sets `data->cancelled = true` and lets `nfsiod` finish decoding the reply and release any granted server state.
   - Commit [`3f77eda548c8`](https://github.com/torvalds/linux/commit/3f77eda548c82564ae4a23c76b51d36c6e39c865) (*"NFSv4: Don't free slots prematurely if requesting a directory delegation"*, mirroring [`2e80dbe7ac51`](https://github.com/torvalds/linux/commit/2e80dbe7ac51a911e8a828407b1a48c5ba938cd2)) kept the session slot held until `nfs_inode_set_delegation()`, but left the RPC synchronous and killable.
3. If `SIGKILL` arrives while sleeping in [`__rpc_execute()`](https://github.com/torvalds/linux/blob/v7.0/net/sunrpc/sched.c#L909-L1004) **after** `nfsd` has executed [`nfsd4_get_dir_delegation()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4proc.c#L2510-L2550) → [`nfsd_get_dir_deleg()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4state.c#L9443-L9533), installed the VFS read lease (`kernel_setlease`) on `<lock>`, and hashed `dp` into `clp->cl_delegations`:
   - [`rpc_signal_task()`](https://github.com/torvalds/linux/blob/v7.0/net/sunrpc/sched.c#L857-L870) aborts the task with `-ERESTARTSYS`.
   - `_nfs4_proc_getattr()` only calls `nfs_inode_set_delegation()` under `case 0:`. On `-ERESTARTSYS`, it skips recording the delegation and releases the slot.
   - Result: `nfsd` holds a live read directory delegation for Client A that Client A has no record of.

### 2. 90-second `NFS4ERR_DELAY` recall stall and VFS rename-mutex cascade on Client B

1. A worker on Client B (`nfs41b`, Client 9) holds `<lock>` and calls cross-directory retire `os.rename("<lock>/owner-<tok>.json", ".locktmp/retire-<id>.json")` ([`python/src/xflock/locking.py#L1307`](https://github.com/jlevy/xflock/blob/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb/python/src/xflock/locking.py#L1307)).
2. On `nfsd`, [`nfsd_rename()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/vfs.c#L2136-L2255) → [`vfs_rename()`](https://github.com/torvalds/linux/blob/v7.0/fs/namei.c#L6014-L6021) calls `try_break_deleg(old_dir, delegated_inode)` → [`__break_lease()`](https://github.com/torvalds/linux/blob/v7.0/fs/locks.c#L1598) → [`nfsd_break_deleg_cb()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4state.c#L5499-L5525) → [`nfsd_break_one_deleg()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4state.c#L5476-L5495), queuing `CB_RECALL` to Client A ([`nfsd_breaker_owns_lease()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4state.c#L5535-L5546) returns `false` because Client B ≠ Client A).
3. Client A’s [`nfs4_callback_recall()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/callback_proc.c#L87-L127) fails `nfs_delegation_find_inode()` with `-ENOENT` and replies **`NFS4ERR_BADHANDLE`**.
4. In [`nfsd4_cb_recall_done()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4state.c#L5429-L5460) (`master`: [`L6551-L6587`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfsd/nfs4state.c#L6551-L6587)), `nfsd` retries once after `2 * HZ`, gets `NFS4ERR_BADHANDLE` again, and leaves the VFS lease active until [`nfs4_laundromat()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4state.c#L6922-L7026) revokes it after [`nn->nfsd4_lease`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/nfs4state.c#L4902) (**90 s** default).
   - Even with [`bbfa823f624d`](https://github.com/torvalds/linux/commit/bbfa823f624d41e85ebca929ac77dc2182cadfed) (*"NFSD: Destroy a recalled delegation the client does not hold"*, Patchwork series [#1138969](https://patchwork.kernel.org/series/1138969/), paired with [`dd8679ce6912`](https://github.com/torvalds/linux/commit/dd8679ce6912255cc8b2863feb60c3dad0d1836e)), [`nfsd4_deleg_recall_rejected()`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfsd/nfs4state.c#L6531) only flags `dp->dl_recall_rejected = true` and still waits for `nfs4_laundromat()` at the 90 s lease boundary.
   - `nfsd_rename()` also passes `d_inode(rd.old_dentry)` (the file, not `old_dir`/`new_dir`) to [`nfsd_wait_for_delegreturn()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfsd/vfs.c#L2208-L2213), so directory-delegation conflicts return `nfserr_jukebox` (`NFS4ERR_DELAY`) immediately.
5. On Client B, `do_renameat2()` ([`fs/namei.c#L6125`](https://github.com/torvalds/linux/blob/v7.0/fs/namei.c#L6125)) → [`__start_renaming()`](https://github.com/torvalds/linux/blob/v7.0/fs/namei.c#L3845-L3901) → [`lock_rename()`](https://github.com/torvalds/linux/blob/v7.0/fs/namei.c#L3759-L3768) holds **`sb->s_vfs_rename_mutex`** and both parent `i_rwsem`s (**`TASK_UNINTERRUPTIBLE`**, non-killable).
6. Inside `vfs_rename()` → [`nfs_rename()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/dir.c#L2756-L2872), Linux submits an **`RPC_TASK_ASYNC`** task via [`nfs_async_rename()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/unlink.c#L340-L397) and waits in [`rpc_wait_for_completion_task()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/dir.c#L2833) ([`net/sunrpc/sched.c#L343-L347`](https://github.com/torvalds/linux/blob/v7.0/net/sunrpc/sched.c#L343-L347), `wchan=rpc_wait_bit_killable`, `TASK_KILLABLE`).
7. On each `NFS4ERR_DELAY`, [`nfs_async_rename_done()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/unlink.c#L265-L281) → [`nfs4_proc_rename_done()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L5032-L5061) → [`nfs4_async_handle_exception()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L672-L719) reschedules `rpc_delay(task, ...)` with exponential backoff from [`NFS4_POLL_RETRY_MIN`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L79) (`0.1, 0.2, 0.4, 0.8, 1.6, 3.2, 6.4, 12.8, 15 s, ...`). The caller stays in `state=D wchan=rpc_wait_bit_killable` across all retries while holding `sb->s_vfs_rename_mutex`, blocking every other cross-directory `rename()` on that mount uninterruptibly in `__start_renaming`.

---

## Upstream Tracking Status (Verified 2026-12-28)

**Untracked, unpatched, and unplanned** across all checked upstream trees, Patchwork, and distro trackers:

| Tree / Tracker | Checked Ref / Query | Status |
| --- | --- | --- |
| `torvalds/linux` `master` | [`86d355d34e65`](https://github.com/torvalds/linux/commit/86d355d34e65da9a2d131bbebaa247b6b049823a) (`v7.5-rc1` / `nfs-for-7.5-1`) | [`_nfs4_proc_getattr()`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L4444-L4517) still runs synchronous `nfs4_call_sync_custom()` |
| `next/linux-next.git` `master` | `742bc5bf1c12` (`fs-next` `b2de39e57f49`) | Identical to `torvalds/linux` `master` |
| `trondmy/linux-nfs.git` | `linux-next` / `testing` (`089be476fb95`) | Merged into `86d355d34e65`; no pending `GET_DIR_DELEGATION` patches |
| `anna/linux-nfs.git` | `linux-next`, `testing`, `dir-delegations/client*` | Only `CB_NOTIFY` patches; none touch `_nfs4_proc_getattr()` sync/async path |
| `cel/linux.git` (NFSD) | `nfsd-next` (`87b69755cfd3`), `nfsd-fixes` (`fa995b8e0fb8`), `nfsd-testing` (`3680e91eef4d`) | `nfsd4_cb_recall_done()` still waits 90 s for `nfs4_laundromat()` |
| Patchwork `linux-nfs`, `bugzilla.kernel.org`, `bugzilla.redhat.com`, Launchpad | REST API & web queries (2024–2026) | 0 reports or planned series for this bug |

### Closely Adjacent Upstream Patches & Bugs
- **Patchwork [#15068202](https://patchwork.kernel.org/project/linux-nfs/patch/20261208174649.207365-1-george.vernon@canonical.com/)** (*"NFSv4: Apply attributes before installing a directory delegation"*, George Vernon, 2026-12-08): touches the same `case 0:` block of `_nfs4_proc_getattr()` and would also leak an orphaned delegation if `nfs_refresh_inode()` returns an error without calling `DELEGRETURN`.
- **Patchwork [#15124614](https://patchwork.kernel.org/project/linux-nfs/patch/20261224134238.1266498-2-zlang@kernel.org/) & [#15124615](https://patchwork.kernel.org/project/linux-nfs/patch/20261224134238.1266498-3-zlang@kernel.org/)** (Zorro Lang, 2026-12-24): async eviction-time `DELEGRETURN` and 2-slot floor (`cel/nfsd-testing` `3680e91eef4d`) — confirms 1-slot deadlock safety requirements for async `DELEGRETURN`.
- **Ubuntu [LP #2178553](https://bugs.launchpad.net/bugs/2178553)** (Triaged 2026-12-01): *"NFSv4 client deadlocks on `inode->i_lock` when `nfsv4.directory_delegations` is set to N at run time while directory delegations are held"* — operational warning to set `nfsv4.directory_delegations=N` **only before mounting**.
- **Ubuntu [LP #2194227](https://bugs.launchpad.net/bugs/2194227)** (New 2026-12-26): separate stale-directory-delegation rename/removal regression (6.19+/7.0, corresponding to `xf-m7kl` Bug 2b / `xf-qk1x`).
- **Related prior Linux commits:** [`220af23d8639`](https://github.com/torvalds/linux/commit/220af23d863995091f0edeb1e6aa0945b3db8b37) (*"NFS: Return a delegation the client fails to record"*), [`515af10044f1`](https://github.com/torvalds/linux/commit/515af10044f1c0d6f4356fcfb313465f02f484e9) (*"NFSv4: retry GETATTR if GET_DIR_DELEGATION failed"*).

---

## Forensic Evidence from Job `161806198247`

- **Environment:** `ubuntu-26.04` (`20261214.36.1`), kernel `Linux 7.0.0-1024-azure #25-Ubuntu SMP PREEMPT Wed Dec 2 14:21:04 UTC 2026 x86_64`, `nfs-kernel-server 1:2.8.5-1ubuntu1`, two-client loopback NFSv4.1 (`Client 7 = 127.0.0.1:971 / nfs41a`, `Client 9 = 169.254.203.2:930 / nfs41b`).
- **Observed output:**
  ```text
  blocked 4163 state=S wchan=hrtimer_nanosleep ... pipe_handle=13
  blocked 4160 state=D wchan=__start_renaming ... pipe_handle=14
  blocked 4165 state=S wchan=hrtimer_nanosleep ... pipe_handle=13
  blocked 4164 state=S wchan=hrtimer_nanosleep ... pipe_handle=13
  blocked 4157 state=D wchan=rpc_wait_bit_killable ... pipe_handle=14
  sigkill-stress: FAIL holds=55 kills=24 overlaps=0 recovery_ms=115.86 stop_ms=10008.2 operator_releases=0 error=5 worker(s) still blocked 10 s after the stop signal
  ```
- **Orphaned delegation observed in `/proc/fs/nfsd/clients/7/states`:**
  ```text
  - 0x000000011a76326b92fe19ab84030000: { type: deleg, access: r, superblock: "103:01:8780811", filename: "run-python-3776-v41/xflock-sigkill-9f17cfc239.lock" }
  ```
- **Exact timeline reconciliation:**
  - `4157` (Slot 5, `nfs41b`) stalled at `T ≈ 2.2 s` (`holds=55`, kill #15) for **~15.9 s**.
  - Kill #24 (`T ≈ 3.06 s`) picked Slot 3 (`nfs41b`), already blocked uninterruptibly in `__start_renaming` behind `4157`; `victim.join(timeout=5.0)` ([`devtools/verify_network_fs.py#L1000`](https://github.com/jlevy/xflock/blob/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb/devtools/verify_network_fs.py#L1000)) timed out at `T ≈ 8.06 s`, overrunning the 6.0 s kill deadline by ~1.97 s and spawning PID `4166` right as `stop_file` appeared (leaving 5 of 6 workers blocked).
  - Slots 0, 2, 4 (`4163`, `4165`, `4164` on `nfs41a`) stayed in `hrtimer_nanosleep` because holder `4157` remained alive (`state=D`) and `_sigkill_worker` does not check `stop_file` inside `xflock(..., timeout=30.0)`.
  - On `SIGKILL`, `4157` (`TASK_KILLABLE`) exited in `< 25 ms`, releasing `sb->s_vfs_rename_mutex` and letting `4160` exit immediately.
  - Post-kill recovery ran `mounts[0]` (`nfs41a`, **Client 7**) first: because Client 7 owned the orphaned delegation on inode `8780811`, `nfsd_breaker_owns_lease()` returned `true`, so Client 7 retired and `rmdir`'d `<lock>` in `115.86 ms` (`0` overlaps). Because [`vfs_rmdir()`](https://github.com/torvalds/linux/blob/v7.0/fs/namei.c#L5340) only breaks the parent directory’s delegation and never the removed directory’s own delegation, `8780811` remained visible in `/proc/fs/nfsd/clients/7/states`.
  - `nfsstat -c` reported `retrans=0`, `delegreturn=997`, `open_noat=7184`, `close=7722`, `rename=8745`, and `sequence=17` (17 `SIGKILL`-interrupted sync RPCs triggering zero-delay `nfs4_probe_sequence()` slot recovery via [`nfs41_sequence_process()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4proc.c#L847) — distinct from the stall).

---

## Historical CI Frequency & `xflock` Safety Assessment

- **Frequency:** Across all 26 in-scope Loopback NFS jobs since Dec 25 (identical `ubuntu-26.04` / `7.0.0-1024-azure` / `nfs-kernel-server 1:2.8.5-1ubuntu1` image across `v0.1.0`, `v0.1.1`, and `v0.2.0`), this occurred **1 / 411** `sigkill-stress` invocations (**1 / 109** Loopback NFS jobs across the full repo history), with **`0` overlaps** across all runs.
- **Multi-host QEMU VM lab** (separate Linux `7.0.0-56-generic` server and client kernels): **6 / 6 PASS**, `0` stalls, `0` violations.
- **Zero `v0.2.0` regression:** `git diff v0.1.1..v0.2.0` confirms zero behavioral or syscall changes in `xflock` acquire/contend/reclaim/release paths; commit [`4b0aa1b`](https://github.com/jlevy/xflock/commit/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb) passed both dry-run rehearsal [`52292741190`](https://github.com/jlevy/xflock/actions/runs/52292741190) and rerun job [`161813672577`](https://github.com/jlevy/xflock/actions/runs/52318296326/job/161813672577).
- **Safety under background async `RENAME` retries:** Even though [`nfs_async_rename_done()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/unlink.c#L265-L281) does not cancel in-flight retries when a caller is `SIGKILL`ed, `xflock`’s token-named retire rename ([`locking.py#L1307`](https://github.com/jlevy/xflock/blob/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb/python/src/xflock/locking.py#L1307)) fails with `ENOENT` on any late retry and cannot touch a successor lock (and a late publish rename at [`locking.py#L1660`](https://github.com/jlevy/xflock/blob/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb/python/src/xflock/locking.py#L1660) records the dead PID for normal reclaim with zero critical-section entry).

---

## Upstream Fix Direction & Minimal Standalone Reproducer

- **Client fix (~80–120 LOC, self-contained):** Mirror `OPEN`’s existing `RPC_TASK_ASYNC` cancellation pattern ([`nfs4_run_open_task()`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L2611-L2664) / [`nfs4_open_release()`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L2582-L2603)) inside [`_nfs4_proc_getattr()`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L4444-L4517) **only when `args.get_dir_deleg` is true** (preserving the zero-allocation sync fast path for all other `GETATTR`s):
  - Pin `inode` and superblock via `nfs_igrab_and_active()` / `nfs_iput_and_deactive()`, hold `get_cred()`, copy `fh`/`fattr`, and initialize `gdd_res.status = GDD4_UNAVAIL`.
  - On `SIGKILL` (`-ERESTARTSYS`), set `data->cancelled = true; smp_wmb();` and let `nfsiod` finish decoding `gdd_res`.
  - In `nfs4_getattr_release()`, whenever `gdd_res.status == GDD4_OK` on a cancelled call — or when trailing `GETATTR` (decoded after `GET_DIR_DELEGATION` in [`nfs4_xdr_dec_getattr()`](https://github.com/torvalds/linux/blob/v7.0/fs/nfs/nfs4xdr.c#L6545-L6569)) or `nfs_refresh_inode()` fails — return the stateid via existing async [`nfs4_proc_delegreturn(inode, cred, &gdd_res.deleg, NULL, /* issync = */ 0)`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfs/nfs4proc.c#L6973-L6993) before `nfs4_sequence_free_slot()` (deadlock-free even on 1-slot sessions).
- **Complementary server-side optimization (optional separate `nfsd` patch):** In [`nfsd4_cb_recall_done()`](https://github.com/torvalds/linux/blob/86d355d34e65da9a2d131bbebaa247b6b049823a/fs/nfsd/nfs4state.c#L6551-L6587), queue confirmed `NFS4ERR_BADHANDLE`/`NFS4ERR_BAD_STATEID` rejections (`retired_at_send == true`) for immediate `laundry_wq` reaping (`mod_delayed_work(..., 0)`) instead of waiting 90 s.
- **Standalone reproducer (<50 LOC, no `xflock`):** Two loopback NFSv4.1/4.2 clients (separate netns + UTS hostname) with `tc netem delay 3ms` on the veth link; Client A loops `access(dir)` + `stat(dir)` with parent `SIGKILL` after ~3 ms while Client B renames a file out of `dir`. Reproduces the 90 s `rpc_wait_bit_killable` / `__start_renaming` stall and two `-NFS4ERR_BADHANDLE` `CB_RECALL` replies within seconds.

---

## Planned Follow-Ups

- [x] **Docs:** Record this Linux 7.0+ NFSv4 directory-delegation `SIGKILL` orphan bug and `nfsv4.directory_delegations=N` (set before mounting) client workaround in `docs/xflock-notes.md` ([#32](https://github.com/jlevy/xflock/pull/32)).
- [ ] **CI harness diagnostics ([`devtools/verify_network_fs.py#L799`](https://github.com/jlevy/xflock/blob/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb/devtools/verify_network_fs.py#L799) & [`devtools/netfs/loopback.sh#L383`](https://github.com/jlevy/xflock/blob/4b0aa1bb8341d8b86232cfeb21dc153d1f4539fb/devtools/netfs/loopback.sh#L383)):**
  - Capture diagnostics **before** `_kill_process_tree()` while blocked workers are still live (`diagnose()` currently runs in the `EXIT` trap after workers are dead and `<lock>` is deleted).
  - Include `slot` and `mount` labels, unreaped `victim.join(timeout=5.0)` tracking, `/proc/<pid>/syscall`, `/proc/<pid>/stack`, `/sys/kernel/debug/sunrpc/rpc_clnt/*/tasks`, `nfsstat -s`, and timestamped `/proc/fs/nfsd/clients/*/states`.
- [ ] **CI policy decision:** Decide whether loopback `sigkill-stress` on Linux 7.0+ should set `DIR_DELEGATIONS=N` before mounting (while keeping a separate non-`SIGKILL` pass with directory delegations enabled) or keep default directory delegations and accept rare ~0.2% 90 s kernel stalls.
- [ ] **Upstream Linux kernel report (optional):** Send the standalone reproducer and async `_nfs4_proc_getattr()` patch sketch to `linux-nfs@vger.kernel.org`.

## Notes

Tracked on GitHub: https://github.com/jlevy/xflock/issues/31 (verified untracked/unpatched/unplanned upstream across linux-next, trondmy, anna, cel, Patchwork, Kernel/RH Bugzilla, Launchpad as of 2026-12-28; LP #2178553 warns nfsv4.directory_delegations=N must be set before mounting; clean ~80-120 LOC async getattr fix mirrors OPEN)

Review S finding S4 (https://github.com/jlevy/xflock/pull/43#pullrequestreview-6546997944): the kill test still allows only 10 s on NFS at c2d00410a. Proposed answer to the CI policy question: stall_seconds of about 150 on NFSv4.1/4.2 when directory_delegations is Y; keep the overlap check and NFSv3 strict. Evidence: 6 of 2,952 stress rounds with delegations, 0 of 1,566 without, waits of 103 to 119 s. Part of epic xf-q4zq.

S4 fixed in PR #41 commit c7eb96e (Stack #42): added `_NFS_DIR_DELEGATION_STALL_S = 150.0` and `_sigkill_stall_seconds()` in `devtools/verify_network_fs.py`, scoped strictly to `sigkill-stress` on Linux `nfs4` mounts when `/sys/module/nfsv4/parameters/directory_delegations` is `Y` (keeping NFSv3 and the overlap oracle strict), and retained unreaped victims after `victim.join(timeout=5.0)` for final cleanup; verified by `test_sigkill_stall_seconds_scopes_only_to_linux_nfs4_with_delegations` and live CI (`verify-network-fs` run 52593985963). Keeping `xf-io4t` open for optional upstream Linux kernel Issue #31 reporting and extra debugfs `diagnose()` telemetry.
