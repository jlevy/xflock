---
type: is
id: is-01mayjg5zgy4c2zkfn7b49a81v
title: "Linux 7.0+ NFSv4 kernel bug: SIGKILL mid-GET_DIR_DELEGATION orphans delegation for 90s (docs + harness follow-up)"
kind: bug
status: open
priority: 3
version: 4
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T14:57:31.118Z
updated_at: 2026-12-28T15:50:26.253Z
---
## Root Cause (Verified in Linux v7.0 through v7.5-rc1 `master`)

**Upstream Linux NFSv4 client bug in `_nfs4_proc_getattr()` (`fs/nfs/nfs4proc.c:4411-4477`) — NOT an `xflock` bug or `v0.2.0` regression.**

### Mechanism
1. **Orphaned directory delegation on `SIGKILL`:** Unlike `OPEN` (`nfs4_run_open_task()` + `nfs4_open_release()`, `fs/nfs/nfs4proc.c:2565-2645`), which runs `RPC_TASK_ASYNC` so `nfsiod` still decodes the reply and returns granted server state if the caller is `SIGKILL`ed, Linux 7.0 sends `GET_DIR_DELEGATION` inside a **synchronous, killable `GETATTR` compound** (`_nfs4_proc_getattr()` -> `nfs4_call_sync_custom()` -> `rpc_wait_bit_killable`).
2. When `SIGKILL` hits a worker on Client 7 (`nfs41a`) after `nfsd4_get_dir_delegation()` / `nfsd_get_dir_deleg()` (`fs/nfsd/nfs4state.c:9443-9530`) has installed the VFS read lease on `<lock>` (inode `8780811`) but before Client 7 processes the reply, `rpc_signal_task()` aborts with `-ERESTARTSYS`, `_nfs4_proc_getattr()` skips `nfs_inode_set_delegation()`, and the directory delegation is permanently orphaned on `nfsd` (observed in `/proc/fs/nfsd/clients/7/states`).
3. **90-second `NFS4ERR_DELAY` stall on Client 9 (`nfs41b`):** When PID 4157 on Client 9 calls cross-directory `os.rename("<lock>/owner-<tok>.json", ".locktmp/retire-<id>.json")`, `nfsd_rename()` -> `vfs_rename()` -> `try_break_deleg(old_dir, NULL)` sends `CB_RECALL` to Client 7 (`nfsd_breaker_owns_lease()` is `false`). Client 7 replies `NFS4ERR_BADHANDLE`; `nfsd4_cb_recall_done()` (`fs/nfsd/nfs4state.c:5446-5458`) retries once after `2 * HZ` and then leaves the VFS lease active until `nfs4_laundromat()` revokes it after the full `nn->nfsd4_lease` (**90 seconds**), returning `NFS4ERR_DELAY` on every retry.
4. **VFS rename-mutex cascade:** `nfs_rename()` (`fs/nfs/dir.c:2833`) runs an async RPC task (`nfs_async_rename()`) while holding `sb->s_vfs_rename_mutex` + parent `i_rwsem`s and waiting in `rpc_wait_for_completion_task()` (`state=D wchan=rpc_wait_bit_killable`, exponential backoff `0.1s..15s` via `nfs4_async_handle_exception()`). That blocks all other cross-directory renames on Client 9 (`4160` and Victim #24) **uninterruptibly** inside `__start_renaming()` -> `lock_rename()` (`fs/namei.c:3766, 3845-3870`).

### Exact Forensic Reconciliation (Job `161806198247`, `release.yml` run `52318296326`, Linux `7.0.0-1024-azure`)
- **Timeline & `kills=24` / `holds=55`:** Stall started at `T ≈ 2.2s` (`holds=55`, kill #15). Victim #24 (Slot 3 on `nfs41b`) was stuck uninterruptibly in `__start_renaming`, causing `victim.join(timeout=5.0)` (`verify_network_fs.py:998`) to time out and overrun the 6.0s kill loop to `8.08s`, spawning `4166` right as `stop_file` appeared (leaving 5 blocked workers: Client 9 `4157` + `4160`, Client 7 `4163`/`4164`/`4165` polling inside `acquire_timeout=30.0`).
- **Immediate post-kill recovery (`115.86ms`, `0` overlaps):** `SIGKILL` woke `4157` (`TASK_KILLABLE`) in `<25ms`, releasing `sb->s_vfs_rename_mutex` so `4160` died immediately. Recovery ran `mounts[0]` (`nfs41a`, Client 7) first; because Client 7 owned the orphaned delegation on `8780811`, `nfsd_breaker_owns_lease()` returned `true` and Client 7 retired + `rmdir`'d `<lock>` immediately (leaving the deleted-dir delegation in `clients/7/states` via `vfs_rmdir()` Bug 2b).
- **`sequence=17` in `nfsstat -c`:** Confirms ~17 `SIGKILL`-interrupted sync RPCs triggering zero-delay `nfs4_probe_sequence()` slot recovery (distinct from the stall).
- **Empirical rate & zero regression:** `1/411` in-scope `sigkill-stress` invocations (`0` overlaps across all 411; `0/6` failures in separate-kernel QEMU VM multi-host runs). Identical `ubuntu-26.04` / `7.0.0-1024-azure` / `nfs-kernel-server 1:2.8.5-1ubuntu1` across all 26 runs since Dec 25; zero acquire/release/reclaim syscall changes between `v0.1.1` and `v0.2.0`.
- **Safety confirmed:** Even though `nfs_async_rename_done()` does not cancel background retries on `SIGKILL`, `xflock`'s token-named retire rename guarantees zero overlap (`ENOENT` on late retry).

### Follow-Up Actions (Non-Blocking)
1. **Docs (`docs/xflock-reference.md` / `docs/xflock-notes.md`):** Document this Linux 7.0+ (through 7.5-rc1) NFSv4 directory-delegation `SIGKILL` orphan bug (up to 90s server lease stall; client workaround `nfsv4.directory_delegations=N`).
2. **CI harness (`devtools/verify_network_fs.py` & `devtools/netfs/loopback.sh`):**
   - Capture pre-kill diagnostics while blocked workers are still live (slot/mount labels, unreaped `victim.join` timeout tracking, `/proc/<pid>/syscall`, `/proc/<pid>/stack`, `/sys/kernel/debug/sunrpc/rpc_clnt/*/tasks`, `nfsstat -s`, timestamped `clients/*/states`).
   - Decide whether loopback `sigkill-stress` should disable directory delegations on Linux 7.0+ (`DIR_DELEGATIONS=N`) while keeping a separate non-`SIGKILL` pass with directory delegations enabled.
3. **Upstream Linux kernel report (optional):** `_nfs4_proc_getattr()` (`fs/nfs/nfs4proc.c:4450-4475`) needs an async RPC path when `args.get_dir_deleg` is set (matching `nfs4_run_open_task()`/`nfs4_open_release()`), so a `SIGKILL`ed caller still decodes `gdd_res` on `nfsiod` and sends `DELEGRETURN` if `GDD4_OK` was granted.

## Notes

Tracked on GitHub: https://github.com/jlevy/xflock/issues/31 (verified untracked/unpatched/unplanned upstream across linux-next, trondmy, anna, cel, Patchwork, Kernel/RH Bugzilla, Launchpad as of 2026-12-28; LP #2178553 warns nfsv4.directory_delegations=N must be set before mounting; clean ~80-120 LOC async getattr fix mirrors OPEN)
