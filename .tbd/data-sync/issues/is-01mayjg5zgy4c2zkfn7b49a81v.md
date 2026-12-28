---
type: is
id: is-01mayjg5zgy4c2zkfn7b49a81v
title: "NFSv4.1: investigate Linux 7.0 rpc_wait_bit_killable >10s stall during SIGKILL stress"
kind: bug
status: open
priority: 3
version: 1
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-28T14:57:31.118Z
updated_at: 2026-12-28T14:57:31.118Z
---
Observed once on CI job 161806198247 (release run 52318296326, Linux 7.0.0-1024-azure, NFSv4.1 two-client loopback): during sigkill-stress (holds=55 kills=24 overlaps=0), worker 4157 stalled >10s in state=D wchan=rpc_wait_bit_killable (blocking 4160 in __start_renaming and 3 waiters in hrtimer_nanosleep) while /proc/fs/nfsd/clients/7/states held a read directory delegation on run-python-3776-v41/xflock-sigkill-9f17cfc239.lock. Killing the blocked workers exited cleanly and immediate recovery succeeded across both mounts in 115.86ms with 0 overlaps. Likely Linux 7.0 nfsv4 directory-delegation recall / NFS4ERR_DELAY backoff or interrupted NFSv4.1 session slot recovery under SIGKILL exceeding stop_timeout=10s (related to xf-qk1x).
