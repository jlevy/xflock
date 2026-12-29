---
type: is
id: is-01mb1613dq1v4qbdn0ktysbbkp
title: "S5: assert_owned is described as publish fencing, and its NFS claim is not tested"
kind: bug
status: closed
priority: 2
version: 7
labels:
  - review-s
  - pr-43
  - wrong-claim
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:17.367Z
updated_at: 2026-12-29T19:28:39.082Z
closed_at: 2026-12-29T19:28:35.579Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S5, owning layer pr-43, class: wrong-claim.

It is a check right before a publish; ownership can still change after it. Reword in the three ports, READMEs, CHANGELOG, and reference. Add one two-mount step to devtools/netfs/loopback.sh: release through mount b, then assert_owned through mount a must raise.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.

## Notes

See also xf-u8ab (Review A).

CI at 7aaa3f2ec, NFS job 162721707276: the new check_two_mount_assert_owned in devtools/verify_network_fs.py fails on NFSv4.2 in case B. Its own os.rename through mounts[1] gets ENOENT; assert_owned itself did not fail, and case A passed. Most likely mounts[1] still has the old held/ in its cache after lease_b was released there and held/ was made again through mounts[0]. The library refreshes that cache in this situation, and the raw rename in the test does not. Proposed smallest fix, not run on NFS: call xflock._fs._drop_stale_dir_cache(lock_b.parent, lock_b) right before that os.rename.

A second NFS job at the same commit (162722104093) failed in the same step with the same error, so it is probably not a rare race. A re-run will not help.

ade4b4558 (#43) refreshes the cache of mounts[1] before the rename in case B. Close only after the NFS jobs pass.

The two-mount assert_owned check now passes in the NFS jobs on #43 at ade4b4558 and b8a5bd3fc. The documentation part still needs a check before closing.
