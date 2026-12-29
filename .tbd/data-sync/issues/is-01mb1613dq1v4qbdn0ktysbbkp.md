---
type: is
id: is-01mb1613dq1v4qbdn0ktysbbkp
title: "S5: assert_owned is described as publish fencing, and its NFS claim is not tested"
kind: bug
status: closed
priority: 2
version: 3
labels:
  - review-s
  - pr-43
  - wrong-claim
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:17.367Z
updated_at: 2026-12-29T19:28:35.579Z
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
