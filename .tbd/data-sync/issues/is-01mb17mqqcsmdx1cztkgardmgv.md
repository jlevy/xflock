---
type: is
id: is-01mb17mqqcsmdx1cztkgardmgv
title: "A4: assert_owned passes when the file system refuses the server check"
kind: bug
status: open
priority: 2
version: 1
labels:
  - review-a
  - pr-43
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:45:29.324Z
updated_at: 2026-12-29T15:45:29.324Z
---
Review A on PR #43 (stack 42, head c2d00410a), checked against the code. Reproduced with both timestamp calls failing with EOPNOTSUPP. TypeScript also accepts EPERM when the record shows another owner (NFS all_squash, SMB uid=). A stale positive after a real takeover was not shown. Smallest fix in the three ports: accept the fallback only on a verified local file system, else raise an operational error. Goes with S5 (xf-4ot1).

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
