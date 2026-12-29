---
type: is
id: is-01mb17mrd7dq0z9skgzxnz09jj
title: "A7: Python: a cancel during the last steps of acquire still returns a held lock"
kind: bug
status: open
priority: 3
version: 1
labels:
  - review-a
  - pr-40
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:45:30.022Z
updated_at: 2026-12-29T15:45:30.022Z
---
Review A on PR #43 (stack 42, head c2d00410a), checked against the code. Reproduced. _finish_acquisition touches a directory and prunes after the last check of cancel_event, although the doc promises a check before a committed lock is returned. Smallest fix: check once more at the end of _finish_acquisition, while rollback is armed.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
