---
type: is
id: is-01mb1616f2mx4hqg2366hqf7zq
title: "S13: Small doc corrections in the ergonomics layer"
kind: task
status: open
priority: 3
version: 1
labels:
  - review-s
  - pr-43
  - wrong-claim
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:17:20.482Z
updated_at: 2026-12-29T15:17:20.482Z
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S13, owning layer pr-43, class: wrong-claim.

timeoutMs: null with a signal cannot be interrupted in the sync TypeScript API. Rust no_timeout() has no way to cancel: say to loop with finite timeouts. Upgrade notes for LockNameError being an XfLockError and for timeoutMs: null no longer meaning the default.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
