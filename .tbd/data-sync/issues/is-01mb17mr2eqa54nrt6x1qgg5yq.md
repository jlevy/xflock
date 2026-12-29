---
type: is
id: is-01mb17mr2eqa54nrt6x1qgg5yq
title: "A5: stale_cache_fuzz.py counts failed lock steps as passes"
kind: bug
status: open
priority: 2
version: 1
labels:
  - review-a
  - pr-40
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:45:29.678Z
updated_at: 2026-12-29T15:45:29.678Z
---
Review A on PR #43 (stack 42, head c2d00410a), checked against the code. Reproduced; older than the stack. lock_step catches OSError and RuntimeError, but LockTimeoutError and InvalidLockContainerError are XfLockError, and the child then exits 0 with no message. Smallest fix: catch XfLockError too, and let the child report success explicitly so that silence is a failure. Intentional crashes need their own exit code. die-acquiring now ends at the marker rename on a fresh container; aim it at the publish rename.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
