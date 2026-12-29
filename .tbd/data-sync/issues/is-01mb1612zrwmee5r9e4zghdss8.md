---
type: is
id: is-01mb1612zrwmee5r9e4zghdss8
title: "S3: TypeScript: an async onContention callback that rejects ends the process"
kind: bug
status: open
priority: 2
version: 1
labels:
  - review-s
  - pr-43
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:17:16.920Z
updated_at: 2026-12-29T15:17:16.920Z
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S3, owning layer pr-43, class: correctness.

The return value is dropped, so a rejection is unhandled: Node exits 1 and a stage directory is left. Fix: treat a returned thenable like withXflockSync treats async bodies: attach a catch and fail the acquire with a TypeError.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
