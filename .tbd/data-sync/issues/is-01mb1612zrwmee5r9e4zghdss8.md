---
type: is
id: is-01mb1612zrwmee5r9e4zghdss8
title: "S3: TypeScript: an async onContention callback that rejects ends the process"
kind: bug
status: closed
priority: 2
version: 3
labels:
  - review-s
  - pr-43
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:16.920Z
updated_at: 2026-12-29T19:28:35.571Z
closed_at: 2026-12-29T19:28:35.571Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S3, owning layer pr-43, class: correctness.

The return value is dropped, so a rejection is unhandled: Node exits 1 and a stage directory is left. Fix: treat a returned thenable like withXflockSync treats async bodies: attach a catch and fail the acquire with a TypeError.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.

## Notes

Reviewer B calls this a usage trap and would accept a doc sentence alone. Coordinator's recommendation: the guard of about three lines, because the type check accepts async callbacks and the failure ends the process.
