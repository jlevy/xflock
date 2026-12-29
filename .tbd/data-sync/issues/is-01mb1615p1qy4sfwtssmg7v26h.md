---
type: is
id: is-01mb1615p1qy4sfwtssmg7v26h
title: "S11: Python: Ctrl-C right after mkdir leaves an empty stage or .init file"
kind: bug
status: closed
priority: 3
version: 2
labels:
  - review-s
  - pr-40
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:19.680Z
updated_at: 2026-12-29T19:28:35.618Z
closed_at: 2026-12-29T19:28:35.618Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S11, owning layer pr-40, class: correctness.

Older than the stack. locking.py:1384-1402 and :794. Assign stage_dir before mkdir, and create .init inside the try.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
