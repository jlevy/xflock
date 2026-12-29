---
type: is
id: is-01mb1615828a9frf33qnsmhts6
title: "S10: The flock migration recipe fails on NFSv4"
kind: bug
status: closed
priority: 3
version: 2
labels:
  - review-s
  - pr-43
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:19.234Z
updated_at: 2026-12-29T19:28:35.612Z
closed_at: 2026-12-29T19:28:35.612Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S10, owning layer pr-43, class: correctness.

docs/xflock-reference.md:936 opens O_RDONLY. Linux NFS needs a writable descriptor for LOCK_EX and returns EBADF. Fix: open O_RDWR.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
