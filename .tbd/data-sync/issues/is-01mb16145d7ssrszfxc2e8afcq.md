---
type: is
id: is-01mb16145d7ssrszfxc2e8afcq
title: "S7: docs/development.md describes a rolling f01 to f02 upgrade"
kind: bug
status: closed
priority: 2
version: 2
labels:
  - review-s
  - pr-40
  - wrong-claim
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:18.124Z
updated_at: 2026-12-29T19:28:35.593Z
closed_at: 2026-12-29T19:28:35.593Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S7, owning layer pr-40, class: wrong-claim.

Lines 251-275 say every format reads the earlier ones and use f01 to f02 as the example of a rolling upgrade. The CHANGELOG and spec say the cutover is not rolling. Rewrite the paragraph.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
