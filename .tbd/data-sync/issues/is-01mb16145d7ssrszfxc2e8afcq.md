---
type: is
id: is-01mb16145d7ssrszfxc2e8afcq
title: "S7: docs/development.md describes a rolling f01 to f02 upgrade"
kind: bug
status: open
priority: 2
version: 1
labels:
  - review-s
  - pr-40
  - wrong-claim
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:17:18.124Z
updated_at: 2026-12-29T15:17:18.124Z
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S7, owning layer pr-40, class: wrong-claim.

Lines 251-275 say every format reads the earlier ones and use f01 to f02 as the example of a rolling upgrade. The CHANGELOG and spec say the cutover is not rolling. Rewrite the paragraph.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
