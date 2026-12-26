---
type: is
id: is-01manyx0t93fwe44rb4pbrrpjz
title: "PR #8 B9: The earlier-boot wrapper now exists only for one test"
kind: bug
status: closed
priority: 3
version: 7
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T06:41:04.841Z
updated_at: 2026-12-26T04:52:13.861Z
started_at: 2026-12-25T12:09:40.825Z
closed_at: 2026-12-26T04:52:11.527Z
close_reason: "Merged into main on 2026-12-26 with PRs #8 to #17; CI green at 0e3fe92."
resolution: null
duplicate_of: null
review: null
---
Severity: Post-merge (simplify). Where: `python/src/xflock/_liveness.py:269`. PR #8, review https://github.com/jlevy/xflock/pull/8#pullrequestreview-6503011638

## Notes

In work on PR #15 (draft, on top of #13). A sub-agent has it; do not start it a second time.
