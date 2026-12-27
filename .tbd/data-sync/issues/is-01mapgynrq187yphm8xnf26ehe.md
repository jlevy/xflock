---
type: is
id: is-01mapgynrq187yphm8xnf26ehe
title: "TypeScript: drop the optional FsOps hooks, add coverage floors for fs.ts and liveness.ts, split FsOps"
kind: task
status: open
priority: 3
version: 7
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T11:56:33.431Z
updated_at: 2026-12-26T04:52:13.953Z
started_at: 2026-12-25T12:09:43.617Z
closed_at: 2026-12-26T04:43:00.859Z
close_reason: "Merged on PR #15 (ea5fe10) as part of Stack #10 into main at 0e3fe92."
resolution: null
duplicate_of: null
review: null
---
Remainder of #11 B27 (xf-ydjt). Remove readRegularFile?, flushFileBuffers? and listxattr? from FsOps, add vitest thresholds for src/fs.ts and src/liveness.ts, and split FsOps by concern. After the stack merges.

## Notes

Merged with #15: the optional hooks are gone, and fs.ts and liveness.ts have coverage floors. Left, optional: splitting FsOps.
