---
type: is
id: is-01mapgynrq187yphm8xnf26ehe
title: "TypeScript: drop the optional FsOps hooks, add coverage floors for fs.ts and liveness.ts, split FsOps"
kind: task
status: in_progress
priority: 3
version: 4
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T11:56:33.431Z
updated_at: 2026-12-25T12:11:08.034Z
started_at: 2026-12-25T12:09:43.617Z
---
Remainder of #11 B27 (xf-ydjt). Remove readRegularFile?, flushFileBuffers? and listxattr? from FsOps, add vitest thresholds for src/fs.ts and src/liveness.ts, and split FsOps by concern. After the stack merges.

## Notes

In work since 2026-12-25 12:11 UTC, for a sixth PR stacked on #13. Being worked on by a sub-agent; do not start it a second time. #8 to #13 do not wait for it.
