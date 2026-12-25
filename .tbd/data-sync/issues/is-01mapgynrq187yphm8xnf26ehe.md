---
type: is
id: is-01mapgynrq187yphm8xnf26ehe
title: "TypeScript: drop the optional FsOps hooks, add coverage floors for fs.ts and liveness.ts, split FsOps"
kind: task
status: open
priority: 3
version: 1
labels: []
dependencies: []
created_at: 2026-12-25T11:56:33.431Z
updated_at: 2026-12-25T11:56:33.431Z
---
Remainder of #11 B27 (xf-ydjt). Remove readRegularFile?, flushFileBuffers? and listxattr? from FsOps, add vitest thresholds for src/fs.ts and src/liveness.ts, and split FsOps by concern. After the stack merges.
