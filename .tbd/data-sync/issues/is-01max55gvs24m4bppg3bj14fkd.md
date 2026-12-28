---
type: is
id: is-01max55gvs24m4bppg3bj14fkd
title: "Phase 1d: TypeScript v0.2 API (XfLockError, isValidLockName, read-only inspectXflock/Sync, single-dot sidecars)"
kind: feature
status: closed
priority: 1
version: 4
spec_path: docs/project/specs/active/plan-2026-12-27-post-v01-ergonomics-and-cli.md
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies:
  - type: blocks
    target: is-01max55h61r2zy8h0xmy9d7gt3
parent_id: is-01mawzran20y5n0j5et9a0brh8
hold: null
hold_until: null
review: null
created_at: 2026-12-28T01:45:15.897Z
updated_at: 2026-12-28T03:50:26.951Z
started_at: 2026-12-28T02:05:57.439Z
closed_at: 2026-12-28T03:50:26.951Z
close_reason: "Implemented and verified green across all 31 CI and network-FS checks in stacked Phase 1 PR #26"
resolution: null
duplicate_of: null
---
Implement single-dot dotfile sidecars, clean XfLockError hierarchy (exactOptionalPropertyTypes/noImplicitOverride safe, token on ForeignEntriesLeftoverError, LockWrongProcessError), export isValidLockName with typeof guard, store parsed format tag, Unicode code-point foreign_entries sort, and strictly read-only inspectXflock/inspectXflockSync documenting pure-Node Windows limits.
