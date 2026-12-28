---
type: is
id: is-01max55ghnfxpttwp9yn643n1h
title: "Phase 1c: Rust v0.2 API (is_valid_lock_name, read-only inspect_xflock, single-dot sidecars)"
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
created_at: 2026-12-28T01:45:15.572Z
updated_at: 2026-12-28T03:50:26.944Z
started_at: 2026-12-28T02:05:57.166Z
closed_at: 2026-12-28T03:50:26.944Z
close_reason: "Implemented and verified green across all 31 CI and network-FS checks in stacked Phase 1 PR #26"
resolution: null
duplicate_of: null
---
Implement single-dot dotfile sidecars, export is_valid_lock_name, store parsed format tag on OwnerRecord, single-probe Layer 2 liveness, and implement strictly read-only inspect_xflock returning LockInfo/LockOwner/LockStatus/LockOwnerLiveness/LockInvalidReason with full unit and fault tests.
