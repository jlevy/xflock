---
type: is
id: is-01max55ghnfxpttwp9yn643n1h
title: "Phase 1c: Rust v0.2 API (is_valid_lock_name, read-only inspect_xflock, single-dot sidecars)"
kind: feature
status: open
priority: 1
version: 2
spec_path: docs/project/specs/active/plan-2026-12-27-post-v01-ergonomics-and-cli.md
labels: []
dependencies:
  - type: blocks
    target: is-01max55h61r2zy8h0xmy9d7gt3
parent_id: is-01mawzran20y5n0j5et9a0brh8
created_at: 2026-12-28T01:45:15.572Z
updated_at: 2026-12-28T01:45:16.224Z
---
Implement single-dot dotfile sidecars, export is_valid_lock_name, store parsed format tag on OwnerRecord, single-probe Layer 2 liveness, and implement strictly read-only inspect_xflock returning LockInfo/LockOwner/LockStatus/LockOwnerLiveness/LockInvalidReason with full unit and fault tests.
