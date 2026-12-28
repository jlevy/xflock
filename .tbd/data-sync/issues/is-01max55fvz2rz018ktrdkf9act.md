---
type: is
id: is-01max55fvz2rz018ktrdkf9act
title: "Phase 1a: Spec updates, single-dot dotfile sidecars, Tier 1 vectors, and mixed 0.1/0.2 interop"
kind: feature
status: closed
priority: 1
version: 6
spec_path: docs/project/specs/active/plan-2026-12-27-post-v01-ergonomics-and-cli.md
delegate: antigravity-0f4aca5e@spud10.local
labels: []
dependencies:
  - type: blocks
    target: is-01max55g6633h55c90w8khn0jh
  - type: blocks
    target: is-01max55ghnfxpttwp9yn643n1h
  - type: blocks
    target: is-01max55gvs24m4bppg3bj14fkd
parent_id: is-01mawzran20y5n0j5et9a0brh8
hold: null
hold_until: null
review: null
created_at: 2026-12-28T01:45:14.879Z
updated_at: 2026-12-28T03:50:26.920Z
started_at: 2026-12-28T01:49:09.306Z
closed_at: 2026-12-28T03:50:26.920Z
close_reason: "Implemented and verified green across all 31 CI and network-FS checks in stacked Phase 1 PR #26"
resolution: null
duplicate_of: null
---
Update docs/xflock-spec.md (XF-LAY-02, cross-format layout guarantee, XF-INS-01/02/04/05), update sidecar derivation to .-<name[1:]>.locktmp/ for dotfiles keeping XF-NAM-02 unchanged, regenerate Tier 1 vectors/goldens (+ _job.lock, ..job.lock), and add mixed 0.1/0.2 sidecar interop test.
