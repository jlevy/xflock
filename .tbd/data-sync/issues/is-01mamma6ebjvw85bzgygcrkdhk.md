---
type: is
id: is-01mamma6ebjvw85bzgygcrkdhk
title: "Layer 4b PR: Implement TypeScript Layers 1-3 (fs, liveness, locking), fault catalog, AbortSignal torture, conformance driver, and CI"
kind: task
status: closed
priority: 1
version: 4
spec_path: docs/project/specs/active/plan-2026-12-24-cross-language-conformance-and-ports.md
delegate: antigravity-1138dfab@spud10.local
labels: []
dependencies:
  - type: blocks
    target: is-01mamma6qskc1pzsne8phng085
parent_id: is-01makt5j1s5vfck603t9n07n8m
hold: null
hold_until: null
review: null
created_at: 2026-12-24T18:16:47.818Z
updated_at: 2026-12-26T04:43:00.458Z
started_at: 2026-12-24T19:09:45.928Z
closed_at: 2026-12-26T04:43:00.458Z
close_reason: "Merged Stack #10 (#8, #9, #11, #12, #13, #15, #16, #17) atomically into main at 0e3fe92 (all reviews approved and CI green)."
resolution: null
duplicate_of: null
---
Implement typescript/src/{fs,liveness,locking,index}.ts with sync/async APIs, AbortSignal cancellation, 100% faults/catalog.json, packed-tarball conformance-driver.mjs, ts-tests.json + test-mapping.json (Missing: 0), Python<->TS Tier 2 parity & interop, and Makefile/ci.yml integration.
