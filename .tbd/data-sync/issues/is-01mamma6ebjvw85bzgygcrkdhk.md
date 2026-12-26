---
type: is
id: is-01mamma6ebjvw85bzgygcrkdhk
title: "Layer 4b PR: Implement TypeScript Layers 1-3 (fs, liveness, locking), fault catalog, AbortSignal torture, conformance driver, and CI"
kind: task
status: closed
priority: 1
version: 5
spec_path: docs/project/specs/active/plan-2026-12-24-cross-language-conformance-and-ports.md
delegate: antigravity-1138dfab@spud10.local
labels: []
dependencies:
  - type: blocks
    target: is-01mamma6qskc1pzsne8phng085
parent_id: is-01makt5j1s5vfck603t9n07n8m
hold: null
hold_until: null
created_at: 2026-12-24T18:16:47.818Z
updated_at: 2026-12-26T04:52:13.822Z
started_at: 2026-12-24T19:09:45.928Z
closed_at: 2026-12-26T04:52:11.517Z
close_reason: "Merged into main on 2026-12-26 with PRs #8 to #17; CI green at 0e3fe92."
resolution: null
duplicate_of: null
review: null
---
Implement typescript/src/{fs,liveness,locking,index}.ts with sync/async APIs, AbortSignal cancellation, 100% faults/catalog.json, packed-tarball conformance-driver.mjs, ts-tests.json + test-mapping.json (Missing: 0), Python<->TS Tier 2 parity & interop, and Makefile/ci.yml integration.
