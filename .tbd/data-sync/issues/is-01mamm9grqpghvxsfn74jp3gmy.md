---
type: is
id: is-01mamm9grqpghvxsfn74jp3gmy
title: "Layer 2 PR: Build shared conformance suite (Tiers 1-4), residual test mapping, and Python packaged-wheel verification"
kind: task
status: closed
priority: 1
version: 5
spec_path: docs/project/specs/active/plan-2026-12-24-cross-language-conformance-and-ports.md
delegate: antigravity-1138dfab@spud10.local
labels: []
dependencies:
  - type: blocks
    target: is-01mamm9h31gev7r9t66d7f1kjy
  - type: blocks
    target: is-01mamma64ppz5bjz1zg0s52nwg
parent_id: is-01mam4g3fkxkgdde3rfna720bn
hold: null
hold_until: null
review: null
created_at: 2026-12-24T18:16:25.622Z
updated_at: 2026-12-26T04:43:00.429Z
started_at: 2026-12-24T18:37:42.716Z
closed_at: 2026-12-26T04:43:00.429Z
close_reason: "Merged Stack #10 (#8, #9, #11, #12, #13, #15, #16, #17) atomically into main at 0e3fe92 (all reviews approved and CI green)."
resolution: null
duplicate_of: null
---
Stack Layer 2: Create devtools/generate_vectors.py (--check), conformance/vectors/*.json, conformance/scenarios/, run_conformance.py, parity_classes.py (+ meta-tests), interop.py (--self-test-broken-lock), faults/catalog.json, check_spec_coverage.py, conformance/test-mapping/*.json + check_test_mapping.py, python/tests/conformance_driver.py, --impl support in verify_network_fs.py/lock_witness.py, and CI/Makefile wiring.
