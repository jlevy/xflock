---
type: is
id: is-01mamm9grqpghvxsfn74jp3gmy
title: "Layer 2 PR: Build shared conformance suite (Tiers 1-4), residual test mapping, and Python packaged-wheel verification"
kind: task
status: closed
priority: 1
version: 6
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
created_at: 2026-12-24T18:16:25.622Z
updated_at: 2026-12-26T04:52:13.746Z
started_at: 2026-12-24T18:37:42.716Z
closed_at: 2026-12-26T04:52:11.510Z
close_reason: "Merged into main on 2026-12-26 with PRs #8 to #17; CI green at 0e3fe92."
resolution: null
duplicate_of: null
review: null
---
Stack Layer 2: Create devtools/generate_vectors.py (--check), conformance/vectors/*.json, conformance/scenarios/, run_conformance.py, parity_classes.py (+ meta-tests), interop.py (--self-test-broken-lock), faults/catalog.json, check_spec_coverage.py, conformance/test-mapping/*.json + check_test_mapping.py, python/tests/conformance_driver.py, --impl support in verify_network_fs.py/lock_witness.py, and CI/Makefile wiring.
