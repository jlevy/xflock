---
type: is
id: is-01map4hetqk8ta4vx7vrdjr8bc
title: Release after an unreadable receipt cannot prove it won (needs a per-handle retire attempt ID)
kind: bug
status: closed
priority: 3
version: 4
spec_path: docs/project/specs/active/plan-2026-12-28-v03-f02-container-format.md
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
review: null
created_at: 2026-12-25T08:19:37.431Z
updated_at: 2026-12-29T02:19:32.675Z
closed_at: 2026-12-29T02:19:32.675Z
close_reason: "Implemented f02 container format, Issue #36 ergonomics, and backlog bugfixes across Python, Rust, and TypeScript with 100% passing unit, fault, coverage, and 3-way packaged conformance/interop suites."
resolution: null
duplicate_of: null
---
Residual of PR #8 B4: if the outage that lost the retire rename reply also makes the receipt unreadable, release raises and a later release uses a new attempt ID and reports false. Nothing is stranded.

## Notes

Needs a design first: a release whose receipt cannot be read cannot prove that it won. See "Design: lost reply on the retire rename" under xf-fffb.
