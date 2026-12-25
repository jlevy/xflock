---
type: is
id: is-01mamma5vhcr982wx9snj3fjr7
title: "Decision: Single version authority file (root VERSION vs rust/Cargo.toml)"
kind: task
status: closed
priority: 2
version: 3
spec_path: docs/project/specs/active/plan-2026-12-24-cross-language-conformance-and-ports.md
labels:
  - decision
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
created_at: 2026-12-24T18:16:47.217Z
updated_at: 2026-12-25T15:48:42.850Z
closed_at: 2026-12-25T15:48:42.850Z
close_reason: "Decided under the owner's delegation: one VERSION file for all three packages, as implemented in #13."
resolution: null
duplicate_of: null
---
Open Question 3 (tentative proposal under decisions: tentative grant): Use a root VERSION file as the language-neutral single source of truth checked against Git tag vX.Y.Z, rust/Cargo.toml, typescript/package.json, and CHANGELOG.md by devtools/verify_release_plan.py. Awaits final user sign-off.

## Notes

Implemented as proposed on #13 (VERSION is the one hand-edited file; devtools/set_version.py writes the copies). Only the owner's sign-off is missing.
