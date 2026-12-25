---
type: is
id: is-01mapa0wj45417yvyree6a8qpq
title: Measure Rust line coverage in CI (cargo-llvm-cov, 90% floor), as the plan intends
kind: task
status: in_progress
priority: 3
version: 5
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T09:55:25.892Z
updated_at: 2026-12-25T12:25:29.371Z
started_at: 2026-12-25T12:09:42.842Z
---
The plan names cargo llvm-cov with a 90% floor, but no Makefile target or workflow runs it. Needs a pinned tool under the 14-day rule.

## Notes

In work for the sixth PR on top of #13; a sub-agent is on it. Measured on 2026-12-25: 88.1% of lines, below the 90% floor (locking.rs 81.8%, fs.rs 89.9%, protocol.rs 92.3%, liveness.rs 93.8%). make rust-coverage exists on the branch; CI does not run it until the floor is reached. Tests are being written for the uncovered retry and fallback paths in locking.rs, and for the fault empty-lock-recovery-platform-agnostic-and-win-delete-pending, whose Rust handler does not test the delete-pending retries it names.
