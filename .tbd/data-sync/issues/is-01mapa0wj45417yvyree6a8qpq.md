---
type: is
id: is-01mapa0wj45417yvyree6a8qpq
title: Measure Rust line coverage in CI (cargo-llvm-cov, 90% floor), as the plan intends
kind: task
status: closed
priority: 3
version: 8
delegate: claude-code@vm
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
hold: null
hold_until: null
created_at: 2026-12-25T09:55:25.892Z
updated_at: 2026-12-26T04:52:13.918Z
started_at: 2026-12-25T12:09:42.842Z
closed_at: 2026-12-26T04:52:11.532Z
close_reason: "Merged into main on 2026-12-26 with PRs #8 to #17; CI green at 0e3fe92."
resolution: null
duplicate_of: null
review: null
---
The plan names cargo llvm-cov with a 90% floor, but no Makefile target or workflow runs it. Needs a pinned tool under the 14-day rule.

## Notes

Done on PR #15: Rust line coverage 91.3% (was 88.1%), CI step with a 90% floor. Close when CI has run it. Left, all optional: remove_flat_dir in rust/src/locking.rs never gets None, so its listing branch and find_single_owner_file_name are dead; the ENOSPC test in retire_lock repeats a later branch; if a file replaces the lock after the last check of a release, Rust returns Io (ENOTDIR) and not NotADirectory.
