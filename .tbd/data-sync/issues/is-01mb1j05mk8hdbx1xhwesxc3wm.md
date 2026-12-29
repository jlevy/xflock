---
type: is
id: is-01mb1j05mk8hdbx1xhwesxc3wm
title: "Coverage under 90% on #43: Rust total (TypeScript is fixed)"
kind: task
status: closed
priority: 2
version: 4
labels:
  - pr-43
  - tests
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T18:46:29.779Z
updated_at: 2026-12-29T19:25:28.680Z
closed_at: 2026-12-29T19:25:28.679Z
close_reason: "Fixed by ade4b4558 (TypeScript) and b8a5bd3fc (Rust, tests only). All coverage jobs on #43 pass."
resolution: null
duplicate_of: null
---
CI: "TypeScript test (ubuntu-latest, Node 20)" fails on #43 at 7aaa3f2ec (job 162721716719). All 296 tests pass. Line coverage of typescript/src/locking.ts is 89.84%, and the minimum is 90%. Reproduced locally with the same number, so a re-run will not help. #40 (8e1532af9) and #41 (530256bef) have 90.07% locally.

201 of 1979 lines are uncovered; at most 197 may be. So tests must reach 4 more lines, or a few more for some margin. Lines changed by the review fixes and not covered: 762, 765, 775 (checkLinuxSmbLegacyF01Sidecar: lstat error other than not found; sidecar path that is not a directory; error from the marker's lstat), 1042, 1049, 3378, 3568, 4027, 4738, 4749.

Suggested fix: test the three branches of checkLinuxSmbLegacyF01Sidecar, and one of the createdContainer resets (1042 or 1049). These are correctness branches of S1. Do not lower the threshold.

## Notes

The Windows Node 20 job (162721716822) fails for the same reason with 89.69%, a little lower than Linux (89.84%). Aim for some margin, not just 4 lines.

At ade4b4558 (#43), TypeScript is fixed: locking.ts has 90.7% locally, and the four Linux and Windows test jobs pass or are running. Now Rust is short: job 162736147117 has 89.98% total line coverage (714 of 7126 lines missed, at most 712 allowed), and all Rust tests pass. #40 passes. linux_mount_kind_with has new branches that its unit test does not reach: a path that vanishes between lstat and statfs, and one whose lstat fails with another error while the parent is SMB. 570a82a added such tests for TypeScript only. Suggested fix: add both cases to the existing Rust unit test. Do not lower the threshold.
