---
type: is
id: is-01mb1j05mk8hdbx1xhwesxc3wm
title: "TypeScript coverage of locking.ts is under 90% on #43: test the new S1 branches"
kind: task
status: open
priority: 2
version: 2
labels:
  - pr-43
  - tests
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T18:46:29.779Z
updated_at: 2026-12-29T18:47:08.733Z
---
CI: "TypeScript test (ubuntu-latest, Node 20)" fails on #43 at 7aaa3f2ec (job 162721716719). All 296 tests pass. Line coverage of typescript/src/locking.ts is 89.84%, and the minimum is 90%. Reproduced locally with the same number, so a re-run will not help. #40 (8e1532af9) and #41 (530256bef) have 90.07% locally.

201 of 1979 lines are uncovered; at most 197 may be. So tests must reach 4 more lines, or a few more for some margin. Lines changed by the review fixes and not covered: 762, 765, 775 (checkLinuxSmbLegacyF01Sidecar: lstat error other than not found; sidecar path that is not a directory; error from the marker's lstat), 1042, 1049, 3378, 3568, 4027, 4738, 4749.

Suggested fix: test the three branches of checkLinuxSmbLegacyF01Sidecar, and one of the createdContainer resets (1042 or 1049). These are correctness branches of S1. Do not lower the threshold.

## Notes

The Windows Node 20 job (162721716822) fails for the same reason with 89.69%, a little lower than Linux (89.84%). Aim for some margin, not just 4 lines.
