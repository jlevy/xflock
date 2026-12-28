---
type: is
id: is-01map4hetqk8ta4vx7vrdjr8bc
title: Release after an unreadable receipt cannot prove it won (needs a per-handle retire attempt ID)
kind: bug
status: open
priority: 3
version: 3
spec_path: docs/project/specs/active/plan-2026-12-28-v03-f02-container-format.md
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T08:19:37.431Z
updated_at: 2026-12-28T20:36:48.203Z
---
Residual of PR #8 B4: if the outage that lost the retire rename reply also makes the receipt unreadable, release raises and a later release uses a new attempt ID and reports false. Nothing is stranded.

## Notes

Needs a design first: a release whose receipt cannot be read cannot prove that it won. See "Design: lost reply on the retire rename" under xf-fffb.
