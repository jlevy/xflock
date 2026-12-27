---
type: is
id: is-01maphksv3kezm4majwhfax965
title: "Merge Stack #10 (#8, #9, #11, #12, #13, #15, #16, #17) (needs owner's explicit OK)"
kind: task
status: closed
priority: 1
version: 7
spec_path: docs/project/specs/done/plan-2026-12-24-cross-language-conformance-and-ports.md
labels: []
dependencies:
  - type: blocks
    target: is-01maphkt4bhbg3p8sn2cqqhca8
parent_id: is-01makt5gyqdj4v474s33pvxn8k
review: null
created_at: 2026-12-25T12:08:05.730Z
updated_at: 2026-12-27T16:39:31.661Z
closed_at: 2026-12-26T04:43:00.404Z
close_reason: "Merged Stack #10 (#8, #9, #11, #12, #13, #15, #16, #17) atomically into main at 0e3fe92 (all reviews approved and CI green)."
resolution: null
duplicate_of: null
---
Policy `github-merge` is confirm-session: only the owner's own message authorizes it. Before that: every review has a disposition reply, CI is green on all five heads, and GitHub stack 10 still lists the five PRs in order. Merge bottom up or as one stack. Then close the layer beads.

## Notes

All 8 PRs in GitHub Stack #10 (#8->#9->#11->#12->#13->#15->#16->#17) and standalone PR #14 are out of draft, reviewed through final Approve rounds with all marked dispositions posted, and CI green at the top of the stack (#16 31/31, #17 31/31, #14 11/11; on #15 only Loopback SMB 3.0 fails as expected before #16's SMB fix). Waiting for owner's explicit confirmation under github-merge: confirm-session.
