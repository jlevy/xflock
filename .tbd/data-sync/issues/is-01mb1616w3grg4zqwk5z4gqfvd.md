---
type: is
id: is-01mb1616w3grg4zqwk5z4gqfvd
title: "S14: Stack 42: PR texts and plan do not match the content; run the multi-host lab at the head"
kind: task
status: closed
priority: 3
version: 4
labels:
  - review-s
  - stack-42
  - process
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:20.898Z
updated_at: 2026-12-29T19:28:39.154Z
closed_at: 2026-12-29T19:28:35.636Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S14, owning layer stack-42, class: process.

PR #41 and #43 name Windows Server 2022 and a kill stress on Windows (it is 2025, and one kill probe). PR #40 says symmetric for helpers that Rust or TypeScript lack. Update the plan spec (boxes, macOS harness, issue 38). Dispatch the multi-host VM lab at the final head before the merge.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.

## Notes

Review A A9: the plan's inspection table says invalid for a symlink at the lock path; the code raises NotADirectoryError, as the spec says. Optional from Review A: A11, require SMB 3.1.1 on both endpoints or say SMB 3.x.

The multi-host lab (separate VMs) passed on #43 at b8a5bd3fc (job 162742472604). Run it again if the head changes.
