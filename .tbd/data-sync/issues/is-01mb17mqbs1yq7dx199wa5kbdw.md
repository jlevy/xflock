---
type: is
id: is-01mb17mqbs1yq7dx199wa5kbdw
title: "A2-A3: Unknown file system type: f02 is initialized inside a directory with other files"
kind: bug
status: closed
priority: 2
version: 2
labels:
  - review-a
  - pr-40
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:45:28.953Z
updated_at: 2026-12-29T19:28:35.646Z
closed_at: 2026-12-29T19:28:35.646Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review A on PR #43 (stack 42, head c2d00410a), checked against the code. Reproduced with statfs faked as failing. If statfs fails (or Python has no ctypes), acquire creates .xflock-f02 and held/ in an existing directory with user files, although XF-LAY-06 promises a refusal off Linux SMB. No user file is removed. Related: may_look_into falls back to the type of the parent even when the lock directory exists and its own query failed. Same place as S1 (xf-33ri), so fix together: use the parent only if the lock directory does not exist; if the type stays unknown, initialize only a directory that this call created, else retry within the deadline and then fail.

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
