---
type: is
id: is-01mb1613sj45hfyfwvhecktq6m
title: "S6: v0.2 lock and rollback: messages and docs do not say what to do"
kind: bug
status: closed
priority: 2
version: 2
labels:
  - review-s
  - pr-40
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T15:17:17.746Z
updated_at: 2026-12-29T19:28:35.586Z
closed_at: 2026-12-29T19:28:35.586Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S6, owning layer pr-40, class: correctness.

xflock release --token on a held f01 lock answers 'token not held' (exit 1), which is wrong. Fix: report legacy_f01_lock (exit 74). Give one exact procedure in the error and the reference, and add a short 'Rolling back' part to the upgrade guide (xflock clean on each path first; quote the v0.2 symptom).

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
