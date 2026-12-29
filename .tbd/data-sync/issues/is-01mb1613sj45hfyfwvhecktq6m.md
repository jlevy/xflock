---
type: is
id: is-01mb1613sj45hfyfwvhecktq6m
title: "S6: v0.2 lock and rollback: messages and docs do not say what to do"
kind: bug
status: open
priority: 2
version: 1
labels:
  - review-s
  - pr-40
  - correctness
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
created_at: 2026-12-29T15:17:17.746Z
updated_at: 2026-12-29T15:17:17.746Z
---
Review S on PR #43 (stack 42, head c2d00410a). Finding S6, owning layer pr-40, class: correctness.

xflock release --token on a held f01 lock answers 'token not held' (exit 1), which is wrong. Fix: report legacy_f01_lock (exit 74). Give one exact procedure in the error and the reference, and add a short 'Rolling back' part to the upgrade guide (xflock clean on each path first; quote the v0.2 symptom).

Policy from the owner: fix every correctness bug, with the smallest fix; no new machinery for odd corner cases.
