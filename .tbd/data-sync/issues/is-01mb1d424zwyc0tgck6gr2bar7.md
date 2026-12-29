---
type: is
id: is-01mb1d424zwyc0tgck6gr2bar7
title: "A10: Check zero-byte length of .xflock-f02 marker"
kind: bug
status: closed
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01mb1611gqn419ngvz0fh78bfx
review: null
created_at: 2026-12-29T17:21:14.396Z
updated_at: 2026-12-29T19:28:35.676Z
closed_at: 2026-12-29T19:28:35.676Z
close_reason: "Fixed across Stack #42 (#39 3555991, #40 570a82a, #41 d984ed7, #43 b8a5bd3); verified 100% green CI and verify-network-fs run 52593985963 (5/5 green)."
resolution: null
duplicate_of: null
---
Review A (#pullrequestreview-6547330972) on PR #43, owning layer #40: python/src/xflock/locking.py:531, rust/src/locking.rs:561, typescript/src/locking.ts:714.
