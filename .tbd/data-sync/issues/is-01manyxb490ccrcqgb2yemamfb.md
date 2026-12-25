---
type: is
id: is-01manyxb490ccrcqgb2yemamfb
title: "PR #12 B3: EINTR is not retried on open or fsync; during an RAII drop it silently leaves the lock held"
kind: bug
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01manyxafemnfv7gsqbabm0yj8
created_at: 2026-12-25T06:41:15.401Z
updated_at: 2026-12-25T12:09:34.649Z
closed_at: 2026-12-25T12:09:34.649Z
close_reason: "Done on the PR branch of the stack #8 to #13; it reaches main when the stack merges. What changed, the commits and the tests are in the disposition reply on the PR that raised the finding."
resolution: null
duplicate_of: null
---
Severity: Medium. Where: `rust/src/fs.rs:1213`. PR #12, review https://github.com/jlevy/xflock/pull/12#pullrequestreview-6503014763
