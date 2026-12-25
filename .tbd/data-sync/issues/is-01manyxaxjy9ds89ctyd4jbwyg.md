---
type: is
id: is-01manyxaxjy9ds89ctyd4jbwyg
title: "PR #12 B2: A failed release cannot be retried, so the lock stays held until the process exits"
kind: bug
status: open
priority: 2
version: 1
labels: []
dependencies: []
parent_id: is-01manyxafemnfv7gsqbabm0yj8
created_at: 2026-12-25T06:41:15.186Z
updated_at: 2026-12-25T06:41:15.186Z
---
Severity: Medium. Where: `rust/src/locking.rs:303`. PR #12, review https://github.com/jlevy/xflock/pull/12#pullrequestreview-6503014763
