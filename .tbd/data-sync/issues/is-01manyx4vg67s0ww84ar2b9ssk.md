---
type: is
id: is-01manyx4vg67s0ww84ar2b9ssk
title: "PR #11 B4: An abort that arrives while a failed acquire is rolling back strands the lock"
kind: bug
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01manyx3sha1prw9v92rq7fk00
created_at: 2026-12-25T06:41:08.976Z
updated_at: 2026-12-25T12:09:34.542Z
closed_at: 2026-12-25T12:09:34.542Z
close_reason: "Done on the PR branch of the stack #8 to #13; it reaches main when the stack merges. What changed, the commits and the tests are in the disposition reply on the PR that raised the finding."
resolution: null
duplicate_of: null
---
Severity: Medium. Where: `typescript/src/locking.ts:204`. PR #11, review https://github.com/jlevy/xflock/pull/11#pullrequestreview-6503013153
