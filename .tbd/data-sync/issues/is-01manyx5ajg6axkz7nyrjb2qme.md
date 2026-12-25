---
type: is
id: is-01manyx5ajg6axkz7nyrjb2qme
title: "PR #11 B6: One EINTR on the release-time owner read makes release throw and leaves the lock held"
kind: bug
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01manyx3sha1prw9v92rq7fk00
created_at: 2026-12-25T06:41:09.458Z
updated_at: 2026-12-25T12:09:34.557Z
closed_at: 2026-12-25T12:09:34.557Z
close_reason: "Done on the PR branch of the stack #8 to #13; it reaches main when the stack merges. What changed, the commits and the tests are in the disposition reply on the PR that raised the finding."
resolution: null
duplicate_of: null
---
Severity: Medium. Where: `typescript/src/fs.ts:971`. PR #11, review https://github.com/jlevy/xflock/pull/11#pullrequestreview-6503013153
