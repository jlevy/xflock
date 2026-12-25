---
type: is
id: is-01manyx5ajg6axkz7nyrjb2qme
title: "PR #11 B6: One EINTR on the release-time owner read makes release throw and leaves the lock held"
kind: bug
status: open
priority: 2
version: 1
labels: []
dependencies: []
parent_id: is-01manyx3sha1prw9v92rq7fk00
created_at: 2026-12-25T06:41:09.458Z
updated_at: 2026-12-25T06:41:09.458Z
---
Severity: Medium. Where: `typescript/src/fs.ts:971`. PR #11, review https://github.com/jlevy/xflock/pull/11#pullrequestreview-6503013153
