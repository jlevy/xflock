---
type: is
id: is-01manyxjymnhbsvfpqgcxtxj8f
title: "PR #13 B19: VERSION does not drive anything, and the release verifier is oversized"
kind: bug
status: open
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T06:41:23.411Z
updated_at: 2026-12-25T12:09:36.701Z
---
Severity: Post-merge (simplify). Where: `VERSION:1`. PR #13, review https://github.com/jlevy/xflock/pull/13#pullrequestreview-6503041648

## Notes

Done on #13: set_version.py writes every copy from VERSION and the verifier checks them. Left to do: move the archive checks of verify_release_plan.py into the package verifiers. Do it after release.yml has run once.
