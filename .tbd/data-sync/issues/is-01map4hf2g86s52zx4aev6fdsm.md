---
type: is
id: is-01map4hf2g86s52zx4aev6fdsm
title: "Python: normalize long Windows paths when LongPathsEnabled is off"
kind: task
status: open
priority: 3
version: 2
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T08:19:37.679Z
updated_at: 2026-12-25T12:09:39.337Z
---
Deferred part of PR #8 B6. Needs a Windows host with long paths disabled to verify.

## Notes

Python locks a long path without the prefix only when LongPathsEnabled is on; matrix row 13 says so and Windows CI tests it.
