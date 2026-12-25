---
type: is
id: is-01mapmw2q5d4j8axsbn6s60k94
title: Acquire on Linux SMB can fail with ENOENT although the parent exists
kind: bug
status: in_progress
priority: 1
version: 3
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:05:02.693Z
updated_at: 2026-12-25T13:25:49.178Z
---
Seen once in CI on PR #15 at f5243aa (job 160104321841, kill test, mixed languages): the publish rename kept reporting ENOENT while the stage directory seemed to be there, so acquire raised FileNotFoundError after three quick retries. No overlap; the lock was free afterwards. The code is _try_commit_stage in python/src/xflock/locking.py and its copies in TypeScript and Rust; it is on main too. The existence check of the stage can be answered by the client without the server. Find the cause, decide the rule for all three languages, and add a fault to the catalog.

## Notes

Second occurrence: job 160111913867 at 1a28128, Python only, mount a. Failed at f5243aa and 1a28128, not at e4330f3, ea83009 or 5b11bf7. Open whether it is a regression of PR #15 (Windows path and /proc commits, or the longer time limits of the kill test).
