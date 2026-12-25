---
type: is
id: is-01mapmw2q5d4j8axsbn6s60k94
title: Acquire on Linux SMB can fail with ENOENT although the parent exists
kind: bug
status: in_progress
priority: 1
version: 8
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:05:02.693Z
updated_at: 2026-12-25T14:39:39.135Z
---
Seen once in CI on PR #15 at f5243aa (job 160104321841, kill test, mixed languages): the publish rename kept reporting ENOENT while the stage directory seemed to be there, so acquire raised FileNotFoundError after three quick retries. No overlap; the lock was free afterwards. The code is _try_commit_stage in python/src/xflock/locking.py and its copies in TypeScript and Rust; it is on main too. The existence check of the stage can be answered by the client without the server. Find the cause, decide the rule for all three languages, and add a fault to the catalog.

## Notes

Two effects on Samba 4.23.6, none on 4.19.5: false ENOENT of the publish rename, and calls that hang on the server (a release took over 15 s in the overlap test at 5357677, no kills; https://github.com/jlevy/xflock/pull/15#issuecomment-8068929676). Fix direction for the first: one rule for a failed publish rename. For the second: compare directory leases on and off in CI; if it is the server or client, document the limit and the setting, no workaround in the lock. Table: https://github.com/jlevy/xflock/pull/15#issuecomment-8067981653
