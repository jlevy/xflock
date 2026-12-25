---
type: is
id: is-01mapmw2q5d4j8axsbn6s60k94
title: Acquire on Linux SMB can fail with ENOENT although the parent exists
kind: bug
status: in_progress
priority: 1
version: 6
labels: []
dependencies: []
parent_id: is-01maphkrncb2318m0q43jh5qbj
created_at: 2026-12-25T13:05:02.693Z
updated_at: 2026-12-25T14:03:48.392Z
---
Seen once in CI on PR #15 at f5243aa (job 160104321841, kill test, mixed languages): the publish rename kept reporting ENOENT while the stage directory seemed to be there, so acquire raised FileNotFoundError after three quick retries. No overlap; the lock was free afterwards. The code is _try_commit_stage in python/src/xflock/locking.py and its copies in TypeScript and Rust; it is on main too. The existence check of the stage can be answered by the client without the server. Find the cause, decide the rule for all three languages, and add a fault to the catalog.

## Notes

Third ENOENT at b5f6a9b (job 160128916522, Python part, Samba 4.23.6): holds=17 kills=20 overlaps=0. d94152b passed, so it is intermittent: now 3 ENOENT and 1 blocked worker in 7 jobs on the new image, none in 33 on Samba 4.19.5. Hypothesis: directory leases keep a removed lock directory delete-pending. Table: https://github.com/jlevy/xflock/pull/15#issuecomment-8067981653
